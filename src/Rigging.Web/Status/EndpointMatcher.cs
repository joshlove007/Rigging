using System.Net;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Status;

/// <summary>An app with the host it runs on, as the engine passes it around.</summary>
internal sealed record HostedApp(HostInventory Host, DiscoveredApp App);

internal enum GateMatchKind
{
    /// <summary>The upstream is an endpoint of this app and of no other.</summary>
    Exact,

    /// <summary>The upstream may be this app but that can't be confirmed, or it matches another app too. Never guessed.</summary>
    Unknown,
}

internal sealed record GateMatch(GateApp Gate, GateMatchKind Kind, string Reason);

/// <summary>
/// Finds which gate apps point at which app (docs/design.md §6.2, Address). An upstream matches an app exactly when it
/// is certainly one of the app's endpoints: (a) an address of the app's host plus a published host port, or (b) on the
/// edge's host, a container name or alias on a network the edge container shares, plus a container port. Loopback and
/// <c>host.docker.internal</c> upstreams count only when the edge is known well enough to say what they mean. Anything
/// less certain, and any upstream that fits two apps, is unknown for every app it might be. A container Docker couldn't
/// inspect may be behind any upstream, so it makes every upstream it could be unknown.
/// </summary>
internal static class EndpointMatcher
{
    private const string HomePortId = "homeport";
    private const string DockerHost = "host.docker.internal";

    public static Dictionary<HostedApp, List<GateMatch>> Match(
        IReadOnlyList<HostedApp> apps, IReadOnlyList<GateApp> gateApps, KnownAppIndex index)
    {
        var result = apps.ToDictionary(a => a, _ => new List<GateMatch>());
        var edges = apps.Select(a => a.Host).Distinct().Where(h => h.IsEdgeHost)
            .ToDictionary(h => h, h => FindEdgeContainer(h, index));
        var context = new Context(edges, index, [.. apps.Select(a => a.Host).Distinct()]);

        foreach (var gate in gateApps)
        {
            if (ParseUpstream(gate.Upstream) is not { } upstream)
            {
                continue;
            }

            var exact = new List<HostedApp>();
            var doubtful = new List<(HostedApp App, string Doubt)>();
            foreach (var app in apps)
            {
                var verdicts = app.App.Containers
                    .SelectMany(c => c.Inspected
                        ? new[] { HostPort(context, app.Host, c, upstream), Name(context, app.Host, c, upstream) }
                        : [NotInspected(context, app.Host, c, upstream)])
                    .OfType<Verdict>()
                    .ToList();
                if (verdicts.Any(v => v.Doubt is null))
                {
                    exact.Add(app);
                }
                else if (verdicts.Count > 0)
                {
                    doubtful.Add((app, verdicts[0].Doubt!));
                }
            }

            var endpoint = FormatEndpoint(upstream.Host, upstream.Port);
            var all = exact.Concat(doubtful.Select(d => d.App)).ToList();
            if (exact.Count == 1 && doubtful.Count == 0)
            {
                result[exact[0]].Add(new GateMatch(gate, GateMatchKind.Exact, $"{gate.Host} points at {endpoint}"));
            }
            else if (all.Count > 1)
            {
                var names = string.Join(", ", all.Select(a => a.App.Name).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
                var text = exact.Count > 1
                    ? $"{gate.Host} points at {endpoint}, which matches more than one app ({names})"
                    : $"{gate.Host} points at {endpoint}, which may match more than one app ({names}); "
                        + string.Join("; ", doubtful.Select(d => d.Doubt).Distinct(StringComparer.Ordinal));
                foreach (var app in all)
                {
                    result[app].Add(new GateMatch(gate, GateMatchKind.Unknown, text));
                }
            }
            else if (doubtful.Count == 1)
            {
                result[doubtful[0].App].Add(new GateMatch(gate, GateMatchKind.Unknown,
                    $"{gate.Host} points at {endpoint}; {doubtful[0].Doubt}"));
            }
        }

        return result;
    }

    /// <summary>Host (lower case, no brackets) and port of an upstream such as <c>http://sonarr:8989</c> or <c>10.0.0.5:80</c>.</summary>
    public static Endpoint? ParseUpstream(string upstream)
    {
        var text = upstream.Trim();
        if (!Uri.TryCreate(text.Contains("://", StringComparison.Ordinal) ? text : $"http://{text}", UriKind.Absolute, out var uri)
            || uri.HostNameType == UriHostNameType.Unknown || uri.Port <= 0)
        {
            return null;
        }

        return new Endpoint(NormalizeAddress(uri.IdnHost), uri.Port);
    }

    /// <summary>Lower case, no brackets or trailing dot; IP addresses in their canonical form.</summary>
    public static string NormalizeAddress(string address)
    {
        var text = address.Trim().Trim('[', ']').TrimEnd('.');
        return IPAddress.TryParse(text, out var ip) ? ip.ToString() : text.ToLowerInvariant();
    }

    internal static bool IsWildcard(string hostIp) => hostIp is "" or "0.0.0.0" or "::";

    internal static string FormatEndpoint(string host, int port) =>
        host.Contains(':', StringComparison.Ordinal) ? $"[{host}]:{port}" : $"{host}:{port}";

    /// <summary>Rule (a): the upstream is an address of the host and a port this container publishes there.</summary>
    private static Verdict? HostPort(Context context, HostInventory host, ContainerInfo container, Endpoint upstream)
    {
        var bindings = container.Ports
            .Where(p => p.HostPort == upstream.Port && string.Equals(p.Protocol, "tcp", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (bindings.Count == 0)
        {
            return null;
        }

        if (IsLoopback(upstream.Host) || upstream.Host == DockerHost)
        {
            return LocalUpstream(context, host, bindings, upstream.Host);
        }

        var isHostAddress = host.Addresses.Any(a => NormalizeAddress(a) == upstream.Host);
        return isHostAddress && bindings.Any(b => IsWildcard(b.HostIp) || NormalizeAddress(b.HostIp) == upstream.Host)
            ? Verdict.Exact
            : null;
    }

    /// <summary>
    /// A container Docker couldn't inspect has unknown ports and networks, so any upstream may be it, unless the upstream
    /// is an address of another host only.
    /// </summary>
    private static Verdict? NotInspected(Context context, HostInventory host, ContainerInfo container, Endpoint upstream)
    {
        bool IsAddressOf(HostInventory h) => h.Addresses.Any(a => NormalizeAddress(a) == upstream.Host);
        if (!IsAddressOf(host) && context.Hosts.Any(h => h != host && IsAddressOf(h)))
        {
            return null;
        }

        // Loopback and host.docker.internal mean the edge's host; a container elsewhere can't be behind them.
        if ((IsLoopback(upstream.Host) || upstream.Host == DockerHost) && context.Edges.Count > 0 && !context.Edges.ContainsKey(host))
        {
            return null;
        }

        return new Verdict($"Rigging couldn't inspect {AppGrouping.ContainerName(container)}, so it can't tell whether this route points at it");
    }

    /// <summary><c>localhost</c>, loopback IPs and <c>host.docker.internal</c> mean "the edge's host" only in some setups.</summary>
    private static Verdict? LocalUpstream(Context context, HostInventory host, List<PortBinding> bindings, string upstreamHost)
    {
        if (context.Edges.Count > 0 && !context.Edges.ContainsKey(host))
        {
            return null;
        }

        var isDockerHost = upstreamHost == DockerHost;
        if (!isDockerHost && !bindings.Any(b => IsWildcard(b.HostIp) || b.IsLoopback))
        {
            return null;
        }

        if (!context.Edges.TryGetValue(host, out var edge))
        {
            return new Verdict("Rigging doesn't know which host HomePort's edge runs on");
        }

        if (isDockerHost)
        {
            return bindings.Any(b => IsWildcard(b.HostIp))
                ? Verdict.Exact
                : new Verdict($"this app's port is bound to {bindings[0].HostIp} only, which {DockerHost} may not reach");
        }

        return edge switch
        {
            null => new Verdict($"Rigging doesn't know HomePort's edge container, so {upstreamHost} may not mean this host"),
            { Risk.HostNetwork: true } => Verdict.Exact,
            _ => new Verdict($"HomePort's edge isn't on the host network, so {upstreamHost} means its own container"),
        };
    }

    /// <summary>Rule (b): the upstream is a name of this container on a network the edge container shares.</summary>
    private static Verdict? Name(Context context, HostInventory host, ContainerInfo container, Endpoint upstream)
    {
        var networks = container.Networks.Where(IsUserNetwork).ToList();
        if (!Names(container, networks).Contains(upstream.Host))
        {
            return null;
        }

        if (!context.Edges.TryGetValue(host, out var edge))
        {
            return new Verdict(context.Edges.Count == 0
                ? "the name matches this app, but Rigging doesn't know which host HomePort's edge runs on"
                : "the name matches this app, but it isn't on the host HomePort's edge runs on");
        }

        if (edge is null)
        {
            return new Verdict("the name matches this app, but Rigging doesn't know HomePort's edge container");
        }

        var edgeNetworks = edge.Networks.Where(IsUserNetwork).Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var shared = networks.Where(n => edgeNetworks.Contains(n.Name)).ToList();
        if (!Names(container, shared).Contains(upstream.Host))
        {
            return new Verdict("the name matches this app, but not on a network HomePort's edge is on");
        }

        return ContainerPorts(container, context.Index).Contains(upstream.Port)
            ? Verdict.Exact
            : new Verdict("the name matches this app but Rigging can't confirm the port");
    }

    /// <summary>The names other containers can use for this one on these networks: its name, service and aliases.</summary>
    private static HashSet<string> Names(ContainerInfo container, List<NetworkAttachment> networks)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        if (networks.Count == 0)
        {
            return names;
        }

        names.Add(AppGrouping.ContainerName(container).ToLowerInvariant());
        if (container.Compose?.Service is { Length: > 0 } service)
        {
            names.Add(service.ToLowerInvariant());
        }

        foreach (var alias in networks.SelectMany(n => n.Aliases))
        {
            names.Add(alias.ToLowerInvariant());
        }

        return names;
    }

    /// <summary>Container ports Rigging knows: published ones, plus the index's web port for a recognised image.</summary>
    private static HashSet<int> ContainerPorts(ContainerInfo container, KnownAppIndex index)
    {
        var ports = container.Ports.Select(p => p.ContainerPort).ToHashSet();
        if (index.Match(container.Image.Reference)?.HttpPort is { } httpPort)
        {
            ports.Add(httpPort);
        }

        return ports;
    }

    /// <summary>The configured edge container, or the one container the index recognises as HomePort.</summary>
    private static ContainerInfo? FindEdgeContainer(HostInventory host, KnownAppIndex index)
    {
        var containers = host.Snapshot.Containers;
        if (host.EdgeContainer is { Length: > 0 } wanted)
        {
            var name = wanted.TrimStart('/');
            return containers.FirstOrDefault(c =>
                c.Id == wanted
                || (wanted.Length >= 12 && c.Id.StartsWith(wanted, StringComparison.Ordinal))
                || AppGrouping.ContainerName(c) == name);
        }

        var homePorts = containers.Where(c => index.Match(c.Image.Reference)?.Id == HomePortId).ToList();
        return homePorts.Count == 1 ? homePorts[0] : null;
    }

    private static bool IsUserNetwork(NetworkAttachment network) => network.Name is not ("bridge" or "host" or "none");

    private static bool IsLoopback(string host) =>
        host == "localhost" || (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip));

    internal readonly record struct Endpoint(string Host, int Port);

    /// <summary>A possible match: exact when <see cref="Doubt"/> is null, otherwise why it can't be confirmed.</summary>
    private sealed record Verdict(string? Doubt)
    {
        public static readonly Verdict Exact = new((string?)null);
    }

    private sealed record Context(Dictionary<HostInventory, ContainerInfo?> Edges, KnownAppIndex Index, IReadOnlyList<HostInventory> Hosts);
}
