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

/// <param name="Doubt">For an unknown match to one app: why it can't be confirmed, so routes with the same doubt can be told together.</param>
/// <param name="EdgeUnknown">It's unknown because HomePort's edge container on this host isn't known: naming it on the host page settles it.</param>
internal sealed record GateMatch(GateApp Gate, GateMatchKind Kind, string Reason, string? Doubt = null, bool EdgeUnknown = false);

/// <summary>
/// Finds which gate apps point at which app (docs/design.md §6.2, Address). An upstream matches an app exactly when it
/// is certainly one of the app's endpoints: (a) an address of the app's host plus a TCP port published on a binding
/// that covers that address, (b) on the edge's host, a container name or alias on a network the edge container
/// shares, or (c) the container's own address on such a network, plus a TCP container port the inventory shows
/// published or exposed (the index's usual port is only a hint). Loopback and <c>host.docker.internal</c> upstreams
/// count only when the edge is known well enough to say what they mean. Anything less certain, and any upstream that
/// fits two apps, is unknown for every app it might be. Upstreams that can't be parsed are ignored; the HomePort parser
/// refuses whole answers that contain one. A container Docker couldn't inspect may be behind any upstream that can
/// reach its host, so it makes each of those unknown.
/// </summary>
internal static class EndpointMatcher
{
    private const string HomePortId = "homeport";
    private const string DockerHost = "host.docker.internal";

    public static Dictionary<HostedApp, List<GateMatch>> Match(
        IReadOnlyList<HostedApp> apps, IReadOnlyList<GateApp> gateApps, KnownAppIndex index)
    {
        var result = apps.ToDictionary(a => a, _ => new List<GateMatch>());
        var hosts = apps.Select(a => a.Host).Distinct().ToList();
        var edges = hosts.Where(h => h.IsEdgeHost).ToDictionary(h => h, h => FindEdgeContainer(h, index));
        var hostAddresses = hosts.SelectMany(h => h.Addresses).Select(NormalizeAddress).ToHashSet(StringComparer.Ordinal);
        var context = new Context(edges, index, hostAddresses);
        var noEdge = new Context([], index, hostAddresses);

        foreach (var gate in gateApps)
        {
            if (ParseUpstream(gate.Upstream) is not { } upstream)
            {
                continue;
            }

            var seen = gate.OtherPortal ? noEdge : context;
            var exact = new List<HostedApp>();
            var doubtful = new List<(HostedApp App, Verdict Doubt)>();
            foreach (var app in apps)
            {
                var verdicts = app.App.Containers
                    .SelectMany(c => c.Inspected
                        ? new[]
                        {
                            HostPort(seen, app.Host, c, upstream), Name(seen, app.Host, c, upstream),
                            ContainerAddress(seen, app.Host, c, upstream),
                        }
                        : [NotInspected(seen, app.Host, c, upstream)])
                    .OfType<Verdict>()
                    .ToList();
                if (verdicts.Any(v => v.Doubt is null))
                {
                    exact.Add(app);
                }
                else if (verdicts.Count > 0)
                {
                    doubtful.Add((app, verdicts[0]));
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
                        + string.Join("; ", doubtful.Select(d => d.Doubt.Doubt).Distinct(StringComparer.Ordinal));
                var edgeUnknown = doubtful.Any(d => d.Doubt.EdgeUnknown);
                foreach (var app in all)
                {
                    result[app].Add(new GateMatch(gate, GateMatchKind.Unknown, text, EdgeUnknown: edgeUnknown));
                }
            }
            else if (doubtful.Count == 1)
            {
                var (app, doubt) = doubtful[0];
                result[app].Add(new GateMatch(gate, GateMatchKind.Unknown,
                    $"{gate.Host} points at {endpoint}; {doubt.Doubt}", doubt.Doubt, doubt.EdgeUnknown));
            }
        }

        return result;
    }

    /// <summary>
    /// Whether an address Rigging itself uses reaches this container, by its name on a network, its address on one, or a
    /// port it publishes on the host: yes, no, or null when the inventory can't say.
    /// </summary>
    internal static bool? LeadsTo(ContainerInfo container, Endpoint address, IReadOnlyList<string> hostAddresses)
    {
        if (!IsReservedName(address.Host) && Names(container, [.. container.Networks.Where(IsUserNetwork)]).Contains(address.Host))
        {
            return true;
        }

        if (IPAddress.TryParse(address.Host, out var ip) && !IPAddress.IsLoopback(ip) && container.Networks.Any(n =>
            new[] { n.IpAddress, n.Ipv6Address }.Any(a => a is not null && NormalizeAddress(a) == address.Host)))
        {
            return true;
        }

        var bindings = container.Ports.Where(p => p.HostPort == address.Port && IsTcp(p)).ToList();
        var local = IsLoopback(address.Host) || address.Host == DockerHost;
        if (bindings.Count == 0 || (!local && !hostAddresses.Any(a => NormalizeAddress(a) == address.Host)))
        {
            return false;
        }

        return Coverage(bindings, address.Host, loopbackMaybe: address.Host == DockerHost) switch
        {
            null => false,
            { Doubt: null } => true,
            _ => null,
        };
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

    /// <summary>
    /// Lower case, no brackets or trailing dot; IP addresses in their canonical form, with an IPv4-mapped IPv6 address
    /// (<c>::ffff:10.0.0.5</c>) as the IPv4 address it reaches.
    /// </summary>
    public static string NormalizeAddress(string address)
    {
        var text = address.Trim().Trim('[', ']').TrimEnd('.');
        return IPAddress.TryParse(text, out var ip) ? (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString() : text.ToLowerInvariant();
    }

    internal static string FormatEndpoint(string host, int port) =>
        host.Contains(':', StringComparison.Ordinal) ? $"[{host}]:{port}" : $"{host}:{port}";

    /// <summary>Rule (a): the upstream is an address of the host and a port this container publishes there.</summary>
    private static Verdict? HostPort(Context context, HostInventory host, ContainerInfo container, Endpoint upstream)
    {
        var bindings = container.Ports.Where(p => p.HostPort == upstream.Port && IsTcp(p)).ToList();
        if (bindings.Count == 0)
        {
            return null;
        }

        if (IsLoopback(upstream.Host) || upstream.Host == DockerHost)
        {
            return LocalUpstream(context, host, bindings, upstream.Host);
        }

        return host.Addresses.Any(a => NormalizeAddress(a) == upstream.Host)
            ? Coverage(bindings, upstream.Host, loopbackMaybe: false)
            : null;
    }

    /// <summary>
    /// A container Docker couldn't inspect has unknown ports and networks, so any upstream that could reach it may be it.
    /// Upstreams that can't reach its host are left out, by the same rules the inspected path follows.
    /// </summary>
    private static Verdict? NotInspected(Context context, HostInventory host, ContainerInfo container, Endpoint upstream)
    {
        bool IsAddressOf(HostInventory h) => h.Addresses.Any(a => NormalizeAddress(a) == upstream.Host);

        // Loopback and host.docker.internal mean the edge's host; a container elsewhere can't be behind them.
        if (IsLoopback(upstream.Host) || upstream.Host == DockerHost)
        {
            if (context.Edges.Count > 0 && !context.Edges.ContainsKey(host))
            {
                return null;
            }
        }
        else if (IPAddress.TryParse(upstream.Host, out _) && !IsAddressOf(host))
        {
            // An IP literal is never a container name. One that isn't this host's address reaches it only as a
            // container's address on a network the edge shares (rule c), so only on the edge's host, and never when
            // it's another host's address. A host name can't be ruled out the same way, even one listed for another
            // host: it may also be an alias here.
            if (!context.Edges.ContainsKey(host) || context.HostAddresses.Contains(upstream.Host))
            {
                return null;
            }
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
        if (Coverage(bindings, upstreamHost, loopbackMaybe: isDockerHost) is not { } coverage)
        {
            return null;
        }

        if (!context.Edges.TryGetValue(host, out var edge))
        {
            return new Verdict("Rigging doesn't know which host HomePort's edge runs on");
        }

        if (isDockerHost)
        {
            return edge is null
                ? new Verdict($"Rigging doesn't know HomePort's edge container, so {upstreamHost} may not mean this host", EdgeUnknown: true)
                : coverage;
        }

        return edge switch
        {
            null => new Verdict($"Rigging doesn't know HomePort's edge container, so {upstreamHost} may not mean this host", EdgeUnknown: true),
            { Risk.HostNetwork: true } => coverage,
            _ => new Verdict($"HomePort's edge isn't on the host network, so {upstreamHost} means its own container"),
        };
    }

    /// <summary>
    /// Whether these bindings certainly cover the upstream address. <c>0.0.0.0</c> covers IPv4 and <c>::</c> IPv6
    /// only (dual stack isn't confirmed); a specific address covers only itself. <c>localhost</c> may be 127.0.0.1 or
    /// ::1, and any other name may be either family, so all of its possible addresses must be covered. Exact when
    /// covered, a doubt when perhaps, null when certainly not.
    /// </summary>
    private static Verdict? Coverage(List<PortBinding> bindings, string upstreamHost, bool loopbackMaybe)
    {
        var bound = string.Join(", ", bindings.Select(b => BoundAddress(b.HostIp)).Distinct(StringComparer.Ordinal));
        var doubt = new Verdict($"this app's port is bound to {bound} only, which may not cover {upstreamHost}");

        IPAddress[]? targets = IsLocalhostName(upstreamHost) ? [IPAddress.Loopback, IPAddress.IPv6Loopback]
            : IPAddress.TryParse(upstreamHost, out var ip) ? [ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip]
            : null;
        if (targets is null)
        {
            var addresses = bindings.Select(b => BoundAddress(b.HostIp)).ToHashSet(StringComparer.Ordinal);
            if (addresses.Contains("0.0.0.0") && addresses.Contains("::"))
            {
                return Verdict.Exact;
            }

            return bindings.Any(b => loopbackMaybe || !b.IsLoopback) ? doubt : null;
        }

        var covered = targets.Select(t => bindings.Max(b => Covers(b.HostIp, t))).ToList();
        return covered.All(c => c == Cover.Yes) ? Verdict.Exact
            : covered.Any(c => c != Cover.No) ? doubt
            : null;
    }

    private static Cover Covers(string hostIp, IPAddress target) => BoundAddress(hostIp) switch
    {
        "0.0.0.0" => target.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? Cover.Yes : Cover.Maybe,
        "::" => target.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? Cover.Yes : Cover.Maybe,
        var address => address == NormalizeAddress(target.ToString()) ? Cover.Yes : Cover.No,
    };

    /// <summary>Docker writes an empty host IP for "every IPv4 address" in older versions.</summary>
    private static string BoundAddress(string hostIp) => hostIp.Length == 0 ? "0.0.0.0" : NormalizeAddress(hostIp);

    private static bool IsTcp(PortBinding port) => string.Equals(port.Protocol, "tcp", StringComparison.OrdinalIgnoreCase);

    /// <summary>Rule (b): the upstream is a name of this container on a network the edge container shares.</summary>
    private static Verdict? Name(Context context, HostInventory host, ContainerInfo container, Endpoint upstream)
    {
        // Local names and IP literals mean an address, never a container, even if someone made one an alias.
        if (IsReservedName(upstream.Host))
        {
            return null;
        }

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
            return new Verdict("the name matches this app, but Rigging doesn't know HomePort's edge container", EdgeUnknown: true);
        }

        var edgeNetworks = edge.Networks.Where(IsUserNetwork).Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var shared = networks.Where(n => edgeNetworks.Contains(n.Name)).ToList();
        if (!Names(container, shared).Contains(upstream.Host))
        {
            return new Verdict("the name matches this app, but not on a network HomePort's edge is on");
        }

        return PortVerdict(context, container, upstream.Port, "the name matches this app");
    }

    /// <summary>
    /// Rule (c): the upstream is this container's address on a network the edge container shares. Docker gives out the
    /// same private addresses on every host, so a match on a host the edge isn't on is no evidence at all.
    /// </summary>
    private static Verdict? ContainerAddress(Context context, HostInventory host, ContainerInfo container, Endpoint upstream)
    {
        if (!IPAddress.TryParse(upstream.Host, out _) || IsLoopback(upstream.Host))
        {
            return null;
        }

        var networks = container.Networks
            .Where(n => n.Name is not ("host" or "none") && (Is(n.IpAddress, upstream.Host) || Is(n.Ipv6Address, upstream.Host)))
            .ToList();
        if (networks.Count == 0)
        {
            return null;
        }

        const string what = "the address is this app's on a Docker network";
        if (!context.Edges.TryGetValue(host, out var edge))
        {
            return context.Edges.Count == 0
                ? new Verdict($"{what}, but Rigging doesn't know which host HomePort's edge runs on")
                : null;
        }

        if (edge is null)
        {
            return new Verdict($"{what}, but Rigging doesn't know HomePort's edge container", EdgeUnknown: true);
        }

        var edgeNetworks = edge.Networks.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var shared = networks.Where(n => edgeNetworks.Contains(n.Name)).ToList();
        if (shared.Count == 0)
        {
            return new Verdict(edge.Risk.HostNetwork
                ? $"{what}; HomePort's edge is on the host network, which may or may not reach it"
                : $"{what} HomePort's edge isn't on");
        }

        // Containers on the default bridge reach each other by address only when Docker allows it (icc), which isn't reported.
        return shared.All(n => n.IsDefaultBridge)
            ? new Verdict($"{what}, but on Docker's default bridge, which may not let HomePort's edge reach it")
            : PortVerdict(context, container, upstream.Port, what);

        static bool Is(string? address, string upstreamHost) => address is not null && NormalizeAddress(address) == upstreamHost;
    }

    /// <summary>Exact when the inventory confirms the container port, otherwise why it can't be confirmed.</summary>
    private static Verdict PortVerdict(Context context, ContainerInfo container, int port, string what)
    {
        if (ConfirmedContainerPorts(container).Contains(port))
        {
            return Verdict.Exact;
        }

        // The index's usual web port is only a hint: an exact match needs the port seen in the inventory.
        return context.Index.Match(container.Image.Reference)?.HttpPort == port
            ? new Verdict($"{what} and port {port} is its usual one, but the inventory doesn't confirm the port")
            : new Verdict($"{what} but Rigging can't confirm the port");
    }

    /// <summary>
    /// The names other containers can use for this one on these networks: its name and the aliases Docker reports.
    /// (A Compose service name is only an alias where Docker lists it, so it isn't added separately.)
    /// </summary>
    private static HashSet<string> Names(ContainerInfo container, List<NetworkAttachment> networks)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        if (networks.Count == 0)
        {
            return names;
        }

        names.Add(AppGrouping.ContainerName(container).ToLowerInvariant());
        foreach (var alias in networks.SelectMany(n => n.Aliases))
        {
            names.Add(alias.ToLowerInvariant());
        }

        return names;
    }

    /// <summary>
    /// Container ports the inventory confirms: TCP ports it publishes or exposes. Either way the app listens there, as
    /// far as its image says; a port it only publishes over UDP is no evidence for an HTTP upstream.
    /// </summary>
    private static HashSet<int> ConfirmedContainerPorts(ContainerInfo container) =>
        [.. container.Ports.Where(IsTcp).Select(p => p.ContainerPort),
            .. container.ExposedPorts.Where(p => string.Equals(p.Protocol, "tcp", StringComparison.OrdinalIgnoreCase)).Select(p => p.Port)];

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
        IsLocalhostName(host) || (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip));

    /// <summary><c>localhost</c> and every name under it are loopback by definition (RFC 6761).</summary>
    private static bool IsLocalhostName(string host) =>
        host == "localhost" || host.EndsWith(".localhost", StringComparison.Ordinal);

    /// <summary>Names that always mean an address: localhost names, <c>host.docker.internal</c> and IP literals.</summary>
    private static bool IsReservedName(string host) =>
        IsLocalhostName(host) || host == DockerHost || IPAddress.TryParse(host, out _);

    internal readonly record struct Endpoint(string Host, int Port);

    private enum Cover { No, Maybe, Yes }

    /// <summary>
    /// A possible match: exact when <see cref="Doubt"/> is null, otherwise why it can't be confirmed.
    /// <see cref="EdgeUnknown"/>: the doubt is that HomePort's edge container isn't known.
    /// </summary>
    private sealed record Verdict(string? Doubt, bool EdgeUnknown = false)
    {
        public static readonly Verdict Exact = new((string?)null);
    }

    private sealed record Context(Dictionary<HostInventory, ContainerInfo?> Edges, KnownAppIndex Index, HashSet<string> HostAddresses);
}
