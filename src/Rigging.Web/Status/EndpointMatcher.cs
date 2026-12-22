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

    /// <summary>The upstream matches this app and at least one other, or only its name matched; never guessed.</summary>
    Unknown,
}

internal sealed record GateMatch(GateApp Gate, GateMatchKind Kind, string Reason);

/// <summary>
/// Finds which gate apps point at which app (docs/design.md §6.2, Address). An upstream matches an app when it is
/// exactly one of the app's endpoints: (a) an address of the app's host plus a published host port, or (b) a container
/// name or network alias plus a container port. Two different apps matching the same upstream make it unknown for both.
/// </summary>
internal static class EndpointMatcher
{
    public static Dictionary<HostedApp, List<GateMatch>> Match(
        IReadOnlyList<HostedApp> apps, IReadOnlyList<GateApp> gateApps, KnownAppIndex index)
    {
        var result = apps.ToDictionary(a => a, _ => new List<GateMatch>());
        var anyEdge = apps.Any(a => a.Host.EdgeOnThisHost);
        foreach (var gate in gateApps)
        {
            if (ParseUpstream(gate.Upstream) is not { } upstream)
            {
                continue;
            }

            var (host, port) = upstream;

            var exact = new List<HostedApp>();
            var nameOnly = new List<HostedApp>();
            foreach (var app in apps)
            {
                if (app.App.Containers.Any(c => MatchesHostPort(app.Host, c, host, port)))
                {
                    exact.Add(app);
                    continue;
                }

                // Container names and aliases only resolve on the edge's own Docker host.
                if (anyEdge && !app.Host.EdgeOnThisHost)
                {
                    continue;
                }

                var named = app.App.Containers.Where(c => NetworkNames(c).Contains(host)).ToList();
                if (named.Any(c => ContainerPorts(c, index).Contains(port)))
                {
                    exact.Add(app);
                }
                else if (named.Count > 0)
                {
                    nameOnly.Add(app);
                }
            }

            var endpoint = FormatEndpoint(host, port);
            var all = exact.Concat(nameOnly).ToList();
            if (exact.Count == 1 && nameOnly.Count == 0)
            {
                result[exact[0]].Add(new GateMatch(gate, GateMatchKind.Exact, $"{gate.Host} points at {endpoint}"));
            }
            else if (all.Count > 1)
            {
                var names = string.Join(", ", all.Select(a => a.App.Name).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
                foreach (var app in all)
                {
                    result[app].Add(new GateMatch(gate, GateMatchKind.Unknown,
                        $"{gate.Host} points at {endpoint}, which matches more than one app ({names})"));
                }
            }
            else if (nameOnly.Count == 1)
            {
                result[nameOnly[0]].Add(new GateMatch(gate, GateMatchKind.Unknown,
                    $"{gate.Host} points at {endpoint}; the name matches this app but Rigging can't confirm the port"));
            }
        }

        return result;
    }

    /// <summary>Host (lower case, no brackets) and port of an upstream such as <c>http://sonarr:8989</c> or <c>10.0.0.5:80</c>.</summary>
    public static (string Host, int Port)? ParseUpstream(string upstream)
    {
        var text = upstream.Trim();
        if (!Uri.TryCreate(text.Contains("://", StringComparison.Ordinal) ? text : $"http://{text}", UriKind.Absolute, out var uri)
            || uri.HostNameType == UriHostNameType.Unknown || uri.Port <= 0)
        {
            return null;
        }

        return (NormalizeAddress(uri.IdnHost), uri.Port);
    }

    /// <summary>Lower case, no brackets or trailing dot; IP addresses in their canonical form.</summary>
    public static string NormalizeAddress(string address)
    {
        var text = address.Trim().Trim('[', ']').TrimEnd('.');
        return IPAddress.TryParse(text, out var ip) ? ip.ToString() : text.ToLowerInvariant();
    }

    private static bool MatchesHostPort(HostInventory host, ContainerInfo container, string upstreamHost, int port)
    {
        var viaAddress = host.Addresses.Any(a => NormalizeAddress(a) == upstreamHost);
        var viaLoopback = host.EdgeOnThisHost && IsLoopback(upstreamHost);
        var viaDockerHost = host.EdgeOnThisHost && upstreamHost == "host.docker.internal";
        if (!viaAddress && !viaLoopback && !viaDockerHost)
        {
            return false;
        }

        return container.Ports.Any(p =>
            p.HostPort == port
            && string.Equals(p.Protocol, "tcp", StringComparison.OrdinalIgnoreCase)
            && (IsWildcard(p.HostIp)
                || viaDockerHost
                || (viaAddress && NormalizeAddress(p.HostIp) == upstreamHost)
                || (viaLoopback && p.IsLoopback)));
    }

    private static HashSet<string> NetworkNames(ContainerInfo container)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        var userNetworks = container.Networks.Where(n => n.Name is not ("bridge" or "host" or "none")).ToList();
        if (userNetworks.Count == 0)
        {
            return names;
        }

        names.Add(AppGrouping.ContainerName(container).ToLowerInvariant());
        if (container.Compose?.Service is { Length: > 0 } service)
        {
            names.Add(service.ToLowerInvariant());
        }

        foreach (var alias in userNetworks.SelectMany(n => n.Aliases))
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

    internal static bool IsWildcard(string hostIp) => hostIp is "" or "0.0.0.0" or "::";

    private static bool IsLoopback(string host) =>
        host == "localhost" || (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip));

    internal static string FormatEndpoint(string host, int port) =>
        host.Contains(':', StringComparison.Ordinal) ? $"[{host}]:{port}" : $"{host}:{port}";
}
