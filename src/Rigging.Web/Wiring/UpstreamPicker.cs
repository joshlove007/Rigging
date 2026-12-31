using System.Net;
using System.Net.Sockets;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Wiring;

/// <summary>Why no upstream could be picked, so the page can offer the right fix.</summary>
public enum UpstreamGap { None, LoopbackOnly, NoLanAddress, NoPort }

/// <summary>The upstream Rigging would use, or null, and a sentence saying why.</summary>
public sealed record UpstreamChoice(string? Upstream, string Note, UpstreamGap Gap = UpstreamGap.None);

/// <summary>One service of a compose project, as something Rig could open.</summary>
/// <param name="Choice">Where it would be reached on its own; no upstream when it can't be opened.</param>
/// <param name="Web">It has the port a web page usually has, or its image says it's a web app.</param>
public sealed record RigService(string Name, UpstreamChoice Choice, bool Web);

/// <summary>A URL Rigging knows, and which container on a host would serve it.</summary>
internal sealed record KnownService(Uri Url, Func<ContainerInfo, bool> IsServedBy);

/// <summary>
/// Picks where HomePort's gate should send an app's requests: its published port on the host's LAN address, else its
/// container name on a network HomePort shares.
/// </summary>
public static class UpstreamPicker
{
    private static readonly int[] WebPorts = [80, 443, 8080, 8443, 3000, 5000, 8000, 8081];

    // Databases, mail, SSH and the like: never where a gate route goes.
    private static readonly int[] NotWebPorts =
        [21, 22, 23, 25, 53, 110, 143, 389, 445, 465, 587, 636, 993, 995, 1433, 3306, 5432, 5672, 6379, 11211, 27017];

    public static UpstreamChoice Pick(
        IReadOnlyList<ContainerInfo> app, IReadOnlyList<ContainerInfo> host, HostWiring wiring,
        IReadOnlyList<string> inferredAddresses, int? httpPort, KnownAppIndex? index = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(wiring);
        ArgumentNullException.ThrowIfNull(inferredAddresses);
        index ??= KnownAppIndex.Default;

        var lan = wiring.Addresses.FirstOrDefault(IsLanAddress)
            ?? wiring.Addresses.FirstOrDefault(a => a != "localhost" && !IsLoopbackText(a))
            ?? (inferredAddresses.Count > 0 ? inferredAddresses[0] : null);

        var published = app
            .SelectMany(c => c.Ports.Where(p => p.Protocol == "tcp").Select(p => (Container: c, Port: p)))
            .Where(x => x.Port.ContainerPort == httpPort || !NotWebPorts.Contains(x.Port.ContainerPort))
            .OrderBy(x => Rank(x.Port.ContainerPort, httpPort))
            .ThenBy(x => index.Match(x.Container.Image.Reference) is null ? 1 : 0)
            .ThenBy(x => x.Port.HostPort)
            .ToList();

        var reachable = published.Where(x => !x.Port.IsLoopback).ToList();
        if (Published(reachable.Where(x => Rank(x.Port.ContainerPort, httpPort) < 2), lan) is { } web)
        {
            return web;
        }

        // Only a web listener of the container that's on the host's network: a sidecar there says nothing about the rest.
        if (lan is not null && HostPort(app, httpPort, index) is { } hostPort && Url(Scheme(hostPort), lan, hostPort) is { } direct)
        {
            return new(direct, $"The app uses the host's network, so it listens on {lan}:{hostPort}.");
        }

        // A web port on the shared network beats a published port that may not speak HTTP.
        var shared = SharedNetwork(app, host, wiring, httpPort, index);
        if (shared is { Web: true })
        {
            return shared.Value.Choice;
        }

        if (Published(reachable, lan) is { } other)
        {
            return other;
        }

        if (shared is { } fallback)
        {
            return fallback.Choice;
        }

        if (published.Count > 0 && published.All(x => x.Port.IsLoopback))
        {
            var ports = published.Select(x => x.Port.HostPort).Distinct().ToList();
            var (subject, them) = ports.Count == 1
                ? ($"Port {ports[0]} is", "it")
                : ($"Ports {string.Join(", ", ports.Take(ports.Count - 1))} and {ports[^1]} are", "one");
            return new(null, $"{subject} published on 127.0.0.1 only, so nothing outside this host can reach it. " +
                $"Publish {them} on the LAN, or put the app on a network HomePort is on.", UpstreamGap.LoopbackOnly);
        }

        if (published.Count > 0 || app.Any(c => c.Risk.HostNetwork))
        {
            return new(null, "Rigging doesn't know this host's LAN address. Set it on Hosts.", UpstreamGap.NoLanAddress);
        }

        return new(null, "The app publishes no port and shares no network with HomePort. Publish its port, or add it to HomePort's network.",
            UpstreamGap.NoPort);
    }

    /// <summary>
    /// The services of a compose project with several, each picked as if it were the app: the ones that can be opened
    /// first, web-looking before the rest. Empty for anything with one service.
    /// </summary>
    public static IReadOnlyList<RigService> Services(
        IReadOnlyList<ContainerInfo> app, IReadOnlyList<ContainerInfo> host, HostWiring wiring,
        IReadOnlyList<string> inferredAddresses, KnownAppIndex? index = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        index ??= KnownAppIndex.Default;
        var services = app.Where(c => c.Compose is not null).GroupBy(c => c.Compose!.Service, StringComparer.Ordinal).ToList();
        if (services.Count < 2)
        {
            return [];
        }

        return [.. services
            .Select(g =>
            {
                List<ContainerInfo> containers = [.. g];
                var known = containers.Select(c => index.Match(c.Image.Reference)?.HttpPort).FirstOrDefault(p => p is not null);
                var web = known is not null || containers.Any(c =>
                    c.Ports.Where(p => p.Protocol == "tcp").Select(p => p.ContainerPort)
                        .Concat(c.ExposedPorts.Where(p => p.Protocol == "tcp").Select(p => p.Port))
                        .Any(WebPorts.Contains));
                return new RigService(g.Key, Pick(containers, host, wiring, inferredAddresses, known, index), web);
            })
            .OrderBy(s => s.Choice.Upstream is null)
            .ThenBy(s => !s.Web)
            .ThenBy(s => s.Name, StringComparer.Ordinal)];
    }

    /// <summary>
    /// Private addresses of the host that Rigging can tell from what it already knows: ports bound to one address, and
    /// URLs it uses that one of the host's own containers serves.
    /// </summary>
    internal static IReadOnlyList<string> InferAddresses(IReadOnlyList<ContainerInfo> host, IReadOnlyList<KnownService> services)
    {
        bool Publishes(ContainerInfo c, int port) => c.Ports.Any(p => p.Protocol == "tcp" && p.HostPort == port && !p.IsLoopback);

        var bound = host.SelectMany(c => c.Ports).Select(p => p.HostIp).Where(IsPrivate);
        var served = services
            .Where(s => IsPrivate(s.Url.Host) && host.Any(c => s.IsServedBy(c) && Publishes(c, s.Url.Port)))
            .Select(s => s.Url.Host);
        return [.. bound.Concat(served).Distinct(StringComparer.Ordinal)];
    }

    private static UpstreamChoice? Published(IEnumerable<(ContainerInfo Container, PortBinding Port)> ports, string? lan)
    {
        foreach (var (_, port) in ports)
        {
            // A port bound to one address is only reachable there.
            var bound = IPAddress.TryParse(port.HostIp, out var ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)
                ? port.HostIp
                : null;
            if ((bound ?? lan) is { } address && Url(Scheme(port.ContainerPort), address, port.HostPort) is { } url)
            {
                return new(url, $"Port {port.HostPort} is published on the host's address {address}.");
            }
        }

        return null;
    }

    /// <param name="Web">Whether the port is the app's usual one or a common web port.</param>
    private static (UpstreamChoice Choice, bool Web)? SharedNetwork(
        IReadOnlyList<ContainerInfo> app, IReadOnlyList<ContainerInfo> host, HostWiring wiring, int? httpPort, KnownAppIndex index)
    {
        ContainerInfo? edge;
        if (wiring.EdgeContainer is { } wanted)
        {
            edge = host.FirstOrDefault(c => c.Name.TrimStart('/') == wanted
                || c.Id == wanted || (wanted.Length >= 12 && c.Id.StartsWith(wanted, StringComparison.Ordinal)));
        }
        else
        {
            var portals = host.Where(c => index.Match(c.Image.Reference)?.Id == "homeport").ToList();
            edge = portals.Count == 1 ? portals[0] : null;
        }

        if (edge is null)
        {
            return null;
        }

        var networks = edge.Networks.Select(n => n.Name).Where(n => n is not ("bridge" or "host" or "none")).ToHashSet(StringComparer.Ordinal);
        (UpstreamChoice Choice, bool Web)? best = null;
        foreach (var container in app.OrderBy(c => index.Match(c.Image.Reference) is null ? 1 : 0))
        {
            if (container.Networks.FirstOrDefault(n => networks.Contains(n.Name)) is not { } network)
            {
                continue;
            }

            var ports = container.Ports.Where(p => p.Protocol == "tcp").Select(p => p.ContainerPort)
                .Concat(container.ExposedPorts.Where(p => p.Protocol == "tcp").Select(p => p.Port))
                .Where(p => p == httpPort || !NotWebPorts.Contains(p))
                .OrderBy(p => Rank(p, httpPort)).ThenBy(p => p)
                .ToList();
            // With no port seen, only this container's own image says where it listens: another's port may not be here.
            var port = ports.Count > 0 ? ports[0] : index.Match(container.Image.Reference)?.HttpPort;
            var name = container.Name.TrimStart('/').ToLowerInvariant();
            if (port is { } number && Url(Scheme(number), name, number) is { } url)
            {
                var web = Rank(number, httpPort) < 2;
                var choice = new UpstreamChoice(url, $"HomePort reaches {name} on the shared network {network.Name}.");
                if (web)
                {
                    return (choice, true);
                }

                best ??= (choice, false);
            }
        }

        return best;
    }

    private static int? HostPort(IReadOnlyList<ContainerInfo> app, int? httpPort, KnownAppIndex index) =>
        app.Where(c => c.Risk.HostNetwork)
            .Select(c => index.Match(c.Image.Reference)?.HttpPort
                ?? c.ExposedPorts.Where(p => p.Protocol == "tcp" && Rank(p.Port, httpPort) < 2)
                    .OrderBy(p => Rank(p.Port, httpPort)).Select(p => (int?)p.Port).FirstOrDefault())
            .FirstOrDefault(p => p is not null);

    private static int Rank(int port, int? httpPort) => port == httpPort ? 0 : WebPorts.Contains(port) ? 1 : 2;

    private static string Scheme(int containerPort) => containerPort is 443 or 8443 ? "https" : "http";

    private static string? Url(string scheme, string host, int port)
    {
        var text = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host;
        return HomePortJson.SafeUrl($"{scheme}://{text}:{port}", requirePort: true);
    }

    private static bool IsLanAddress(string address) =>
        IPAddress.TryParse(address, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ip);

    private static bool IsLoopbackText(string address) => IPAddress.TryParse(address, out var ip) && IPAddress.IsLoopback(ip);

    private static bool IsPrivate(string address)
    {
        if (!IPAddress.TryParse(address, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var b = ip.GetAddressBytes();
        return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168);
    }
}
