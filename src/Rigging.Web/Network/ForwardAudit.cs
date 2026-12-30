using System.Net;
using System.Net.Sockets;
using Rigging.Contracts;
using Rigging.Web.Components.Parts;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Network;

/// <summary>A paired host as the port forward audit sees it.</summary>
/// <param name="Addresses">Its LAN addresses, as typed on its page.</param>
/// <param name="Guessed">The address of the one device the router knows by the host's name. Devices name themselves.</param>
public sealed record LanHost(
    string Id, string Name, IReadOnlyList<string> Addresses, IReadOnlyList<ContainerInfo> Containers, string? EdgeContainer = null,
    string? Guessed = null)
{
    public bool Has(string address) => address == Guessed || Addresses.Contains(address);
}

/// <summary>Something risky about one port forward.</summary>
public sealed record ForwardFinding(Tone Tone, string ForwardId, string Title, string Detail);

/// <summary>Port 443 isn't forwarded and there's a reverse proxy it could go to.</summary>
/// <param name="Forward">The forward to add, or null when the host's LAN address isn't known.</param>
/// <param name="Guessed">The address comes from a device's name, so the admin should check it.</param>
public sealed record ProxySuggestion(string Proxy, string HostId, string HostName, PortForwardSpec? Forward, bool Guessed = false);

/// <summary>Reads port forwards against what runs on the hosts, and says what looks risky.</summary>
public static class ForwardAudit
{
    private const int WideRange = 20;

    private static readonly (int Port, string What, Tone Tone)[] Sensitive =
    [
        (2375, "the Docker API, which is full control of the host", Tone.Bad),
        (2376, "the Docker API, which is full control of the host", Tone.Bad),
        (23, "Telnet, which sends passwords unencrypted", Tone.Bad),
        (3389, "Remote Desktop", Tone.Bad),
        (445, "Windows file sharing (SMB)", Tone.Bad),
        (139, "Windows file sharing", Tone.Bad),
        (5900, "VNC remote control", Tone.Bad),
        (22, "SSH", Tone.Bad),
        (21, "FTP, which sends passwords unencrypted", Tone.Bad),
        (3306, "a database (MySQL or MariaDB)", Tone.Bad),
        (5432, "a database (PostgreSQL)", Tone.Bad),
        (6379, "a database (Redis)", Tone.Bad),
        (27017, "a database (MongoDB)", Tone.Bad),
        (1433, "a database (SQL Server)", Tone.Bad),
        (8006, "the Proxmox admin page", Tone.Bad),
        (9000, "an admin page (Portainer uses this port)", Tone.Warn),
        (9443, "an admin page (Portainer uses this port)", Tone.Warn),
        (5000, "a NAS admin page (Synology DSM uses this port)", Tone.Bad),
        (5001, "a NAS admin page (Synology DSM uses this port)", Tone.Bad),
        (8443, "an admin page (UniFi and others use this port)", Tone.Warn),
        (81, "the Nginx Proxy Manager admin page", Tone.Bad),
        (3552, "Arcane, which manages Docker", Tone.Bad),
    ];

    private static readonly HashSet<string> Proxies = new(StringComparer.Ordinal)
    {
        "nginx-proxy-manager", "swag", "traefik", "caddy", "zoraxy", "nginx-proxy", "homeport",
    };

    public static IReadOnlyList<ForwardFinding> Findings(IReadOnlyList<PortForwardInfo> forwards, IReadOnlyList<LanHost> hosts)
    {
        ArgumentNullException.ThrowIfNull(forwards);
        ArgumentNullException.ThrowIfNull(hosts);
        var findings = new List<ForwardFinding>();
        foreach (var info in forwards.Where(f => f.Forward.Enabled))
        {
            var f = info.Forward;
            var limited = !SourceList.IsAny(f.Source);
            var from = limited ? $" Only {f.Source} can connect." : "";
            void Add(Tone tone, string title, string detail) => findings.Add(new(
                limited && tone == Tone.Bad ? Tone.Warn : tone, info.Id, title, detail + from));

            var route = $"Port {f.ExternalPort} on your public address goes to {f.ForwardIp}:{f.ForwardPort}.";
            var targets = Targets(f, hosts).ToList();
            var sensitive = Sensitive.Where(s => PortList.Contains(f.ForwardPort, s.Port) || PortList.Contains(f.ExternalPort, s.Port)
                    || targets.Any(t => ListensFor(t.Host, t.Container, t.ContainerPorts, s.Port)))
                .OrderByDescending(s => s.Tone).FirstOrDefault();
            if (sensitive.What is not null)
            {
                Add(sensitive.Tone, $"\"{f.Name}\" opens {sensitive.What} to the internet",
                    $"{route} Use a VPN for this instead.");
            }

            if (PortList.Contains(f.ExternalPort, 80) || PortList.Contains(f.ForwardPort, 80))
            {
                Add(Tone.Warn, $"\"{f.Name}\" serves plain HTTP",
                    $"{route} Only keep it to redirect to HTTPS or for Let's Encrypt's HTTP check.");
            }

            var width = PortList.Parse(f.ExternalPort)?.Sum(r => r.To - r.From + 1) ?? 0;
            if (width > WideRange)
            {
                Add(Tone.Warn, $"\"{f.Name}\" opens {width} ports", $"{route} Forward only the ports something needs.");
            }

            foreach (var (host, container, _) in targets.Where(t => !IsReverseProxy(t.Container, t.Host)))
            {
                Add(Tone.Warn, $"\"{f.Name}\" exposes the container {Name(container)} directly",
                    $"{route} That's {Name(container)} on {host.Name}, without your reverse proxy's HTTPS or sign-in in front.");
            }
        }

        return [.. findings.OrderByDescending(x => x.Tone)];
    }

    /// <summary>A forward for port 443 to a reverse proxy, when none forwards it yet; null when there's nothing to suggest.</summary>
    public static ProxySuggestion? Suggest443(IReadOnlyList<PortForwardInfo> forwards, IReadOnlyList<LanHost> hosts)
    {
        ArgumentNullException.ThrowIfNull(forwards);
        ArgumentNullException.ThrowIfNull(hosts);
        if (forwards.Any(f => f.Forward.Enabled && PortList.SameProtocol(f.Forward.Protocol, "tcp")
            && PortList.Contains(f.Forward.ExternalPort, 443)))
        {
            return null;
        }

        var best = hosts
            .SelectMany(h => h.Containers
                .Where(c => c.State == ContainerState.Running && IsReverseProxy(c, h))
                .SelectMany(c => c.Ports
                    // By the port inside: a proxy can publish its admin page on the host's 443.
                    .Where(p => p.Protocol == "tcp" && !p.IsLoopback
                        && (p.ContainerPort == 443 || (p.ContainerPort == 8443 && p.HostPort == 443)))
                    .Select(p => (Host: h, Container: c, p.HostPort, Ip: BoundAddress(p) ?? Lan(h)))
                    .Concat(c.Risk.HostNetwork ? [(Host: h, Container: c, HostPort: 443, Ip: Lan(h))] : [])))
            .OrderBy(x => x.Ip is null)
            .ThenBy(x => x.Host.EdgeContainer is { } edge && (edge == Name(x.Container) || x.Container.Id.StartsWith(edge, StringComparison.Ordinal)) ? 0 : 1)
            .ThenBy(x => x.HostPort == 443 ? 0 : 1)
            .FirstOrDefault();
        if (best.Container is null)
        {
            return null;
        }

        var forward = best.Ip is null ? null : new PortForwardSpec(
            $"HTTPS to {Name(best.Container)}", "443", best.Ip,
            best.HostPort.ToString(System.Globalization.CultureInfo.InvariantCulture));
        return new(Name(best.Container), best.Host.Id, best.Host.Name, forward,
            best.Ip is not null && best.Ip == best.Host.Guessed && !best.Host.Addresses.Contains(best.Ip));
    }

    public static bool IsReverseProxy(ContainerInfo container, LanHost host)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(host);
        if (host.EdgeContainer is { } edge && (edge == Name(container) || container.Id.StartsWith(edge, StringComparison.Ordinal)))
        {
            return true;
        }

        return ImageName.TryParse(container.Image.Reference) is { } image
            && Proxies.Contains(image.Path[(image.Path.LastIndexOf('/') + 1)..]);
    }

    // Inside a container, ports such as 5000 or 8443 are often just an app's own; 81 means something on a proxy.
    private static bool ListensFor(LanHost host, ContainerInfo container, IReadOnlyList<int> containerPorts, int port) =>
        containerPorts.Contains(port) && port is not (5000 or 5001 or 8443 or 9000)
        && (port != 81 || IsReverseProxy(container, host));

    /// <summary>The containers a forward lands on: a published port on a host's address, or the container's own LAN address.</summary>
    private static IEnumerable<(LanHost Host, ContainerInfo Container, IReadOnlyList<int> ContainerPorts)> Targets(
        PortForwardSpec f, IReadOnlyList<LanHost> hosts)
    {
        foreach (var host in hosts)
        {
            var onHost = host.Has(f.ForwardIp);
            foreach (var container in host.Containers.Where(c => c.State == ContainerState.Running))
            {
                var published = container.Ports.Where(p => !p.IsLoopback
                        && PortList.Contains(f.ForwardPort, p.HostPort)
                        && PortList.SameProtocol(f.Protocol, p.Protocol)
                        && (BoundAddress(p) is { } bound ? bound == f.ForwardIp : onHost))
                    .Select(p => p.ContainerPort)
                    .ToList();
                if (published.Count > 0 || container.Networks.Any(n => n.IpAddress == f.ForwardIp))
                {
                    yield return (host, container, published);
                }
            }
        }
    }

    // A port bound to one address is only reachable there.
    private static string? BoundAddress(PortBinding port) =>
        IPAddress.TryParse(port.HostIp, out var ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)
            ? port.HostIp
            : null;

    private static string? Lan(LanHost host) =>
        host.Addresses.FirstOrDefault(a => IPAddress.TryParse(a, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork
            && !IPAddress.IsLoopback(ip)) ?? host.Guessed;

    private static string Name(ContainerInfo container) => container.Name.TrimStart('/');
}
