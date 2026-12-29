using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Rigging.Contracts;
using Rigging.Web.HomePort;

namespace Rigging.Web.Wiring;

/// <summary>What the Wire form starts with. Only ever suggestions; the admin can change each.</summary>
public static partial class WiringDefaults
{
    public const string FallbackImage = "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/docker.svg";

    /// <summary><c>&lt;app&gt;.&lt;domain&gt;</c>, the domain taken from the first address that has one.</summary>
    public static string Host(string app, params Uri?[] addresses)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(addresses);
        var label = NotLabel().Replace(app.ToLowerInvariant(), "-").Trim('-');
        foreach (var address in addresses)
        {
            if (address is { HostNameType: UriHostNameType.Dns } && address.IdnHost.TrimEnd('.').Split('.') is { Length: >= 2 } parts)
            {
                return $"{label}.{string.Join('.', parts.Length > 2 ? parts[1..] : parts)}".ToLowerInvariant();
            }
        }

        return "";
    }

    /// <summary>
    /// The app's published TCP port (the well-known web port's when there are several) on the host's LAN address; empty
    /// when either isn't known. The app's page shows it; wiring uses <see cref="UpstreamPicker"/>.
    /// </summary>
    public static string Upstream(IReadOnlyList<ContainerInfo> containers, IReadOnlyList<string> addresses, int? httpPort)
    {
        ArgumentNullException.ThrowIfNull(containers);
        ArgumentNullException.ThrowIfNull(addresses);
        var port = containers.SelectMany(c => c.Ports)
            .Where(p => p.Protocol == "tcp" && !p.IsLoopback)
            .OrderBy(p => p.ContainerPort == httpPort ? 0 : 1).ThenBy(p => p.HostPort)
            .FirstOrDefault();

        // A port bound to one address is only reachable there.
        var bound = port is not null && IPAddress.TryParse(port.HostIp, out var ip)
            && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any)
                ? port.HostIp
                : null;
        var address = bound
            ?? addresses.FirstOrDefault(a => IPAddress.TryParse(a, out var lan) && lan.AddressFamily == AddressFamily.InterNetwork
                && !IPAddress.IsLoopback(lan))
            ?? addresses.FirstOrDefault(a => a != "localhost");
        var number = port?.HostPort ?? (containers.Any(c => c.Risk.HostNetwork) ? httpPort : null);
        if (address is null || number is null)
        {
            return "";
        }

        var scheme = port?.ContainerPort is 443 or 8443 ? "https" : "http";
        var host = address.Contains(':', StringComparison.Ordinal) ? $"[{address}]" : address;
        return HomePortJson.SafeUrl($"{scheme}://{host}:{number}", requirePort: true) ?? "";
    }

    [GeneratedRegex("[^a-z0-9]+")]
    private static partial Regex NotLabel();
}
