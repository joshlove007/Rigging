using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Rigging.Web.Hosting;

/// <summary>
/// The key that groups requests from one client for rate limits and quotas. One IPv6 host usually owns a whole /64,
/// so IPv6 addresses are grouped by their /64; IPv4-mapped IPv6 addresses count as the IPv4 address.
/// </summary>
internal static class ClientAddress
{
    /// <summary>"192.0.2.7", "2001:db8:0:1::/64", or "unknown" when there's no address.</summary>
    public static string Key(IPAddress? ip)
    {
        if (ip is null)
        {
            return "unknown";
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return ip.ToString();
        }

        var bytes = ip.GetAddressBytes();
        var hextets = Enumerable.Range(0, 4)
            .Select(i => ((bytes[2 * i] << 8) | bytes[(2 * i) + 1]).ToString("x", CultureInfo.InvariantCulture));
        return string.Join(':', hextets) + "::/64";
    }
}
