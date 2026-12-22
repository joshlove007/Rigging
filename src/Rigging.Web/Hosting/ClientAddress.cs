using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Rigging.Web.Hosting;

/// <summary>
/// The key for "one client" in rate limits and audit grouping: an IPv4 address as itself, an IPv6 address by its /64,
/// since one home or VM usually gets a whole /64 and can rotate through it.
/// </summary>
internal static class ClientAddress
{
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
        return string.Create(CultureInfo.InvariantCulture,
            $"{bytes[0] << 8 | bytes[1]:x}:{bytes[2] << 8 | bytes[3]:x}:{bytes[4] << 8 | bytes[5]:x}:{bytes[6] << 8 | bytes[7]:x}::/64");
    }
}
