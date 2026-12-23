using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Rigging.Web.Hosting;

/// <summary>
/// The key for "one client" in rate limits and audit grouping: an IPv4 address as itself, an IPv6 address by its /64,
/// since one home or VM usually gets a whole /64 and can rotate through it. Also whether the request's client address
/// was verified (<see cref="TrustedProxies.Resolve"/>).
/// </summary>
internal static class ClientAddress
{
    private sealed record Resolved(IPAddress? Address, bool Verified);

    internal static void Set(HttpContext context, IPAddress? address, bool verified) =>
        context.Features.Set(new Resolved(address, verified));

    /// <summary>
    /// Whether the client address is known for sure: the TCP peer with no proxy in between, or the first address a trusted
    /// proxy chain vouched for. False for an address that couldn't be resolved, and when the resolver didn't run.
    /// </summary>
    public static bool IsVerified(HttpContext context) =>
        context.Features.Get<Resolved>() is { Verified: true, Address: not null } resolved &&
        resolved.Address.Equals(Plain(context.Connection.RemoteIpAddress));

    private static IPAddress? Plain(IPAddress? address) => address is { IsIPv4MappedToIPv6: true } ? address.MapToIPv4() : address;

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
