using System.Net;
using System.Net.Sockets;

namespace Rigging.Contracts;

/// <summary>What counts as a host's LAN address: a private IPv4 one (RFC 1918).</summary>
public static class LanAddresses
{
    /// <summary>More than this from one host is noise.</summary>
    public const int Max = 4;

    private static readonly IPNetwork[] Private =
        [IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.168.0.0/16")];

    public static bool IsLan(IPAddress address) => address is { AddressFamily: AddressFamily.InterNetwork }
        && Private.Any(n => n.Contains(address));

    /// <summary>The LAN addresses in <paramref name="texts"/>, written plainly, once each, at most <see cref="Max"/>.</summary>
    public static IReadOnlyList<string> Of(IEnumerable<string?> texts) =>
    [
        .. texts.Select(t => IPAddress.TryParse(t, out var ip) && IsLan(ip) && ip.ToString() == t ? t : null)
            .OfType<string>().Distinct(StringComparer.Ordinal).Take(Max),
    ];
}
