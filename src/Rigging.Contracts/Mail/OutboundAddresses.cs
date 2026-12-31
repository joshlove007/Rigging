using System.Net;

namespace Rigging.Contracts.Mail;

/// <summary>
/// Where Rigging and its agents may send things on someone's say-so (profile pictures, alerts): never loopback,
/// link-local, multicast or "this network", and private LAN addresses only when that's allowed.
/// </summary>
internal static class OutboundAddresses
{
    private static readonly IPNetwork[] AlwaysBlocked =
    [
        IPNetwork.Parse("0.0.0.0/8"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("192.0.0.0/24"),
        IPNetwork.Parse("224.0.0.0/3"),
        IPNetwork.Parse("::/127"),
        IPNetwork.Parse("fe80::/10"),
        IPNetwork.Parse("ff00::/8"),
    ];

    private static readonly IPNetwork[] Private =
    [
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("198.18.0.0/15"),
        IPNetwork.Parse("fc00::/7"),
        IPNetwork.Parse("fec0::/10"),
    ];

    public static bool IsAllowed(IPAddress address, bool allowPrivate)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (IPAddress.IsLoopback(address) || AlwaysBlocked.Any(network => network.Contains(address)))
        {
            return false;
        }

        return allowPrivate || !Private.Any(network => network.Contains(address));
    }
}
