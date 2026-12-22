using System.Net;
using System.Net.Sockets;
using Rigging.Contracts;

namespace Rigging.Web.Status;

/// <summary>
/// A Docker network whose subnet is public address space. <see cref="Suggestion"/> is a private IPv4 range of the same
/// size that no network on the host and none of its known addresses use, or null when there's none to offer (always
/// for IPv6, whose private prefixes should be random).
/// </summary>
public sealed record PublicSubnet(string Network, string Subnet, string? Suggestion);

/// <summary>
/// Finds Docker networks in public address space (docs/design.md §6.2, exposure). Such a network shadows real internet
/// hosts in its range and is easy to mis-scope in firewall rules. Rigging only reports it: it never changes networks.
/// </summary>
public static class PublicSubnets
{
    // Private and special-use space a network may use: RFC 1918, RFC 6598 shared space, loopback, link-local, and
    // IPv6 unique local (fc00::/7) and link-local.
    private static readonly IPNetwork[] Private =
    [
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("::1/128"),
        IPNetwork.Parse("fc00::/7"),
        IPNetwork.Parse("fe80::/10"),
    ];

    // Where a replacement is looked for, in this order. Not 100.64/10: VPNs such as Tailscale use it.
    private static readonly IPNetwork[] Pools =
    [
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("192.168.0.0/16"),
    ];

    // The LAN's mask isn't known, so a host address keeps the /16 around it free.
    private const int HostAddressPrefix = 16;

    /// <summary>True when the whole subnet lies in private or special-use space.</summary>
    public static bool IsPrivate(IPNetwork subnet) =>
        Private.Any(p => p.BaseAddress.AddressFamily == subnet.BaseAddress.AddressFamily
            && subnet.PrefixLength >= p.PrefixLength && p.Contains(subnet.BaseAddress));

    /// <summary>
    /// The public subnets of a host's networks, by network name, except <c>host</c> and <c>none</c>. Each suggestion
    /// avoids every subnet on the host, the host's <paramref name="addresses"/> that are IP addresses, and the
    /// suggestions before it.
    /// </summary>
    public static IReadOnlyList<PublicSubnet> Find(IReadOnlyList<NetworkInfo>? networks, IReadOnlyList<string> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        if (networks is null)
        {
            return [];
        }

        var taken = networks.SelectMany(n => n.Subnets).Select(Parse).OfType<IPNetwork>()
            .Concat(addresses.Select(HostRange).OfType<IPNetwork>())
            .ToList();
        var found = new List<PublicSubnet>();
        foreach (var network in networks.Where(n => n.Name is not ("host" or "none")).OrderBy(n => n.Name, StringComparer.Ordinal))
        {
            foreach (var subnet in network.Subnets.Select(Parse).OfType<IPNetwork>().Where(s => !IsPrivate(s)))
            {
                var suggestion = Suggest(subnet, taken);
                if (suggestion is { } free)
                {
                    taken.Add(free);
                }

                found.Add(new PublicSubnet(network.Name, subnet.ToString(), suggestion?.ToString()));
            }
        }

        return found;
    }

    /// <summary>What a public subnet does, in plain words, and what to use instead.</summary>
    public static string Impact(PublicSubnet finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        const string Harm = "this host can't reach real internet servers in that range, and firewall rules written for the network can match internet traffic too";
        if (Parse(finding.Subnet) is { BaseAddress.AddressFamily: AddressFamily.InterNetworkV6 })
        {
            return $"Unless it's a prefix your provider gave you, {Harm}. " +
                "Recreate the network with a unique local prefix from fd00::/8 (RFC 4193) instead";
        }

        return char.ToUpperInvariant(Harm[0]) + Harm[1..] + ". " + (finding.Suggestion is { } free
            ? $"Recreate the network with a private range such as {free}, which no network or known address on this host uses"
            : "Recreate the network with a private range (10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16) that no other network or your LAN uses");
    }

    private static IPNetwork? Parse(string? subnet) => IPNetwork.TryParse(subnet, out var network) ? network : null;

    private static IPNetwork? HostRange(string address) =>
        IPAddress.TryParse(address, out var ip) && (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip) is { AddressFamily: AddressFamily.InterNetwork } v4
            ? new IPNetwork(ToAddress(ToNumber(v4) & ~((1UL << (32 - HostAddressPrefix)) - 1)), HostAddressPrefix)
            : null;

    // The first range of the same size in the pools that overlaps nothing taken. IPv4 only.
    private static IPNetwork? Suggest(IPNetwork subnet, List<IPNetwork> taken)
    {
        if (subnet.BaseAddress.AddressFamily != AddressFamily.InterNetwork)
        {
            return null;
        }

        var size = 1UL << (32 - subnet.PrefixLength);
        foreach (var pool in Pools.Where(p => subnet.PrefixLength >= p.PrefixLength))
        {
            var end = ToNumber(pool.BaseAddress) + (1UL << (32 - pool.PrefixLength));
            for (var start = ToNumber(pool.BaseAddress); start + size <= end;)
            {
                var candidate = new IPNetwork(ToAddress(start), subnet.PrefixLength);
                var clashes = taken.Where(t => Overlaps(t, candidate)).ToList();
                if (clashes.Count == 0)
                {
                    return candidate;
                }

                // Jump past everything it clashed with, staying on a boundary of the candidate's size.
                var past = clashes.Max(t => ToNumber(t.BaseAddress) + (1UL << (32 - t.PrefixLength)));
                start = Math.Max(start + size, (past + size - 1) / size * size);
            }
        }

        return null;
    }

    private static bool Overlaps(IPNetwork a, IPNetwork b) =>
        a.BaseAddress.AddressFamily == b.BaseAddress.AddressFamily && (a.Contains(b.BaseAddress) || b.Contains(a.BaseAddress));

    private static ulong ToNumber(IPAddress v4)
    {
        var bytes = v4.GetAddressBytes();
        return ((ulong)bytes[0] << 24) | ((ulong)bytes[1] << 16) | ((ulong)bytes[2] << 8) | bytes[3];
    }

    private static IPAddress ToAddress(ulong number) =>
        new([(byte)(number >> 24), (byte)(number >> 16), (byte)(number >> 8), (byte)number]);
}
