using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Rigging.Contracts;

/// <summary>Who may use a port forward: <c>any</c>, an IPv4 address or an IPv4 subnet.</summary>
public static class SourceList
{
    /// <summary><c>any</c>, or a subnet as wide as the whole internet.</summary>
    public static bool IsAny(string? source) => Range(source) is (0, uint.MaxValue);

    /// <summary>Whether some address is in both. Something that can't be read counts as overlapping.</summary>
    public static bool Overlap(string? a, string? b) =>
        Range(a) is not { } x || Range(b) is not { } y || (x.From <= y.To && y.From <= x.To);

    private static (uint From, uint To)? Range(string? source)
    {
        if (source is "any")
        {
            return (0, uint.MaxValue);
        }

        var parts = source?.Split('/') ?? [];
        var bits = 32;
        if (parts.Length is 0 or > 2
            || !IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork
            || (parts.Length == 2
                && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out bits) || bits > 32)))
        {
            return null;
        }

        var hosts = bits == 0 ? uint.MaxValue : (1u << (32 - bits)) - 1;
        var address = BinaryPrimitives.ReadUInt32BigEndian(ip.GetAddressBytes());
        return (address & ~hosts, address | hosts);
    }
}
