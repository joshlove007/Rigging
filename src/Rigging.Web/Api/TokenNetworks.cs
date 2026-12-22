using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Rigging.Web.Api;

/// <summary>
/// A token's optional address limit (issue #25): addresses and CIDR ranges it may be used from, checked against the
/// real client address, so a token copied off a laptop doesn't work from elsewhere. Stored as one canonical,
/// space-separated string.
/// </summary>
internal static class TokenNetworks
{
    public const int MaxEntries = 16;

    public const string Rule =
        "List addresses or ranges like 192.168.1.0/24 or 2001:db8:1:2::/64, separated by commas or spaces, at most 16.";

    /// <summary>
    /// Parses what someone typed. Empty means no limit (null). A bare address is that address alone (/32 or /128),
    /// host bits after the prefix are cleared (<c>192.168.1.5/24</c> is <c>192.168.1.0/24</c>), and IPv4-mapped IPv6
    /// becomes plain IPv4. Throws <see cref="ArgumentException"/> with <see cref="Rule"/> for anything else.
    /// </summary>
    public static IReadOnlyList<IPNetwork>? Parse(string? text)
    {
        var entries = (text ?? string.Empty).Split([',', ';', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (entries.Length == 0)
        {
            return null;
        }

        if (entries.Length > MaxEntries)
        {
            throw new ArgumentException(Rule, nameof(text));
        }

        return [.. entries.Select(ParseEntry).Distinct()];
    }

    /// <summary>The canonical stored form, or null for no limit.</summary>
    public static string? Format(IReadOnlyList<IPNetwork>? networks) =>
        networks is { Count: > 0 } ? string.Join(' ', networks.Select(n => n.ToString())) : null;

    /// <summary>The stored form back as networks; null for no limit.</summary>
    public static IReadOnlyList<IPNetwork>? Read(string? stored) =>
        stored is { Length: > 0 } ? [.. stored.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(IPNetwork.Parse)] : null;

    /// <summary>Whether <paramref name="client"/> may use a token limited to <paramref name="networks"/>; no limit allows all.</summary>
    public static bool Allows(IReadOnlyList<IPNetwork>? networks, IPAddress? client)
    {
        if (networks is null)
        {
            return true;
        }

        if (client is null)
        {
            return false;
        }

        if (client.IsIPv4MappedToIPv6)
        {
            client = client.MapToIPv4();
        }

        return networks.Any(n => n.Contains(client));
    }

    private static IPNetwork ParseEntry(string entry)
    {
        var slash = entry.IndexOf('/', StringComparison.Ordinal);
        var addressText = slash < 0 ? entry : entry[..slash];
        // Zone ids (fe80::1%eth0) name a local interface, not an address anyone connects from.
        if (addressText.Contains('%', StringComparison.Ordinal) || !IPAddress.TryParse(addressText, out var address) ||
            address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            throw new ArgumentException(Rule, nameof(entry));
        }

        // IPAddress.TryParse also takes shorthand, octal and hex IPv4 (172.16 is 172.0.0.16, 010.0.0.1 is 8.0.0.1), which
        // would quietly allow a different range than the one typed. IPv4 must be a plain dotted quad, so it reads back
        // exactly as written; IPv6 must have a colon, so a bare number is never read as one.
        if (address.AddressFamily == AddressFamily.InterNetwork
                ? !string.Equals(address.ToString(), addressText, StringComparison.Ordinal)
                : !addressText.Contains(':', StringComparison.Ordinal))
        {
            throw new ArgumentException(Rule, nameof(entry));
        }

        var bits = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = bits;
        if (slash >= 0 && (!int.TryParse(entry.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > bits))
        {
            throw new ArgumentException(Rule, nameof(entry));
        }

        if (address.IsIPv4MappedToIPv6)
        {
            if (prefix < 96)
            {
                throw new ArgumentException(Rule, nameof(entry));
            }

            address = address.MapToIPv4();
            prefix -= 96;
        }

        var bytes = address.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var keep = Math.Clamp(prefix - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - keep));
        }

        return new IPNetwork(new IPAddress(bytes), prefix);
    }
}
