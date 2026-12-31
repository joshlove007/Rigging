using System.Net;
using System.Net.Sockets;
using Rigging.Web.Data;

namespace Rigging.Web.Settings;

/// <summary>
/// The public addresses app host names should resolve to (IPv4, IPv6 or both), so the DNS column can say "wrong IP".
/// Stored as one canonical, comma-separated setting; none set means DNS is only checked for resolving.
/// </summary>
public static class PublicAddressSettings
{
    public const string Key = "dns.expected-addresses";
    public const int MaxEntries = 16;

    public const string Rule =
        "List IP addresses like 203.0.113.7 or 2001:db8::7, separated by commas or spaces, at most 16.";

    /// <summary>The saved addresses; empty when none are set or the stored value can't be read.</summary>
    public static async Task<IReadOnlyList<IPAddress>> GetAsync(RiggingDb db, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        var stored = (await db.Settings.FindAsync([Key], cancellationToken))?.Value;
        // Read through the same check as a save, so a hand-edited row is ignored rather than trusted.
        return TryParse(stored, out var addresses) is null ? addresses : [];
    }

    /// <summary>What the page shows: the saved addresses, comma-separated, or empty.</summary>
    public static async Task<string> GetTextAsync(RiggingDb db, CancellationToken cancellationToken = default) =>
        Format(await GetAsync(db, cancellationToken));

    /// <summary>
    /// Parses what someone typed: IP addresses separated by commas, semicolons or white space, at most
    /// <see cref="MaxEntries"/>. IPv4 must be a plain dotted quad (no shorthand like <c>10.1</c>), IPv6 must have a
    /// colon and no zone, and IPv4-mapped IPv6 becomes plain IPv4. Returns <see cref="Rule"/> when it fails, or null.
    /// </summary>
    public static string? TryParse(string? text, out IReadOnlyList<IPAddress> addresses)
    {
        addresses = [];
        var entries = (text ?? "").Split([',', ';', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (entries.Length > MaxEntries)
        {
            return Rule;
        }

        var list = new List<IPAddress>();
        foreach (var entry in entries)
        {
            if (Parse(entry.Trim('[', ']')) is not { } address)
            {
                return Rule;
            }

            if (!list.Contains(address))
            {
                list.Add(address);
            }
        }

        addresses = list;
        return null;
    }

    public static string Format(IReadOnlyList<IPAddress> addresses) => string.Join(", ", addresses);

    /// <summary>
    /// The address a DuckDNS name is set to, as Rig sets it: the first expected IPv4 address, or <c>auto</c> (the one
    /// DuckDNS sees the agent call from) when none is set.
    /// </summary>
    public static async Task<string> DuckDnsTargetAsync(RiggingDb db, CancellationToken cancellationToken = default) =>
        (await GetAsync(db, cancellationToken)).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)?.ToString()
            ?? "auto";

    /// <summary>Saves the addresses (empty clears them) and audits the change, from <paramref name="address"/> when known.</summary>
    public static Task SetAsync(
        RiggingDb db, IReadOnlyList<IPAddress> addresses, string actor, string? address, CancellationToken cancellationToken = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(addresses);
        var value = addresses.Count == 0 ? null : string.Join(",", addresses);
        return HomePortSettings.WriteAsync(db, Key, setting => setting.Value = value, actor, address,
            "settings.dns.expected", value is null ? "cleared" : $"set to {Format(addresses)}", cancellationToken);
    }

    private static IPAddress? Parse(string text)
    {
        // Zone ids (fe80::1%eth0) name a local interface, never a public address.
        if (text.Contains('%', StringComparison.Ordinal) || !IPAddress.TryParse(text, out var address))
        {
            return null;
        }

        // IPAddress.TryParse also takes shorthand, octal and hex IPv4 (10.1 is 10.0.0.1, 010.0.0.1 is 8.0.0.1), which
        // would quietly expect a different address than the one typed.
        if (address.AddressFamily == AddressFamily.InterNetwork
                ? !string.Equals(address.ToString(), text, StringComparison.Ordinal)
                : !text.Contains(':', StringComparison.Ordinal))
        {
            return null;
        }

        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }
}
