using System.Globalization;

namespace Rigging.Contracts;

/// <summary>A router's port list: single ports and ranges, comma separated (<c>80,443,8000-8010</c>).</summary>
public static class PortList
{
    /// <summary>The ranges, or null when the text isn't a port list.</summary>
    public static IReadOnlyList<(int From, int To)>? Parse(string? text)
    {
        var parts = text?.Split(',') ?? [];
        if (parts.Length is 0 or > 15)
        {
            return null;
        }

        var ranges = new List<(int, int)>(parts.Length);
        foreach (var part in parts)
        {
            var ends = part.Trim().Split('-');
            if (ends.Length > 2 || Port(ends[0]) is not { } from || Port(ends[^1]) is not { } to || from > to)
            {
                return null;
            }

            ranges.Add((from, to));
        }

        return ranges;
    }

    public static bool Contains(string? list, int port) => Parse(list)?.Any(r => r.From <= port && port <= r.To) == true;

    public static bool Overlap(string? a, string? b) =>
        Parse(a) is { } x && Parse(b) is { } y && x.Any(r => y.Any(s => r.From <= s.To && s.From <= r.To));

    /// <summary>Whether two <c>tcp</c>, <c>udp</c> or <c>tcp_udp</c> values share a protocol.</summary>
    public static bool SameProtocol(string a, string b) => a == b || a == "tcp_udp" || b == "tcp_udp";

    private static int? Port(string text) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) && port is >= 1 and <= 65535
            ? port
            : null;
}
