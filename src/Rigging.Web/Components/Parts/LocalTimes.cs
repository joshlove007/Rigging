using System.Globalization;

namespace Rigging.Web.Components.Parts;

/// <summary>
/// The viewer's time zone as their browser reports it (<see cref="BrowserZone"/>). UTC until the browser has answered,
/// or when the server doesn't know the zone's name and only its current offset could be used.
/// </summary>
internal sealed record BrowserTimeZone(TimeZoneInfo Zone, string Label)
{
    public static BrowserTimeZone Utc { get; } = new(TimeZoneInfo.Utc, "UTC");

    public static BrowserTimeZone From(string? name, int offsetMinutes)
    {
        if (!string.IsNullOrWhiteSpace(name) && TimeZoneInfo.TryFindSystemTimeZoneById(name, out var zone))
        {
            return new(zone, name);
        }

        if (offsetMinutes == 0 || Math.Abs(offsetMinutes) > 14 * 60)
        {
            return Utc;
        }

        var offset = TimeSpan.FromMinutes(offsetMinutes);
        var label = $"UTC{(offset < TimeSpan.Zero ? "-" : "+")}{offset.Duration():hh\\:mm}";
        return new(TimeZoneInfo.CreateCustomTimeZone(label, offset, label, label), label);
    }

    /// <summary>The zone a <see cref="Label"/> names (a zone id, or a fixed offset like <c>UTC+05:30</c>); UTC for anything else.</summary>
    public static BrowserTimeZone Find(string? label)
    {
        if (string.IsNullOrWhiteSpace(label))
        {
            return Utc;
        }

        if (label.StartsWith("UTC", StringComparison.Ordinal) && label.Length == 9 && (label[3] == '+' || label[3] == '-') &&
            TimeSpan.TryParseExact(label[4..], "hh\\:mm", CultureInfo.InvariantCulture, out var offset))
        {
            return From(null, (int)(label[3] == '-' ? -offset : offset).TotalMinutes);
        }

        return From(label, 0);
    }

    /// <summary>
    /// The time of day, like <c>20:12</c>; <c>02:12 UTC</c> while the browser hasn't said its zone, so nobody reads a UTC
    /// time as their own.
    /// </summary>
    public string Clock(DateTime utc) =>
        TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), Zone).ToString("HH:mm", CultureInfo.InvariantCulture)
        + (ReferenceEquals(this, Utc) ? " UTC" : string.Empty);

    /// <summary>
    /// The exact date and time, like <c>30 Dec 2026, 14:05:32</c>, for lists where it matters (the audit log, sessions);
    /// with " UTC" while the browser hasn't said its zone.
    /// </summary>
    public string Exact(DateTime utc) =>
        TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), Zone).ToString("d MMM yyyy, HH:mm:ss", CultureInfo.InvariantCulture)
        + (ReferenceEquals(this, Utc) ? " UTC" : string.Empty);

    /// <summary>For example <c>Fri 18 Dec 2026, 14:05:32 (Europe/London)</c>.</summary>
    public string Full(DateTime utc) =>
        $"{TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), Zone).ToString("ddd d MMM yyyy, HH:mm:ss", CultureInfo.InvariantCulture)} ({Label})";
}

/// <summary>Times in words, the way people say them: "just now", "3 hours ago", "yesterday", "in 5 days".</summary>
internal static class RelativeTime
{
    /// <summary>
    /// Under a day, minutes or hours; past that, calendar days in <paramref name="zone"/> (UTC when not given), so
    /// "yesterday" is the viewer's yesterday. Older than a month, the day itself.
    /// </summary>
    public static string Describe(DateTime utc, DateTime nowUtc, TimeZoneInfo? zone = null)
    {
        var difference = nowUtc - utc;
        var future = difference < TimeSpan.Zero;
        var span = difference.Duration();
        if (span < TimeSpan.FromMinutes(1))
        {
            return future ? "in a moment" : "just now";
        }

        if (span < TimeSpan.FromHours(1))
        {
            return Phrase((int)span.TotalMinutes, "minute", future);
        }

        if (span < TimeSpan.FromHours(24))
        {
            return Phrase((int)span.TotalHours, "hour", future);
        }

        zone ??= TimeZoneInfo.Utc;
        var local = TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), zone);
        var today = TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(nowUtc, DateTimeKind.Utc), zone);
        var days = Math.Abs((today.Date - local.Date).Days);
        if (days == 0)
        {
            // A day that lasts 25 hours, when the clocks go back.
            return Phrase((int)span.TotalHours, "hour", future);
        }

        if (days == 1)
        {
            return future ? "tomorrow" : "yesterday";
        }

        if (days < 30)
        {
            return Phrase(days, "day", future);
        }

        return "on " + local.ToString("d MMM yyyy", CultureInfo.InvariantCulture);
    }

    private static string Phrase(int count, string unit, bool future)
    {
        var amount = $"{count.ToString(CultureInfo.InvariantCulture)} {unit}{(count == 1 ? string.Empty : "s")}";
        return future ? $"in {amount}" : $"{amount} ago";
    }
}
