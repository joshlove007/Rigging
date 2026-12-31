using System.Globalization;

namespace Rigging.Web.Expiry;

/// <summary>
/// The warning thresholds and what they make an item's status. Each threshold warns once per item (see
/// <see cref="ExpiryWarnings"/>); 0 means expired (or, for a "rotate by" date, overdue).
/// </summary>
public static class ExpiryRules
{
    /// <summary>Days left at which a warning is raised, mildest first. The last one, 0, is "expired".</summary>
    public static IReadOnlyList<int> Thresholds { get; } = [30, 14, 3, 0];

    /// <summary>
    /// From this many days left (or fewer) the status is <see cref="ExpiryStatus.Soon"/>: the first threshold, unless an
    /// item sets its own (<see cref="ExpiryItem.SoonDays"/>).
    /// </summary>
    public const int SoonDays = 30;

    /// <summary>
    /// The most a TLS certificate's first threshold can be, and what it is when the lifetime isn't known (an older agent).
    /// A 90-day Let's Encrypt certificate renews at about 30 days left, so at 21 its renewal is a week late. Use
    /// <see cref="CertificateSoonDaysFor"/> for a certificate.
    /// </summary>
    public const int CertificateSoonDays = 21;

    /// <summary>
    /// The first threshold for a certificate that lasts <paramref name="lifetime"/>. ACME clients renew at about a third
    /// of the life left, so the first warning comes at a quarter (a renewal clearly late): 21 days for a 90-day
    /// certificate, 11 for a 47-day one, 1 for a 6-day one. Unknown lifetime (an older agent): 21.
    /// </summary>
    public static int CertificateSoonDaysFor(TimeSpan? lifetime) =>
        lifetime is { } life ? Math.Clamp((int)Math.Floor(life.TotalDays / 4), 1, CertificateSoonDays) : CertificateSoonDays;

    /// <summary>
    /// That first threshold exactly: a quarter of the life (40 hours for a 160-hour certificate, not a whole day rounded),
    /// at most 21 days. Null when the lifetime isn't known.
    /// </summary>
    public static TimeSpan? CertificateSoonWithin(TimeSpan? lifetime) =>
        lifetime is { } life ? TimeSpan.FromTicks(Math.Min(TimeSpan.FromDays(CertificateSoonDays).Ticks, life.Ticks / 4)) : null;

    /// <summary>
    /// When the live app status calls a certificate "expiring": a quarter of its life left, at most 14 days, so a healthy
    /// short-lived certificate isn't always "expiring". Null when the lifetime isn't known (the status then uses 14 days).
    /// </summary>
    public static TimeSpan? CertificateExpiringWithin(TimeSpan? lifetime) =>
        lifetime is { } life ? TimeSpan.FromTicks(Math.Min(TimeSpan.FromDays(UrgentDays).Ticks, life.Ticks / 4)) : null;

    /// <summary>From this many days left (or fewer) the status is <see cref="ExpiryStatus.Urgent"/>.</summary>
    public const int UrgentDays = 14;

    /// <summary>Whole days left, rounded down: 0 on its last day, negative once it's past.</summary>
    public static int DaysLeft(DateTimeOffset expiresAt, DateTimeOffset now) => (int)Math.Floor((expiresAt - now).TotalDays);

    /// <summary>
    /// The most severe threshold the item has reached, or null for none (or no date). A threshold of N days is reached
    /// with N days (exactly) or less left, not N days rounded down. A threshold longer than the item's whole lifetime is
    /// skipped: it was reached the moment the item was made, which is no news.
    /// </summary>
    public static int? Reached(ExpiryItem item, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.ExpiresAt is not { } expiresAt)
        {
            return null;
        }

        if (expiresAt <= now)
        {
            return 0;
        }

        var left = expiresAt - now;
        int? reached = null;
        foreach (var threshold in ThresholdsOf(item).Where(t => t > 0))
        {
            var within = threshold == item.SoonDays && item.SoonWithin is { } exact ? exact : TimeSpan.FromDays(threshold);
            if ((item.Lifetime is not { } lifetime || lifetime > within) && left <= within)
            {
                reached = threshold;
            }
        }

        return reached;
    }

    public static ExpiryStatus Status(ExpiryItem item, DateTimeOffset now) =>
        item?.ExpiresAt is null ? ExpiryStatus.Unknown
        : Reached(item, now) switch
        {
            null => ExpiryStatus.Ok,
            0 => ExpiryStatus.Expired,
            <= UrgentDays => ExpiryStatus.Urgent,
            _ => ExpiryStatus.Soon,
        };

    /// <summary>Whether <paramref name="reached"/> is a worse threshold than <paramref name="before"/> (null: none yet).</summary>
    public static bool IsWorse(int? reached, int? before) => reached is { } now && (before is not { } then || now < then);

    /// <summary>Where a status sorts: expired first.</summary>
    public static int Rank(ExpiryStatus status) => status switch
    {
        ExpiryStatus.Expired => 0,
        ExpiryStatus.Urgent => 1,
        ExpiryStatus.Soon => 2,
        ExpiryStatus.Unknown => 3,
        _ => 4,
    };

    /// <summary>Worst first, then soonest, then by name: the order of the list.</summary>
    public static IReadOnlyList<ExpiryItem> Order(IEnumerable<ExpiryItem> items, DateTimeOffset now) =>
        [.. items
            .OrderBy(i => Rank(Status(i, now)))
            .ThenBy(i => i.ExpiresAt ?? DateTimeOffset.MaxValue)
            .ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(i => i.Key, StringComparer.Ordinal)];

    /// <summary>The status as a word, for the list.</summary>
    public static string Label(ExpiryStatus status, ExpiryDateKind kind) => status switch
    {
        ExpiryStatus.Ok => "OK",
        ExpiryStatus.Soon => "Soon",
        ExpiryStatus.Urgent => "Urgent",
        ExpiryStatus.Expired => kind == ExpiryDateKind.RotateBy ? "Overdue" : "Expired",
        _ => "Unknown",
    };

    /// <summary>
    /// "in 12 days", "in 5 hours", "3 hours ago", "2 days ago". Under a day it counts hours from the real time left,
    /// never "today": a calendar day in UTC isn't the reader's, so "today" could mean tomorrow where they are.
    /// </summary>
    public static string When(DateTimeOffset expiresAt, DateTimeOffset now)
    {
        if (expiresAt <= now)
        {
            var past = now - expiresAt;
            if (past < TimeSpan.FromDays(1))
            {
                var hoursAgo = (int)Math.Floor(past.TotalHours);
                return hoursAgo switch { 0 => "less than an hour ago", 1 => "1 hour ago", _ => $"{hoursAgo} hours ago" };
            }

            var ago = (int)Math.Floor(past.TotalDays);
            return ago == 1 ? "1 day ago" : $"{ago} days ago";
        }

        var left = expiresAt - now;
        if (left < TimeSpan.FromDays(1))
        {
            var hours = (int)Math.Ceiling(left.TotalHours);
            return hours <= 1 ? "within the hour" : $"in {hours} hours";
        }

        return DaysLeft(expiresAt, now) switch { 1 => "in 1 day", var d => $"in {d} days" };
    }

    public static string Date(DateTimeOffset at) => at.UtcDateTime.ToString("d MMM yyyy", CultureInfo.InvariantCulture);

    /// <summary>One sentence for a warning: "The TLS certificate *.example.com expires in 14 days (13 Jan 2027)."</summary>
    public static string Sentence(ExpiryItem item, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (item.ExpiresAt is not { } at)
        {
            return $"{item.Kind} {item.Name}: expiry unknown.";
        }

        var past = at <= now;
        var verb = item.DateKind == ExpiryDateKind.RotateBy
            ? past ? "was due to be replaced" : "is due to be replaced"
            : past ? "expired" : "expires";
        return $"{item.Kind} {item.Name} {verb} {When(at, now)} ({Date(at)}).";
    }

    /// <summary>The item's thresholds: its own first one, then the later ones.</summary>
    public static IReadOnlyList<int> ThresholdsOf(ExpiryItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return [item.SoonDays, .. Thresholds.Skip(1).Where(t => t < item.SoonDays)];
    }

    /// <summary>"Used by A, B and 3 more." naming at most <paramref name="names"/> places; empty when none is known.</summary>
    public static string UsedBy(ExpiryItem item, int names)
    {
        ArgumentNullException.ThrowIfNull(item);
        var uses = item.UsedBy.Select(u => u.Text).Distinct(StringComparer.Ordinal).ToList();
        return uses.Count == 0 ? ""
            : uses.Count <= names ? $"Used by {string.Join(", ", uses)}."
            : $"Used by {string.Join(", ", uses.Take(names))} and {uses.Count - names} more.";
    }
}
