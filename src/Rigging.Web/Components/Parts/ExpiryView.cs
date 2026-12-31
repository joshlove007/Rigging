using Rigging.Web.Expiry;
using Rigging.Web.Status;

namespace Rigging.Web.Components.Parts;

/// <summary>How the pages show the expiry inventory: tones, and the warnings for the overview and an app's page.</summary>
public static class ExpiryView
{
    public const string Path = "/settings/expiring";

    /// <summary>Past this many warnings, the overview shows one line for all of them.</summary>
    public const int MostIssues = 3;

    public static Tone ToneOf(ExpiryStatus status) => status switch
    {
        ExpiryStatus.Ok => Tone.Good,
        ExpiryStatus.Soon => Tone.Warn,
        ExpiryStatus.Urgent or ExpiryStatus.Expired => Tone.Bad,
        _ => Tone.Neutral,
    };

    /// <summary>
    /// A warning for each item that's soon, urgent or expired. A certificate is left out when the app status already
    /// reports a problem with it on every name it's served on (<paramref name="apps"/>), so it isn't said twice.
    /// </summary>
    public static IReadOnlyList<Issue> Issues(IEnumerable<ExpiryItem> items, IEnumerable<AppStatus> apps, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(apps);
        var covered = apps.SelectMany(a => a.Certificates)
            .Where(c => c.State is CertificateState.Expiring or CertificateState.Invalid or CertificateState.NameMismatch or CertificateState.Unreachable)
            .Select(c => c.Host)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return
        [
            .. items
                .Select(i => (Item: i, Status: ExpiryRules.Status(i, now)))
                .Where(p => p.Status is ExpiryStatus.Soon or ExpiryStatus.Urgent or ExpiryStatus.Expired)
                .Where(p => p.Item.AddressList.Count == 0 || !p.Item.AddressList.All(covered.Contains))
                .Select(p => new Issue(ToneOf(p.Status), Title(p.Item, now), Detail(p.Item), Path, "See expiring"))
                .OrderByDescending(i => i.Tone),
        ];
    }

    /// <summary>The overview's lines: one each, or one for all of them when there are more than <see cref="MostIssues"/>.</summary>
    public static IReadOnlyList<Issue> Summary(IReadOnlyList<Issue> issues)
    {
        ArgumentNullException.ThrowIfNull(issues);
        if (issues.Count <= MostIssues)
        {
            return issues;
        }

        var names = string.Join("; ", issues.Take(MostIssues).Select(i => i.Title)) + $" and {issues.Count - MostIssues} more.";
        return [new Issue(issues.Max(i => i.Tone), $"{issues.Count} certificates and secrets expire soon", names, Path, "See expiring")];
    }

    /// <summary>"TLS certificate *.example.com expires in 12 days".</summary>
    public static string Title(ExpiryItem item, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(item);
        return ExpiryRules.Sentence(item, now).TrimEnd('.') is var sentence && sentence.LastIndexOf(" (", StringComparison.Ordinal) is > 0 and var cut
            ? sentence[..cut]
            : sentence;
    }

    /// <summary>"Expires on": the date and what it means.</summary>
    public static string DateText(ExpiryItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return item.ExpiresAt is not { } at ? "Unknown"
            : item.DateKind == ExpiryDateKind.RotateBy ? $"Rotate by {ExpiryRules.Date(at)}"
            : ExpiryRules.Date(at);
    }

    private static string Detail(ExpiryItem item)
    {
        var uses = item.UsedBy.Select(u => u.Text).Distinct(StringComparer.Ordinal).ToList();
        var used = uses.Count switch
        {
            0 => "",
            1 => $"Used by {uses[0]}. ",
            _ => $"Used by {uses[0]} and {uses.Count - 1} more. ",
        };
        return used + (item.StepList.Count > 0 ? item.StepList[0] : "");
    }
}
