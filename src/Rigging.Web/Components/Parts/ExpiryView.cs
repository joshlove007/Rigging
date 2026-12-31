using Rigging.Web.Expiry;
using Rigging.Web.Status;

namespace Rigging.Web.Components.Parts;

/// <summary>How the pages show the expiry inventory: tones, and the warnings for the overview and an app's page.</summary>
public static class ExpiryView
{
    public const string Path = "/settings/expiring";

    /// <summary>Past this many warnings, the overview shows one line for all of them.</summary>
    public const int MostIssues = 3;

    /// <summary>
    /// The list's name for an item. An agent's secret store is named to follow its kind ("Secret store on nas"), which
    /// alone in the Name column would read "on nas".
    /// </summary>
    public static string NameText(ExpiryItem item)
    {
        ArgumentNullException.ThrowIfNull(item);
        return item.Name.StartsWith("on ", StringComparison.Ordinal) && item.Kind == "Secret store" ? $"{item.Kind} {item.Name}" : item.Name;
    }

    public static Tone ToneOf(ExpiryStatus status) => status switch
    {
        ExpiryStatus.Ok => Tone.Good,
        ExpiryStatus.Soon => Tone.Warn,
        ExpiryStatus.Urgent or ExpiryStatus.Expired => Tone.Bad,
        _ => Tone.Neutral,
    };

    /// <summary>
    /// The page's problems from the app status (<paramref name="status"/>) together with the expiry list's warnings,
    /// worst first, each said once. The live status (checked every minute while someone looks) speaks for a name when it
    /// reports a worse problem there, or a newer certificate than the hourly check saw (renewed since); the expiry
    /// warning stands in for the status's milder "expires soon". <paramref name="fold"/>: past <see cref="MostIssues"/>,
    /// the expiry warnings are one line (the overview).
    /// </summary>
    public static IReadOnlyList<Issue> Combine(
        IEnumerable<Issue> status, IEnumerable<ExpiryItem> items, IEnumerable<AppStatus> apps, DateTimeOffset now, bool fold = false)
    {
        ArgumentNullException.ThrowIfNull(status);
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(apps);
        var live = new Dictionary<string, CertificateCheck>(StringComparer.OrdinalIgnoreCase);
        foreach (var check in apps.SelectMany(a => a.Certificates))
        {
            live.TryAdd(check.Host, check);
        }

        var shown = items
            .Where(i => i.Warns)
            .Select(i => (Item: i, Status: ExpiryRules.Status(i, now)))
            .Where(p => p.Status is ExpiryStatus.Soon or ExpiryStatus.Urgent or ExpiryStatus.Expired)
            // One certificate on several names: the live status speaking for any of them is fresher than the hourly check.
            .Where(p => !p.Item.AddressList.Any(a => SpokenFor(a, p.Item, live, now)))
            .ToList();
        var warned = shown.SelectMany(p => p.Item.AddressList).ToHashSet(StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<Issue> expiring =
            [.. shown.Select(p => new Issue(ToneOf(p.Status), Title(p.Item, now), Detail(p.Item), Path, "See expiring")).OrderByDescending(i => i.Tone)];
        return
        [
            .. status.Where(i => i.CertificateHost is null || !warned.Contains(i.CertificateHost))
                .Concat(fold ? Summary(expiring) : expiring)
                .OrderByDescending(i => i.Tone),
        ];
    }

    // A worse problem, or another certificate (a day's difference or more: renewed since the hourly check). An address
    // with a port other than 443 ("host:8443") is never in the live status, which checks port 443 only.
    private static bool SpokenFor(string address, ExpiryItem item, Dictionary<string, CertificateCheck> live, DateTimeOffset now) =>
        live.TryGetValue(address, out var check) && check switch
        {
            { State: CertificateState.Invalid or CertificateState.NameMismatch or CertificateState.Unreachable } => true,
            { State: CertificateState.Valid or CertificateState.Expiring, DaysLeft: { } days } =>
                item.ExpiresAt is { } at && Math.Abs(days - ExpiryRules.DaysLeft(at, now)) > 1,
            _ => false,
        };

    /// <summary>The soonest certificate expiry, from the live status where it checked the name and the hourly list elsewhere.</summary>
    public static (int Days, string Name)? NextCertificate(IEnumerable<ExpiryItem> items, IEnumerable<AppStatus> apps, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(apps);
        var live = apps.SelectMany(a => a.Certificates).Where(c => c.DaysLeft is not null).ToList();
        var checkedLive = live.Select(c => c.Host).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return items
            .Where(i => i.Key.StartsWith(TlsExpirySource.SourceId + ":", StringComparison.Ordinal) && i.ExpiresAt is not null
                && i.AddressList.Any(a => !checkedLive.Contains(a)))
            .Select(i => (Days: ExpiryRules.DaysLeft(i.ExpiresAt!.Value, now), i.Name))
            .Concat(live.Select(c => (Days: c.DaysLeft!.Value, Name: c.Host)))
            .OrderBy(c => c.Days)
            .Select(c => ((int, string)?)c)
            .FirstOrDefault();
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

    private static string Detail(ExpiryItem item) =>
        $"{ExpiryRules.UsedBy(item, 1)} {(item.StepList.Count > 0 ? item.StepList[0] : "")}".Trim();
}
