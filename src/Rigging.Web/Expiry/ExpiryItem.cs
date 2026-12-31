namespace Rigging.Web.Expiry;

/// <summary>How an item stands: from <see cref="ExpiryRules.Status"/>, never stored.</summary>
public enum ExpiryStatus { Ok, Soon, Urgent, Expired, Unknown }

/// <summary>What the date means: the thing stops working then, or someone chose to replace it by then.</summary>
public enum ExpiryDateKind { Expires, RotateBy }

/// <summary>One place an item is used, with the app it belongs to when there is one (for the app's page).</summary>
public sealed record ExpiryUse(string Text, string? HostId = null, string? AppId = null);

/// <summary>A one-click way to deal with an item: a page in Rigging that can act on it.</summary>
/// <param name="TopLevelOnly">The page is never shown in a frame, so a docked Rigging opens it in a new tab.</param>
public sealed record ExpiryAction(string Label, string Href, bool TopLevelOnly = false);

/// <summary>
/// Something that expires, as Rigging knows it: metadata only. There's no field for a secret's value, and a source must
/// never put one in <see cref="Name"/>, <see cref="Note"/> or anywhere else.
/// </summary>
/// <param name="Key">Stable across checks, so warnings and dates set by hand stay with the item. Starts with the source id.</param>
/// <param name="Name">What it is, in a few words ("*.example.com", "UniFi console").</param>
/// <param name="Kind">"TLS certificate", "API key", "Client secret", …</param>
/// <param name="ExpiresAt">Null when nobody knows (yet).</param>
/// <param name="Lifetime">How long it lasts in all, when known: a warning threshold longer than that is skipped, so a 7-day token isn't "30 days left" the moment it's made.</param>
/// <param name="Warns">Whether thresholds raise warnings. Short-lived, single-use things (enrollment codes) are listed only.</param>
/// <param name="ManualDate">An admin can set the date by hand, because the source can't know it.</param>
/// <param name="Note">Why the date is unknown, or what else is worth knowing. Plain text, shown as text.</param>
/// <param name="Steps">What to do about it when Rigging can't act itself, in short sentences.</param>
/// <param name="Address">For a certificate: the names it was read on, with the port when it isn't 443 ("rigging.example.com:8443"), to match the app status (which checks 443).</param>
/// <param name="DatedNote">What <see cref="Note"/> becomes once a date is set by hand (null: no note).</param>
/// <param name="SoonDays">The first warning threshold, in days left (the later ones are <see cref="ExpiryRules.Thresholds"/>).</param>
/// <param name="SoonWithin">The first threshold exactly, when it isn't whole days (a quarter of a certificate's life).</param>
/// <param name="OnlyWithDate">Listed only once someone has set a date on it by hand (an agent's own entries).</param>
public sealed record ExpiryItem(
    string Key,
    string Name,
    string Kind,
    IReadOnlyList<ExpiryUse> UsedBy,
    DateTimeOffset? ExpiresAt,
    ExpiryDateKind DateKind = ExpiryDateKind.Expires,
    TimeSpan? Lifetime = null,
    bool Warns = true,
    bool ManualDate = false,
    string? Issuer = null,
    string? Note = null,
    ExpiryAction? Action = null,
    IReadOnlyList<string>? Steps = null,
    IReadOnlyList<string>? Address = null,
    DateTimeOffset? CheckedAt = null,
    int SoonDays = ExpiryRules.SoonDays,
    TimeSpan? SoonWithin = null,
    string? DatedNote = null,
    bool OnlyWithDate = false)
{
    public IReadOnlyList<string> StepList => Steps ?? [];

    public IReadOnlyList<string> AddressList => Address ?? [];

    /// <summary>Used by the app <paramref name="appId"/> on <paramref name="hostId"/>.</summary>
    public bool IsUsedBy(string hostId, string appId) =>
        UsedBy.Any(u => string.Equals(u.HostId, hostId, StringComparison.Ordinal) && string.Equals(u.AppId, appId, StringComparison.Ordinal));
}

/// <summary>What a source found in one read.</summary>
/// <param name="Notes">Plain sentences about what couldn't be read ("No agent is connected, …").</param>
public sealed record ExpirySourceResult(IReadOnlyList<ExpiryItem> Items, IReadOnlyList<string> Notes)
{
    public static ExpirySourceResult Empty { get; } = new([], []);
}

/// <summary>Everything the inventory knows, worst first.</summary>
public sealed record ExpiryReport(DateTimeOffset ComputedAt, IReadOnlyList<ExpiryItem> Items, IReadOnlyList<string> Notes)
{
    /// <summary>The items that belong to an app, for its page.</summary>
    public IReadOnlyList<ExpiryItem> ForApp(string hostId, string appId) => [.. Items.Where(i => i.IsUsedBy(hostId, appId))];
}
