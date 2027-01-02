using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Logbook;

/// <summary>Where a pairing stands with HomePort.</summary>
internal enum LogbookPhase
{
    /// <summary>Rigging has no answer that HomePort holds its registration yet.</summary>
    Unregistered,
    Pending,
    Approved,
    Revoked,
}

/// <summary>Why nothing is being sent (C5 §4 "pause"); everything stays queued.</summary>
internal enum LogbookPause
{
    None,

    /// <summary>HomePort refused the events token.</summary>
    Token,

    /// <summary>HomePort and Rigging disagree about the pairing itself.</summary>
    Pairing,

    /// <summary>Waiting for the HomePort admin to approve.</summary>
    Pending,
    Revoked,

    /// <summary>HomePort and Rigging disagree about the signing key or the source.</summary>
    Key,

    /// <summary>HomePort refused the request's form (<c>415</c>).</summary>
    Format,
}

/// <summary>
/// Everything the sender remembers besides the queue: the pairing, the outbox clock and the loss counters. One settings
/// row, written only by <see cref="LogbookService"/>, in the same transaction as the queue changes it belongs with.
/// It holds no secret: the token is its own encrypted row and keys are files.
/// </summary>
internal sealed class LogbookState
{
    public const string Key = "logbook.state";

    /// <summary>32 hex characters made on first use; never changes, even across pairings.</summary>
    public string? InstallId { get; set; }

    /// <summary>The outbox clock's reading, and the wall clock when it was saved.</summary>
    public double Clock { get; set; }

    public DateTimeOffset ClockSavedAt { get; set; }

    public LogbookLosses Losses { get; set; } = new();

    public LogbookPairing? Pairing { get; set; }

    public string Source => "rigging://" + InstallId;

    /// <summary>The row as last read or written, to tell whether anything changed.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public string? Stored { get; private set; }

    /// <summary>Anything but the clock's reading differs from the saved row.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool Changed => JsonSerializer.Serialize(this) != Stored;

    public static async Task<LogbookState> LoadAsync(RiggingDb db, CancellationToken ct)
    {
        var row = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == Key, ct);
        // Unreadable state is an error to fix, not something to overwrite with a blank: that would forget the pairing.
        var state = row?.Value is { } json ? JsonSerializer.Deserialize<LogbookState>(json) ?? new() : new();
        state.Stored = row?.Value;
        return state;
    }

    /// <summary>Sets the row in <paramref name="db"/> without saving, so it joins the caller's changes.</summary>
    public async Task PutAsync(RiggingDb db, CancellationToken ct)
    {
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == Key, ct);
        if (row is null)
        {
            row = new Setting { Key = Key };
            db.Settings.Add(row);
        }

        row.Value = Stored = JsonSerializer.Serialize(this);
        row.UpdatedAt = DateTimeOffset.UtcNow;
    }
}

internal sealed class LogbookPairing
{
    /// <summary>Where events go; the token is only ever sent here.</summary>
    public required string IntakeUrl { get; set; }

    /// <summary>Rigging's address as registered; HomePort links to it.</summary>
    public required string SourceUrl { get; set; }

    /// <summary>The exact registration body, sent again until HomePort answers.</summary>
    public required string RegistrationBody { get; set; }

    /// <summary>The registered key (base64 DER), which the six words are made from.</summary>
    public required string PublicKey { get; set; }

    /// <summary>The key Rigging signs with.</summary>
    public required string KeyId { get; set; }

    public string? HomeportId { get; set; }

    public LogbookPhase Phase { get; set; }

    public LogbookPause Pause { get; set; }

    /// <summary>Rigging's own words about what's wrong, or null.</summary>
    public string? Problem { get; set; }

    /// <summary>HomePort has answered the registration, so it's never sent again.</summary>
    public bool Registered { get; set; }

    public bool Approved { get; set; }

    /// <summary>
    /// Who asked for a disconnect that's decided and not yet finished. It's saved before HomePort hears of it, and from
    /// then on the disconnect is carried out, whatever interrupts it.
    /// </summary>
    public string? DisconnectingBy { get; set; }

    /// <summary>
    /// The built <c>disconnected</c> event, saved in the same write as the decision, so it's the same bytes and <c>id</c>
    /// on every try. Null once HomePort has taken it.
    /// </summary>
    public byte[]? Goodbye { get; set; }

    /// <summary>The last audit entry turned into events.</summary>
    public long AuditCheckpoint { get; set; }

    /// <summary>The health alarm for a pile of waiting critical events is up.</summary>
    public bool BacklogRaised { get; set; }

    public DateTimeOffset? LastAcceptedAt { get; set; }
}

/// <summary>Events given up on since the last report (C5 §7.5), and when the next report may go.</summary>
internal sealed class LogbookLosses
{
    public int Info { get; set; }

    public int Warning { get; set; }

    public int Alert { get; set; }

    public DateTimeOffset? Since { get; set; }

    /// <summary>Hours until the next report after one was refused for good: 1, doubling to 24.</summary>
    public int BackoffHours { get; set; }

    /// <summary>No report before this, on the outbox clock.</summary>
    public double NotBefore { get; set; }

    /// <summary>
    /// Set when the latest refused report was <c>invalid-envelope</c> or <c>413</c>, to the build of Rigging that sent it:
    /// then only an accepted report, or another build, ends the wait. Null after <c>too-old</c>, which any accepted event
    /// ends (C5 §7.5).
    /// </summary>
    public string? WaitBuild { get; set; }

    /// <summary>How many were refused as <c>too-old</c>, for the clock warning.</summary>
    public int TooOld { get; set; }

    public bool Any => Info > 0 || Warning > 0 || Alert > 0;

    public void EndWait() => (BackoffHours, NotBefore, WaitBuild) = (0, 0, null);

    public void Add(string severity, DateTimeOffset since, int count = 1)
    {
        if (count <= 0)
        {
            return;
        }

        switch (severity)
        {
            case "info":
                Info = Sum(Info, count);
                break;
            case "warning":
                Warning = Sum(Warning, count);
                break;
            default:
                Alert = Sum(Alert, count);
                break;
        }

        Since = Since is { } earlier && earlier < since ? earlier : since;
    }

    private static int Sum(int a, int b) => (int)Math.Min(int.MaxValue, (long)a + b);
}
