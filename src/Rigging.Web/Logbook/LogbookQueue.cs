using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Logbook;

/// <summary>
/// The outbox's rules (docs/design-events.md §3, C5 §7.3 and §7.5): what gets in, what makes room, what ages out, and
/// how losses are counted and reported. A critical event is never dropped, evicted or aged out. Each method saves, so the
/// caller holds the transaction that keeps the queue and <see cref="LogbookState"/> together.
/// </summary>
internal static class LogbookQueue
{
    public const int Capacity = 2000;

    /// <summary>How long an ordinary event waits, on the outbox clock.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromDays(7);

    private static readonly string[] Severities = ["info", "warning", "alert"];

    /// <summary>Builds the event and adds it, making room by the rules above. False when it was counted as a loss.</summary>
    public static async Task<bool> AddAsync(
        RiggingDb db, LogbookState state, LogbookDraft draft, DateTimeOffset time, double clock, CancellationToken ct)
    {
        if (LogbookBuilder.Build(draft, state.Source, time) is not { } body)
        {
            state.Losses.Add(draft.Severity, time);
            return false;
        }

        var critical = draft.Critical;
        if (await db.LogbookOutbox.CountAsync(ct) >= Capacity)
        {
            LogbookOutboxEntry? victim = null;
            foreach (var severity in Severities.Take(Array.IndexOf(Severities, draft.Severity) + 1))
            {
                victim = await db.LogbookOutbox.AsTracking().Where(e => e.Critical == null && e.Severity == severity)
                    .OrderBy(e => e.EnqueuedAt).ThenBy(e => e.Id).FirstOrDefaultAsync(ct);
                if (victim is not null)
                {
                    break;
                }
            }

            if (victim is not null)
            {
                Lose(state, victim, time);
                db.LogbookOutbox.Remove(victim);
            }
            else if (critical is null)
            {
                state.Losses.Add(draft.Severity, time);
                return false;
            }
        }

        // While HomePort's reserve for critical events is full, a new one waits with the others.
        var full = critical is not null && await db.LogbookOutbox.AnyAsync(e => e.Hold == LogbookHold.CriticalStoreFull, ct);
        var queued = db.LogbookOutbox.Add(new LogbookOutboxEntry
        {
            EventId = body.Id,
            Type = draft.Type,
            Severity = draft.Severity,
            Critical = critical,
            Time = time,
            EnqueuedAt = (long)clock,
            Body = body.Bytes,
            Hold = full ? LogbookHold.CriticalStoreFull : LogbookHold.None,
        });
        await db.SaveChangesAsync(ct);
        // A burst mustn't leave thousands of bodies tracked, each checked again at every save.
        queued.State = EntityState.Detached;
        return true;
    }

    /// <summary>Removes ordinary events older than <see cref="MaxAge"/> and counts them.</summary>
    public static async Task AgeOutAsync(RiggingDb db, LogbookState state, DateTimeOffset now, double clock, CancellationToken ct)
    {
        var before = (long)(clock - MaxAge.TotalSeconds);
        var old = await db.LogbookOutbox.AsTracking().Where(e => e.Critical == null && e.EnqueuedAt < before).ToListAsync(ct);
        foreach (var entry in old)
        {
            Lose(state, entry, now);
        }

        db.LogbookOutbox.RemoveRange(old);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// Counts <paramref name="entry"/> as lost. A lost loss report isn't a loss of its own: its counts go back, and its
    /// <c>since</c> is kept.
    /// </summary>
    public static void Lose(LogbookState state, LogbookOutboxEntry entry, DateTimeOffset now)
    {
        if (entry.Type != LogbookEnvelope.DroppedType)
        {
            state.Losses.Add(entry.Severity, now);
            return;
        }

        using var document = JsonDocument.Parse(entry.Body);
        var data = document.RootElement.GetProperty("data");
        var since = LogbookParser.TryTime(data.GetProperty("since").GetString(), out var from) ? from : now;
        foreach (var severity in Severities)
        {
            state.Losses.Add(severity, since, data.GetProperty("dropped").GetProperty(severity).GetInt32());
        }
    }

    /// <summary>Changes when Rigging's code does, not when it restarts.</summary>
    public static readonly string Build = typeof(LogbookQueue).Assembly.ManifestModule.ModuleVersionId.ToString("N");

    /// <summary>One <c>io.logbook.events.dropped.v1</c> for everything lost, when there's room and none is waiting.</summary>
    public static async Task ReportLossesAsync(
        RiggingDb db, LogbookState state, DateTimeOffset now, double clock, CancellationToken ct)
    {
        var losses = state.Losses;
        // Rigging was updated since it sent the refused report: the next one may well be accepted. A restart isn't that.
        if (losses.WaitBuild is { } build && build != Build)
        {
            losses.EndWait();
        }

        if (!losses.Any || clock < losses.NotBefore || await db.LogbookOutbox.CountAsync(ct) >= Capacity
            || await db.LogbookOutbox.AnyAsync(e => e.Type == LogbookEnvelope.DroppedType, ct))
        {
            return;
        }

        var report = new LogbookDraft(LogbookEnvelope.DroppedType, "warning", null,
        [
            ("dropped", new (string, object?)[] { ("info", losses.Info), ("warning", losses.Warning), ("alert", losses.Alert) }),
            ("since", LogbookParser.Time(losses.Since ?? now)),
        ]);
        (losses.Info, losses.Warning, losses.Alert, losses.Since) = (0, 0, 0, null);
        await AddAsync(db, state, report, now, clock, ct);
    }
}
