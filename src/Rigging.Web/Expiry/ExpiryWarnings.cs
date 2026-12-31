using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Expiry;

/// <summary>What was warned about an item: the latest expiry seen for it and the worst threshold already warned.</summary>
public sealed record WarningState(DateTimeOffset ExpiresAt, int? Threshold);

/// <summary>A warning raised just now.</summary>
public sealed record ExpiryWarning(ExpiryItem Item, int Threshold, string Text);

/// <summary>
/// One warning per threshold per item, kept across restarts as settings (<c>expiry:warned:&lt;item key&gt;</c>). An item
/// that reaches several thresholds at once (first seen with 2 days left) gets one warning, for the worst. A later date
/// (renewed, or set again by hand) starts over; an earlier one never does, so two certificates taking turns on one name
/// can't make the warnings repeat.
/// </summary>
public static class ExpiryWarnings
{
    public const string Prefix = "expiry:warned:";
    public const string Action = "expiry.warning";

    /// <summary>A state row is dropped once its item is gone and its date is this far past.</summary>
    public static readonly TimeSpan KeepAfterExpiry = TimeSpan.FromDays(60);

    private const int UsesInText = 3;

    /// <summary>The state to keep (null: nothing to keep) and the warning to raise, if any. Pure, for tests.</summary>
    public static (WarningState? Next, int? Raise) Decide(ExpiryItem item, WarningState? state, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(item);
        if (!item.Warns || item.ExpiresAt is not { } expiresAt)
        {
            return (state, null);
        }

        var reached = ExpiryRules.Reached(item, now);
        if (state is null || expiresAt > state.ExpiresAt)
        {
            // New, or given a later date: only what it has reached now counts.
            return reached is null && state is null ? (null, null) : (new WarningState(expiresAt, reached), reached);
        }

        return ExpiryRules.IsWorse(reached, state.Threshold)
            ? (state with { Threshold = reached }, reached)
            : (state, null);
    }

    /// <summary>
    /// Raises the warnings that are due, each as an audit entry (actor <c>system</c>), and saves what was warned. Returns
    /// what it raised.
    /// </summary>
    public static async Task<IReadOnlyList<ExpiryWarning>> RaiseAsync(
        RiggingDb db, IReadOnlyList<ExpiryItem> items, DateTimeOffset now, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(items);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var rows = await db.Settings.AsTracking().Where(s => s.Key.StartsWith(Prefix)).ToDictionaryAsync(s => s.Key, StringComparer.Ordinal, ct);
        var raised = new List<ExpiryWarning>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in items)
        {
            var key = Prefix + item.Key;
            if (!seen.Add(key))
            {
                continue;
            }

            var row = rows.GetValueOrDefault(key);
            var state = Read(row?.Value);
            var (next, raise) = Decide(item, state, now);
            if (next != state)
            {
                if (next is null)
                {
                    if (row is not null)
                    {
                        db.Settings.Remove(row);
                    }
                }
                else
                {
                    if (row is null)
                    {
                        row = new Setting { Key = key };
                        db.Settings.Add(row);
                    }

                    row.Value = JsonSerializer.Serialize(next);
                    row.UpdatedAt = now;
                }
            }

            if (raise is { } threshold)
            {
                var warning = new ExpiryWarning(item, threshold, Text(item, now));
                raised.Add(warning);
                AuditLog.Add(db, AuditLog.System, Action, warning.Text);
            }
        }

        // Forget items that are gone, once their date is well past.
        foreach (var (key, row) in rows)
        {
            if (!seen.Contains(key) && (Read(row.Value) is not { } old || old.ExpiresAt < now - KeepAfterExpiry))
            {
                db.Settings.Remove(row);
            }
        }

        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return raised;
    }

    /// <summary>The warning's sentence, with the first few places it's used.</summary>
    public static string Text(ExpiryItem item, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(item);
        var uses = item.UsedBy.Select(u => u.Text).Distinct(StringComparer.Ordinal).ToList();
        var used = uses.Count switch
        {
            0 => "",
            <= UsesInText => $" Used by {string.Join(", ", uses)}.",
            _ => $" Used by {string.Join(", ", uses.Take(UsesInText))} and {uses.Count - UsesInText} more.",
        };
        return ExpiryRules.Sentence(item, now) + used;
    }

    private static WarningState? Read(string? value)
    {
        if (value is null)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<WarningState>(value);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
