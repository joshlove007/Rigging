using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Alerts;

/// <summary>
/// A tier-0 alert as it was queued: the alert, the channels and secrets in effect then, and the email addresses it goes
/// to, so neither a later settings change nor disabling the only recipient can silence it.
/// </summary>
internal sealed record OutboxItem(Alert Alert, AlertSettings Settings, OutboxSecrets Secrets, IReadOnlyList<string> Recipients)
{
    public AlertConfig Config => new(Settings, new AlertSecrets(Secrets.WebhookUrl, Secrets.WebhookSecret, Secrets.NtfyTopic, Secrets.NtfyToken));
}

/// <summary>The secrets of an <see cref="OutboxItem"/>, only ever stored encrypted. A class, so no generated ToString prints them.</summary>
internal sealed class OutboxSecrets
{
    public string? WebhookUrl { get; init; }

    public string? WebhookSecret { get; init; }

    public string? NtfyTopic { get; init; }

    public string? NtfyToken { get; init; }

    public static OutboxSecrets From(AlertSecrets secrets) => new()
    {
        WebhookUrl = secrets.WebhookUrl,
        WebhookSecret = secrets.WebhookSecret,
        NtfyTopic = secrets.NtfyTopic,
        NtfyToken = secrets.NtfyToken,
    };
}

/// <summary>
/// Tier-0 alerts not delivered yet, kept in Rigging's database (encrypted with Data Protection, like the channel
/// secrets they carry) until every channel is done with them, so a full queue or a restart never loses one.
/// </summary>
internal sealed class AlertOutbox(IServiceScopeFactory scopes, IDataProtectionProvider protection)
{
    public const string Prefix = "alerts.outbox.";
    internal const string Purpose = "Rigging.Alerts.Outbox";

    private IDataProtector Protector => protection.CreateProtector(Purpose);

    /// <summary>
    /// The row's key: for an alert about an audit entry, that entry's id, so the settings table's primary key makes a
    /// second copy impossible (a crash between storing it and saving the watcher's checkpoint stores it again).
    /// </summary>
    public static string Key(Alert alert) => alert.AuditId is { } id
        ? Prefix + "audit-" + id.ToString(System.Globalization.CultureInfo.InvariantCulture)
        : Prefix + alert.Id.ToString("N");

    private const string AuditPrefix = Prefix + "audit-";

    /// <summary>What a delivered audit entry's row is left as, until the watcher's checkpoint has passed it.</summary>
    public const string Sent = "sent";

    /// <summary>Adds <paramref name="item"/> to <paramref name="db"/> without saving, so it can join a caller's transaction.</summary>
    public void Add(RiggingDb db, OutboxItem item)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(item);
        db.Settings.Add(new Setting
        {
            Key = Key(item.Alert),
            ProtectedValue = Protector.Protect(JsonSerializer.Serialize(item)),
            UpdatedAt = item.Alert.Time,
        });
    }

    /// <summary>Stores <paramref name="item"/>. False when it's already stored (or was, and has been sent).</summary>
    public async Task<bool> AddAsync(OutboxItem item, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var key = Key(item.Alert);
        if (await db.Settings.AnyAsync(s => s.Key == key, ct))
        {
            return false;
        }

        Add(db, item);
        try
        {
            await db.SaveChangesAsync(ct);
            return true;
        }
        catch (DbUpdateException exception) when (exception.InnerException is Microsoft.Data.Sqlite.SqliteException { SqliteErrorCode: 19 })
        {
            // Stored by someone else meanwhile: the primary key kept it to one.
            return false;
        }
    }

    /// <summary>Up to <paramref name="max"/> waiting alerts, oldest first, leaving out <paramref name="except"/>.</summary>
    public async Task<List<OutboxItem>> ReadAsync(IReadOnlySet<string> except, int max, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var skip = except.ToList();
        var rows = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(Prefix) && s.ProtectedValue != null && !skip.Contains(s.Key))
            .OrderBy(s => s.UpdatedAt).Take(max).ToListAsync(ct);
        var items = new List<OutboxItem>();
        foreach (var row in rows)
        {
            try
            {
                if (JsonSerializer.Deserialize<OutboxItem>(Protector.Unprotect(row.ProtectedValue ?? "")) is { } item)
                {
                    // Stored before rows were keyed by audit entry (alerts.outbox.<guid>): moved to its key first, so
                    // marking it sent finds it. If that key is already there, this copy is a duplicate and goes.
                    if (row.Key != Key(item.Alert) && !await MoveAsync(db, row, Key(item.Alert), ct))
                    {
                        continue;
                    }

                    if (!except.Contains(Key(item.Alert)))
                    {
                        items.Add(item);
                    }

                    continue;
                }
            }
            catch (Exception exception) when (exception is CryptographicException or JsonException)
            {
            }

            // Unreadable (the keys changed): it can never be sent, so it's dropped rather than retried forever.
            await db.Settings.Where(s => s.Key == row.Key).ExecuteDeleteAsync(ct);
        }

        return items;
    }

    /// <summary>
    /// Renames <paramref name="row"/> to <paramref name="key"/> in one transaction. False when a row with that key
    /// already exists (stored, or sent and kept as a marker): the old row is then deleted and must not be sent.
    /// </summary>
    private static async Task<bool> MoveAsync(RiggingDb db, Setting row, string key, CancellationToken ct)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var exists = await db.Settings.AnyAsync(s => s.Key == key, ct);
        await db.Settings.Where(s => s.Key == row.Key).ExecuteDeleteAsync(ct);
        if (!exists)
        {
            db.Settings.Add(new Setting { Key = key, ProtectedValue = row.ProtectedValue, UpdatedAt = row.UpdatedAt });
            await db.SaveChangesAsync(ct);
        }

        await transaction.CommitAsync(ct);
        return !exists;
    }

    public async Task<int> CountAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<RiggingDb>().Settings.CountAsync(s => s.Key.StartsWith(Prefix) && s.ProtectedValue != null, ct);
    }

    /// <summary>
    /// Done with <paramref name="alert"/>. One about an audit entry is kept as <see cref="Sent"/>, without its secrets,
    /// until the watcher's checkpoint passes the entry (<see cref="PruneSentAsync"/>), so reading the entry again after a
    /// crash finds it and doesn't send it twice.
    /// </summary>
    public async Task RemoveAsync(Alert alert, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var key = Key(alert);
        var rows = scope.ServiceProvider.GetRequiredService<RiggingDb>().Settings.Where(s => s.Key == key);
        if (alert.AuditId is null)
        {
            await rows.ExecuteDeleteAsync(ct);
        }
        else
        {
            await rows.ExecuteUpdateAsync(u => u.SetProperty(s => s.ProtectedValue, (string?)null).SetProperty(s => s.Value, Sent), ct);
        }
    }

    /// <summary>Deletes the sent rows of audit entries up to <paramref name="upTo"/>, which the checkpoint now covers.</summary>
    public async Task PruneSentAsync(long upTo, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var sent = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(AuditPrefix) && s.ProtectedValue == null)
            .Select(s => s.Key).ToListAsync(ct);
        var done = sent.Where(k => long.TryParse(k.AsSpan(AuditPrefix.Length), System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out var id) && id <= upTo).ToList();
        if (done.Count > 0)
        {
            await db.Settings.Where(s => done.Contains(s.Key)).ExecuteDeleteAsync(ct);
        }
    }
}
