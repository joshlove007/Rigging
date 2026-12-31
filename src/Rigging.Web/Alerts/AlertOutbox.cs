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
    private const string Purpose = "Rigging.Alerts.Outbox";

    private IDataProtector Protector => protection.CreateProtector(Purpose);

    public static string Key(Guid id) => Prefix + id.ToString("N");

    /// <summary>Adds <paramref name="item"/> to <paramref name="db"/> without saving, so it can join a caller's transaction.</summary>
    public void Add(RiggingDb db, OutboxItem item)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(item);
        db.Settings.Add(new Setting
        {
            Key = Key(item.Alert.Id),
            ProtectedValue = Protector.Protect(JsonSerializer.Serialize(item)),
            UpdatedAt = item.Alert.Time,
        });
    }

    public async Task AddAsync(OutboxItem item, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        Add(db, item);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>Up to <paramref name="max"/> waiting alerts, oldest first, leaving out <paramref name="except"/>.</summary>
    public async Task<List<OutboxItem>> ReadAsync(IReadOnlySet<Guid> except, int max, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var skip = except.Select(Key).ToList();
        var rows = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(Prefix) && !skip.Contains(s.Key))
            .OrderBy(s => s.UpdatedAt).Take(max).ToListAsync(ct);
        var items = new List<OutboxItem>();
        foreach (var row in rows)
        {
            try
            {
                if (JsonSerializer.Deserialize<OutboxItem>(Protector.Unprotect(row.ProtectedValue ?? "")) is { } item)
                {
                    items.Add(item);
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

    public async Task<int> CountAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<RiggingDb>().Settings.CountAsync(s => s.Key.StartsWith(Prefix), ct);
    }

    public async Task RemoveAsync(Guid id, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var key = Key(id);
        await scope.ServiceProvider.GetRequiredService<RiggingDb>().Settings.Where(s => s.Key == key).ExecuteDeleteAsync(ct);
    }
}
