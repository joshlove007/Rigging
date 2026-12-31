using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;
using Rigging.Web.Expiry;

namespace Rigging.Web.Alerts;

/// <summary>
/// Reads the audit log as it grows and turns the entries that matter into alerts (HomePort's <c>AuditAlerts</c> and
/// watcher, much reduced). Watching the log rather than calling from each feature means nothing that's audited can be
/// missed, whichever code path wrote it. An alert is built from the action and who did it, never the entry's detail
/// (it can hold names and values people typed), except for an expiry warning, whose detail is Rigging's own wording.
/// Where it got to is saved, so a restart picks up from there; on its very first run it starts from the end of the log
/// rather than alerting on history.
/// </summary>
internal sealed partial class AlertWatcher(IServiceScopeFactory scopes, AlertSender sender, TimeProvider time, ILogger<AlertWatcher> logger)
    : BackgroundService
{
    public const string CheckpointKey = "alerts.checkpoint";
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(15);
    private const int Batch = 500;
    private readonly SemaphoreSlim _scanning = new(1, 1);

    /// <summary>What each watched action means: its event and how it reads after "by someone".</summary>
    internal static readonly IReadOnlyDictionary<string, (AlertEvent Event, string Title)> Actions = new Dictionary<string, (AlertEvent, string)>(StringComparer.Ordinal)
    {
        ["admin.created"] = (AlertEvent.AdminChange, "Admin account created"),
        ["admin.jit-created"] = (AlertEvent.AdminChange, "Admin account created at first sign-in"),
        ["admin.approved"] = (AlertEvent.AdminChange, "Admin account approved"),
        ["admin.enabled"] = (AlertEvent.AdminChange, "Admin account enabled"),
        ["admin.disabled"] = (AlertEvent.AdminChange, "Admin account disabled"),
        ["admin.linked"] = (AlertEvent.AdminChange, "Admin account linked to a sign-in provider"),
        ["admin.unlinked"] = (AlertEvent.AdminChange, "Admin account unlinked from a sign-in provider"),
        ["admin.password.reset"] = (AlertEvent.AdminChange, "Admin password reset"),
        ["admin.totp.reset"] = (AlertEvent.AdminChange, "Admin two-factor sign-in reset"),
        ["signin.sso.disabled"] = (AlertEvent.SignInChange, "Single sign-on turned off"),
        ["signin.sso.enabled"] = (AlertEvent.SignInChange, "Single sign-on turned on"),
        ["host.paired"] = (AlertEvent.HostPairing, "Host paired"),
        ["host.removed"] = (AlertEvent.HostPairing, "Host removed"),
        ["connections.save"] = (AlertEvent.Credential, "Connection saved"),
        ["connections.delete"] = (AlertEvent.Credential, "Connection deleted"),
        ["settings.dns"] = (AlertEvent.Credential, "DNS provider settings changed"),
        ["settings.arcane"] = (AlertEvent.Credential, "Arcane settings changed"),
        ["settings.portal"] = (AlertEvent.Credential, "Portal settings changed"),
        ["settings.portal.removed"] = (AlertEvent.Credential, "Portal removed"),
        ["settings.homeport.token"] = (AlertEvent.Credential, "HomePort token changed"),
        ["store.recovery.show"] = (AlertEvent.Credential, "Secret store recovery key shown"),
        ["store.recovery.replace"] = (AlertEvent.Credential, "Secret store recovery key replaced"),
        ["store.recovery.saved"] = (AlertEvent.Credential, "Secret store recovery key saved"),
        ["apitoken.create"] = (AlertEvent.Credential, "API token created"),
        [AlertSettingsStore.SavedAction] = (AlertEvent.AlertsChanged, "Alert settings changed"),
        [ExpiryWarnings.Action] = (AlertEvent.ExpiryWarning, "Something is about to expire"),
    };

    /// <summary>The alert for <paramref name="entry"/>, or null when it isn't one that alerts.</summary>
    internal static Alert? Classify(AuditEntry entry)
    {
        if (!Actions.TryGetValue(entry.Action, out var known))
        {
            // Every sign-in setting (providers, LDAP, local accounts, certificates, the sign-in page) is tier 0.
            if (!entry.Action.StartsWith("settings.signin.", StringComparison.Ordinal))
            {
                return null;
            }

            known = (AlertEvent.SignInChange, "Sign-in settings changed");
        }

        var id = entry.Id.ToString(CultureInfo.InvariantCulture);
        if (known.Event == AlertEvent.ExpiryWarning)
        {
            var text = AlertPayload.Short(entry.Details ?? "Something Rigging tracks is about to expire.", 300);
            return new Alert(known.Event, known.Title, text + " See Settings > Expiring.", entry.At, "expiry:" + text);
        }

        var by = AlertPayload.Short(entry.Actor);
        var where = string.IsNullOrEmpty(entry.Address) ? "" : $" from {AlertPayload.Short(entry.Address, 45)}";
        return new Alert(known.Event, known.Title,
            $"{known.Title} by {by}{where}. If that wasn't expected, check the audit log (entry {id}).", entry.At, $"audit:{id}");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval, time);
        do
        {
            try
            {
                await ScanAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                LogScanFailed(exception.GetType().Name);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    /// <summary>Reads what's new in the audit log, queues its alerts and saves where it got to. Returns how many it queued.</summary>
    internal async Task<int> ScanAsync(CancellationToken ct)
    {
        // One scan at a time, so an entry is never queued twice.
        await _scanning.WaitAsync(ct);
        try
        {
            return await ScanOnceAsync(ct);
        }
        finally
        {
            _scanning.Release();
        }
    }

    public override void Dispose()
    {
        _scanning.Dispose();
        base.Dispose();
    }

    private async Task<int> ScanOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == CheckpointKey, ct);
        if (row is null || !long.TryParse(row.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var after))
        {
            var last = await db.Audit.MaxAsync(a => (long?)a.Id, ct) ?? 0;
            await SaveAsync(db, row, last, ct);
            return 0;
        }

        var queued = 0;
        while (true)
        {
            var entries = await db.Audit.AsNoTracking().Where(a => a.Id > after).OrderBy(a => a.Id).Take(Batch).ToListAsync(ct);
            if (entries.Count == 0)
            {
                return queued;
            }

            foreach (var entry in entries)
            {
                if (Classify(entry) is { } alert && sender.TryQueue(alert))
                {
                    queued++;
                }
            }

            after = entries[^1].Id;
            row = await SaveAsync(db, row, after, ct);
        }
    }

    private static async Task<Setting> SaveAsync(RiggingDb db, Setting? row, long after, CancellationToken ct)
    {
        if (row is null)
        {
            row = new Setting { Key = CheckpointKey };
            db.Settings.Add(row);
        }

        row.Value = after.ToString(CultureInfo.InvariantCulture);
        row.UpdatedAt = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(ct);
        return row;
    }

    [LoggerMessage(LogLevel.Warning, "Reading the audit log for alerts failed: {Error}")]
    private partial void LogScanFailed(string error);
}
