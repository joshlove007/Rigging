using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Backups;

/// <summary>How often Rigging backs its database up and how many backups it keeps (HomePort's <c>BackupSettings</c>).</summary>
internal sealed record BackupSettings
{
    public const string Off = "off";
    public const string Daily = "daily";
    public const string Weekly = "weekly";
    public const int MaxKeep = 365;

    /// <summary><see cref="Off"/>, <see cref="Daily"/> or <see cref="Weekly"/>. Daily unless someone changes it.</summary>
    public string Schedule { get; init; } = Daily;

    /// <summary>How many backups to keep, newest first; older ones go after each new backup.</summary>
    public int Keep { get; init; } = 14;

    public TimeSpan? Interval => Schedule switch
    {
        Daily => TimeSpan.FromDays(1),
        Weekly => TimeSpan.FromDays(7),
        _ => null,
    };

    public string? Problem() =>
        Schedule is not (Off or Daily or Weekly) ? "Pick how often to back up."
        : Keep is < 1 or > MaxKeep ? $"Keep between 1 and {MaxKeep} backups."
        : null;
}

/// <summary>
/// Backs Rigging's database up on a schedule and on request (ported from HomePort's <c>BackupScheduler</c> and
/// <c>BackupsAdmin</c>), keeps the newest few, and audits each backup. One backup at a time.
/// </summary>
internal sealed partial class BackupService(IServiceScopeFactory scopes, TimeProvider time, BackupDisk disk, ILogger<BackupService> logger) : BackgroundService
{
    public const string SettingsKey = "backups";
    public const string LastRunKey = "backups.last-run";
    public const string LastFailureKey = "backups.last-failure";

    /// <summary>When a failure last raised an alert (<see cref="FailedAction"/>), kept so a restart doesn't send another.</summary>
    public const string LastAlertKey = "backups.last-alert";

    /// <summary>A failure alerts at most once in this long; the rest are audited as <see cref="FailedAgainAction"/>.</summary>
    public static readonly TimeSpan AlertEvery = TimeSpan.FromDays(1);

    /// <summary>After a failed scheduled backup, the next try waits this long, so a failing disk isn't hit every tick.</summary>
    public static readonly TimeSpan FailureBackoff = TimeSpan.FromHours(1);
    public const string BackupAction = "database.backup";
    public const string FailedAction = "database.backup.failed";

    /// <summary>A failure within <see cref="AlertEvery"/> of the one that alerted: audited, but no alert.</summary>
    public const string FailedAgainAction = "database.backup.failed.again";
    public const string SettingsAction = "settings.backups";
    public static readonly TimeSpan Tick = TimeSpan.FromMinutes(15);

    // A daily backup counts as due a little early, so it doesn't creep later by up to a tick every day.
    private static readonly TimeSpan Slack = TimeSpan.FromMinutes(20);

    private readonly SemaphoreSlim _running = new(1, 1);

    public async Task<BackupSettings> ReadSettingsAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        return Parse<BackupSettings>(await ValueAsync(db, SettingsKey, ct)) ?? new BackupSettings();
    }

    public async Task<string?> SaveSettingsAsync(BackupSettings settings, string actor, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        if (settings.Problem() is { } problem)
        {
            return problem;
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await Settings.HomePortSettings.WriteAsync(db, SettingsKey, s => s.Value = JsonSerializer.Serialize(settings), actor, address,
            SettingsAction, $"{settings.Schedule}, keep {settings.Keep}", ct);
        return null;
    }

    /// <summary>The backups, newest first, and where they are.</summary>
    public async Task<(string Folder, List<BackupFile> Files, DateTimeOffset? LastRun)> ListAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var folder = DatabaseBackups.Folder(DatabaseBackups.DatabasePath(db));
        return (folder, DatabaseBackups.List(folder), Parse<DateTimeOffset?>(await ValueAsync(db, LastRunKey, ct)));
    }

    /// <summary>"Back up now": a backup at once, kept like a scheduled one. Returns it, or why it failed.</summary>
    public Task<(BackupFile? File, string? Error)> BackUpNowAsync(string actor, string? address, CancellationToken ct) =>
        RunAsync(actor, address, "on request", ct);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // The first check is a tick after the start, so a start (or a test) never waits on a backup.
        using var timer = new PeriodicTimer(Tick, time);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try
            {
                await RunDueAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                LogFailed(exception.GetType().Name);
            }
        }
    }

    /// <summary>A scheduled backup, if one is due. Returns it, or null.</summary>
    internal async Task<BackupFile?> RunDueAsync(CancellationToken ct)
    {
        var settings = await ReadSettingsAsync(ct);
        if (settings.Interval is not { } interval)
        {
            return null;
        }

        var (_, files, lastRun) = await ListAsync(ct);
        await using (var scope = scopes.CreateAsyncScope())
        {
            var failed = Parse<DateTimeOffset?>(await ValueAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), LastFailureKey, ct));
            if (failed is { } at && time.GetUtcNow() - at < FailureBackoff && (lastRun is null || at > lastRun))
            {
                return null;
            }
        }

        // Kept in settings, so deleting backups by hand doesn't make the next one due early. Before the first run the
        // newest backup on disk stands in.
        var last = lastRun ?? files.FirstOrDefault()?.Created;
        if (last is { } then && time.GetUtcNow() - then < interval - Slack)
        {
            return null;
        }

        return (await RunAsync(AuditLog.System, null, "scheduled", ct)).File;
    }

    private async Task<(BackupFile? File, string? Error)> RunAsync(string actor, string? address, string why, CancellationToken ct)
    {
        await _running.WaitAsync(ct);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var source = DatabaseBackups.DatabasePath(db);
            var settings = await ReadSettingsAsync(ct);
            try
            {
                var file = await DatabaseBackups.CreateAsync(source, time, disk, ct);
                var pruned = DatabaseBackups.Prune(DatabaseBackups.Folder(source), settings.Keep, file.Name);
                AuditLog.Add(db, actor, BackupAction, $"{file.Name} ({why}){(pruned > 0 ? $", {pruned} older removed" : "")}", address);
                await WriteTimeAsync(db, LastRunKey, ct);
                return (file, null);
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or SqliteException or InvalidOperationException)
            {
                LogFailed(exception.GetType().Name);
                var reason = exception switch
                {
                    BackupRefusedException refused => refused.Message,
                    UnauthorizedAccessException or InvalidOperationException => "Rigging can't write to its backups folder",
                    SqliteException => "the database was busy or couldn't be read",
                    _ => "the backup couldn't be written (is the disk full?)",
                };
                // Rigging's own words: the alert for it (AlertWatcher) quotes them.
                var lastRun = Parse<DateTimeOffset?>(await ValueAsync(db, LastRunKey, CancellationToken.None));
                var days = lastRun is { } last ? (int)(time.GetUtcNow() - last).TotalDays : 0;
                var since = lastRun is null ? "; no successful backup yet"
                    : days > 0 ? $"; no successful backup in {days} day{(days == 1 ? "" : "s")}" : "";
                var alerted = Parse<DateTimeOffset?>(await ValueAsync(db, LastAlertKey, CancellationToken.None));
                var alert = alerted is not { } at || time.GetUtcNow() - at >= AlertEvery || at > time.GetUtcNow();
                AuditLog.Add(db, actor, alert ? FailedAction : FailedAgainAction, $"{why}: {reason}{since}", address);
                if (alert)
                {
                    await WriteTimeAsync(db, LastAlertKey, CancellationToken.None);
                }

                await WriteTimeAsync(db, LastFailureKey, CancellationToken.None);
                return (null, $"The backup failed: {reason}.");
            }
        }
        finally
        {
            _running.Release();
        }
    }

    // Saves the audit entries added before it too.
    private async Task WriteTimeAsync(RiggingDb db, string key, CancellationToken ct)
    {
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == key, ct);
        if (row is null)
        {
            row = new Setting { Key = key };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize<DateTimeOffset?>(time.GetUtcNow());
        row.UpdatedAt = time.GetUtcNow();
        await db.SaveChangesAsync(ct);
    }

    private static Task<string?> ValueAsync(RiggingDb db, string key, CancellationToken ct) =>
        db.Settings.AsNoTracking().Where(s => s.Key == key).Select(s => s.Value).FirstOrDefaultAsync(ct);

    private static T? Parse<T>(string? json)
    {
        if (string.IsNullOrEmpty(json))
        {
            return default;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(json);
        }
        catch (JsonException)
        {
            return default;
        }
    }

    public override void Dispose()
    {
        _running.Dispose();
        base.Dispose();
    }

    [LoggerMessage(LogLevel.Warning, "Backing up Rigging's database failed: {Error}")]
    private partial void LogFailed(string error);
}
