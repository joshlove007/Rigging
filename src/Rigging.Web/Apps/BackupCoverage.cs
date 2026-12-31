using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Status;

namespace Rigging.Web.Apps;

/// <summary>
/// Backup coverage (FEAT-007): asks each connected host's agent what Arcane has backed up (<c>arcane.backups</c>) and
/// keeps the answer per host in the database, where the app status reads it. Arcane does the backing up; "Back up now"
/// is <see cref="AppsService.BackUpAsync"/>.
/// </summary>
public sealed partial class BackupCoverage(
    AgentConnections connections, IServiceScopeFactory scopes, StatusService status, TimeProvider time,
    ILogger<BackupCoverage> log) : BackgroundService
{
    public const string KeyPrefix = "appbackups.";
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);
    public static readonly TimeSpan Tick = TimeSpan.FromMinutes(5);

    public static readonly TimeSpan FirstLook = TimeSpan.FromMinutes(1);

    // The agent stops checking after two and a half minutes.
    private static readonly TimeSpan CallTimeout = TimeSpan.FromMinutes(3);

    private readonly ConcurrentDictionary<string, SemaphoreSlim> _locks = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _tried = new(StringComparer.Ordinal);

    // A check that couldn't see everything is tried again on the next round.
    private readonly ConcurrentDictionary<string, bool> _incomplete = new(StringComparer.Ordinal);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(FirstLook, time, stoppingToken);
            using var timer = new PeriodicTimer(Tick, time);
            do
            {
                foreach (var hostId in connections.ConnectedHostIds)
                {
                    if (_tried.TryGetValue(hostId, out var tried) && !_incomplete.GetValueOrDefault(hostId)
                        && time.GetUtcNow() - tried < Interval - Tick)
                    {
                        continue;
                    }

                    try
                    {
                        await CheckNowAsync(hostId, stoppingToken);
                    }
                    catch (Exception exception) when (exception is not OperationCanceledException && exception is not OutOfMemoryException)
                    {
                        LogFailed(hostId, exception.GetType().Name);
                    }
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>The host's last check, or null when there's none yet.</summary>
    public async Task<HostBackups?> ForAsync(string hostId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var key = KeyPrefix + hostId;
        var value = await db.Settings.AsNoTracking().Where(s => s.Key == key).Select(s => s.Value).FirstOrDefaultAsync(ct);
        return Parse(value);
    }

    /// <summary>Every host's last check, by host id.</summary>
    internal static async Task<IReadOnlyDictionary<string, HostBackups>> ReadAllAsync(RiggingDb db, CancellationToken ct)
    {
        var rows = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(KeyPrefix))
            .Select(s => new { s.Key, s.Value }).ToListAsync(ct);
        var all = new Dictionary<string, HostBackups>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            if (Parse(row.Value) is { } backups)
            {
                all[row.Key[KeyPrefix.Length..]] = backups;
            }
        }

        return all;
    }

    /// <summary>
    /// Asks the host now. Returns null, or why it couldn't ask, in words for the page. An agent that's offline keeps its
    /// last answer, shown with when it was checked.
    /// </summary>
    public async Task<string?> CheckNowAsync(string hostId, CancellationToken ct)
    {
        var gate = _locks.GetOrAdd(hostId, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            _tried[hostId] = time.GetUtcNow();
            BackupCoverageReport report;
            try
            {
                report = await connections.CallAsync<BackupCoverageReport>(hostId, AgentOps.ArcaneBackups, null, CallTimeout, ct);
            }
            catch (AgentCallException exception)
            {
                _incomplete[hostId] = exception.Code != ChannelErrors.OpNotAllowed;
                return exception.Code switch
                {
                    ChannelErrors.NotConnected or ChannelErrors.Disconnected => "The host's agent isn't connected.",
                    ChannelErrors.OpNotAllowed => "The host's agent is too old to check backups. Update the agent first.",
                    ChannelErrors.Timeout => "The agent took too long to answer. Try again in a few minutes.",
                    _ => "The agent couldn't check backups just now.",
                };
            }

            var backups = new HostBackups(time.GetUtcNow(), [.. (report.Apps ?? []).Take(1000)], report.Problem);
            await SaveAsync(hostId, backups, ct);
            _incomplete[hostId] = report.Problem is not null || backups.Apps.Any(a => a.Problem is not null);
            status.MarkStale();
            return report.Problem;
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task SaveAsync(string hostId, HostBackups backups, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var key = KeyPrefix + hostId;
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == key, ct);
        if (row is null)
        {
            row = new Setting { Key = key };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize(backups, RiggingJson.Options);
        row.UpdatedAt = time.GetUtcNow();
        await db.SaveChangesAsync(ct);
    }

    private static HostBackups? Parse(string? json)
    {
        try
        {
            return string.IsNullOrEmpty(json) ? null
                : JsonSerializer.Deserialize<HostBackups>(json, RiggingJson.Options) is { Apps: not null } backups ? backups : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    [LoggerMessage(LogLevel.Warning, "Checking host {HostId}'s backups failed: {Error}")]
    private partial void LogFailed(string hostId, string error);
}
