using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Data;
using Rigging.Web.Status;

namespace Rigging.Web.Agents;

/// <summary>
/// Asks every connected agent for <c>host.facts</c> and <c>inventory.list</c> when it connects and then every
/// <see cref="AgentTiming.Refresh"/>, and stores the latest answer as the host's <see cref="InventoryRecord"/>.
/// Hosts are refreshed in parallel, at most one refresh per host at a time, so a slow agent only delays itself. The
/// first inventory stored after a host connects is announced through <see cref="HostChanges"/>.
/// </summary>
public sealed partial class InventoryRefresh(
    AgentConnections connections,
    HostLocks locks,
    HostChanges changes,
    IServiceScopeFactory scopes,
    Health.HealthWatch health,
    Vpn.VpnWatch vpn,
    AgentTiming timing,
    TimeProvider time,
    ILogger<InventoryRefresh> log) : BackgroundService
{
    private readonly ConcurrentDictionary<string, Task> _running = new(StringComparer.Ordinal);

    // Hosts that connected and haven't had an inventory stored since: storing one is news for the status report.
    private readonly ConcurrentDictionary<string, byte> _firstSinceConnect = new(StringComparer.Ordinal);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var onConnect = Task.Run(async () =>
        {
            await foreach (var hostId in connections.ConnectedAsync(stoppingToken))
            {
                _firstSinceConnect[hostId] = 0;
                TryStart(hostId, stoppingToken);
            }
        }, stoppingToken);

        try
        {
            using var timer = new PeriodicTimer(timing.Refresh, time);
            void Retime() => timer.Period = timing.Refresh;
            timing.Changed += Retime;
            try
            {
                // One saved between reading it and subscribing counts too.
                Retime();
                while (await timer.WaitForNextTickAsync(stoppingToken))
                {
                    foreach (var hostId in connections.ConnectedHostIds)
                    {
                        TryStart(hostId, stoppingToken);
                    }
                }
            }
            finally
            {
                timing.Changed -= Retime;
            }
        }
        finally
        {
            await Task.WhenAll([.. _running.Values, onConnect.ContinueWith(_ => { }, TaskScheduler.Default)]);
        }
    }

    /// <summary>
    /// Starts a refresh of the host in the background, unless it's not connected or its last refresh is still running.
    /// </summary>
    internal bool TryStart(string hostId, CancellationToken ct)
    {
        if (!connections.IsConnected(hostId))
        {
            return false;
        }

        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!_running.TryAdd(hostId, done.Task))
        {
            return false;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await RefreshAsync(hostId, ct);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
            {
                // Shutting down.
            }
            finally
            {
                _running.TryRemove(hostId, out _);
                done.SetResult();
            }
        }, CancellationToken.None);
        return true;
    }

    /// <summary>
    /// Reads the host's inventory now, after a change, so the status shows it without waiting. A refresh already running
    /// may have started before the change, so it's waited out first.
    /// </summary>
    public async Task RefreshNowAsync(string hostId, CancellationToken ct)
    {
        if (_running.TryGetValue(hostId, out var older))
        {
            await older.WaitAsync(ct);
        }

        TryStart(hostId, ct);
        if (_running.TryGetValue(hostId, out var newer))
        {
            await newer.WaitAsync(ct);
        }

        changes.Notify();
    }

    /// <summary>Refreshes one host. Failures are logged by code and retried on the next round.</summary>
    private async Task RefreshAsync(string hostId, CancellationToken ct)
    {
        try
        {
            var facts = await connections.CallAsync<HostFacts>(hostId, AgentOps.HostFacts, null, ct);
            var snapshot = await connections.CallAsync<InventorySnapshot>(hostId, AgentOps.InventoryList, null, ct);
            if (facts is null || snapshot is null || !Status.SnapshotCheck.IsComplete(snapshot))
            {
                throw new AgentCallException(Contracts.Channel.ChannelErrors.BadResult);
            }

            if (await SaveAsync(hostId, facts, snapshot, ct))
            {
                try
                {
                    // Under the lock, so a host removed meanwhile doesn't get its history written back.
                    using var hostLock = await locks.AcquireAsync(hostId, ct);
                    await health.ObserveAsync(hostId, facts, snapshot, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    // Health over time is extra: the stored inventory stands, and the next refresh tries again.
                    LogFailed(hostId, "health-" + e.GetType().Name);
                }

                try
                {
                    using var hostLock = await locks.AcquireAsync(hostId, ct);
                    await vpn.ObserveAsync(hostId, snapshot, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    // Extra as well: the next refresh tries again.
                    LogFailed(hostId, "vpn-" + e.GetType().Name);
                }

                if (_firstSinceConnect.TryRemove(hostId, out _))
                {
                    changes.Notify();
                }
            }
        }
        catch (AgentCallException ex)
        {
            LogFailed(hostId, ex.Code);
        }
        catch (DbUpdateException)
        {
            LogFailed(hostId, "db-update");
        }
    }

    /// <summary>
    /// Stores the host's inventory, under the host's lock so it can't interleave with removal: the host is checked
    /// and the record written while removal waits. False when the host is gone or removed.
    /// </summary>
    internal async Task<bool> SaveAsync(string hostId, HostFacts facts, InventorySnapshot snapshot, CancellationToken ct)
    {
        using var hostLock = await locks.AcquireAsync(hostId, ct);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId && !h.Removed, ct);
        if (host is null)
        {
            return false;
        }

        var record = await db.Inventories.FindAsync([hostId], ct);
        if (record is null)
        {
            record = new InventoryRecord { HostId = hostId, SnapshotJson = "" };
            db.Inventories.Add(record);
        }

        record.TakenAt = snapshot.At;
        record.SnapshotJson = JsonSerializer.Serialize(snapshot, RiggingJson.Options);
        record.HostFactsJson = JsonSerializer.Serialize(facts, RiggingJson.Options);
        host.LastSeenAt = time.GetUtcNow();
        var found = HostAddressDetection.Pick(facts.Addresses, connections.SourceAddress(hostId), snapshot.Networks);
        var moved = await HostWirings.SetDetectedAsync(db, host, found, ct);
        await db.SaveChangesAsync(ct);
        if (moved)
        {
            changes.Notify();
        }

        return true;
    }

    [LoggerMessage(LogLevel.Warning, "Inventory refresh for host {HostId} failed: {Code}")]
    private partial void LogFailed(string hostId, string code);
}
