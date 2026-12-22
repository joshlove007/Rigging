using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Rigging.Contracts;
using Rigging.Web.Data;

namespace Rigging.Web.Agents;

/// <summary>
/// Asks every connected agent for <c>host.facts</c> and <c>inventory.list</c> when it connects and then every
/// <see cref="AgentOptions.InventoryInterval"/>, and stores the latest answer as the host's <see cref="InventoryRecord"/>.
/// </summary>
public sealed partial class InventoryRefresh(
    AgentConnections connections,
    IServiceScopeFactory scopes,
    IOptions<AgentOptions> options,
    TimeProvider time,
    ILogger<InventoryRefresh> log) : BackgroundService
{
    private readonly SemaphoreSlim _one = new(1, 1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var onConnect = Task.Run(async () =>
        {
            await foreach (var hostId in connections.Connected.ReadAllAsync(stoppingToken))
            {
                await RefreshAsync(hostId, stoppingToken);
            }
        }, stoppingToken);

        using var timer = new PeriodicTimer(options.Value.InventoryInterval, time);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            foreach (var hostId in connections.ConnectedHostIds)
            {
                await RefreshAsync(hostId, stoppingToken);
            }
        }

        await onConnect;
    }

    /// <summary>Refreshes one host. Failures are logged by code and retried on the next round.</summary>
    internal async Task RefreshAsync(string hostId, CancellationToken ct)
    {
        await _one.WaitAsync(ct);
        try
        {
            var facts = await connections.CallAsync<HostFacts>(hostId, AgentOps.HostFacts, null, ct);
            var snapshot = await connections.CallAsync<InventorySnapshot>(hostId, AgentOps.InventoryList, null, ct);
            if (facts is null || snapshot is null)
            {
                throw new AgentCallException(Contracts.Channel.ChannelErrors.BadResult);
            }

            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId && !h.Removed, ct);
            if (host is null)
            {
                return;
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
            await db.SaveChangesAsync(ct);
        }
        catch (AgentCallException ex)
        {
            LogFailed(hostId, ex.Code);
        }
        catch (DbUpdateException)
        {
            LogFailed(hostId, "db-update");
        }
        finally
        {
            _one.Release();
        }
    }

    public override void Dispose()
    {
        _one.Dispose();
        base.Dispose();
    }

    [LoggerMessage(LogLevel.Warning, "Inventory refresh for host {HostId} failed: {Code}")]
    private partial void LogFailed(string hostId, string code);
}
