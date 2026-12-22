using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Data;
using Rigging.Web.HomePort;
using Rigging.Web.Settings;

namespace Rigging.Web.Status;

/// <summary>Every app's wired status at one moment, and the HomePort snapshot it was computed with (null: not set up).</summary>
public sealed record AppStatusList(IReadOnlyList<AppStatus> Apps, HomePortSnapshot? HomePort, DateTimeOffset ComputedAt);

/// <summary>
/// Where the API and MCP get app statuses. <see cref="StoredAppStatusSource"/> is a minimal stand-in; the Apps page's
/// status service replaces it by registering itself as this interface.
/// </summary>
public interface IAppStatusSource
{
    Task<AppStatusList> GetAsync(CancellationToken ct);
}

/// <summary>
/// The minimal source: the stored inventories of active hosts and a HomePort snapshot (cached for
/// <see cref="HomePortCacheTime"/>), through <see cref="AppStatusEngine.Compute"/>. It doesn't resolve DNS or ask agents
/// for certificates, so those columns say "not checked", and it knows no host addresses or edge host.
/// </summary>
internal sealed class StoredAppStatusSource(IServiceScopeFactory scopes, TimeProvider time) : IAppStatusSource
{
    public static readonly TimeSpan HomePortCacheTime = TimeSpan.FromSeconds(30);

    private readonly Lock _gate = new();
    private (Task<HomePortSnapshot?> Fetch, DateTimeOffset At)? _homePort;

    public async Task<AppStatusList> GetAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var records = await db.Inventories.AsNoTracking()
            .Join(db.Hosts.Where(h => !h.Removed), i => i.HostId, h => h.Id, (i, h) => i)
            .ToListAsync(ct);
        var hosts = new List<HostInventory>();
        foreach (var record in records)
        {
            if (Snapshot(record) is { } snapshot)
            {
                hosts.Add(new HostInventory(record.HostId, snapshot, []));
            }
        }

        var homePort = await HomePortAsync().WaitAsync(ct);
        var now = time.GetUtcNow();
        var apps = AppStatusEngine.Compute(hosts, homePort,
            new Dictionary<string, IReadOnlyList<IPAddress>>(), new Dictionary<string, CertificateStatus>(), new StatusOptions(now));
        return new AppStatusList(apps, homePort, now);
    }
    private static InventorySnapshot? Snapshot(InventoryRecord record)
    {
        try
        {
            return JsonSerializer.Deserialize<InventorySnapshot>(record.SnapshotJson, RiggingJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // One fetch at a time, shared by every caller for a while, so a busy API doesn't hammer HomePort.
    private Task<HomePortSnapshot?> HomePortAsync()
    {
        lock (_gate)
        {
            var now = time.GetUtcNow();
            if (_homePort is { } cached && now - cached.At < HomePortCacheTime)
            {
                return cached.Fetch;
            }

            var fetch = FetchHomePortAsync();
            _homePort = (fetch, now);
            return fetch;
        }
    }

    private async Task<HomePortSnapshot?> FetchHomePortAsync()
    {
        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var connection = await HomePortSettings.GetAsync(services.GetRequiredService<RiggingDb>(), services.GetRequiredService<IDataProtectionProvider>());
        return connection.IsConfigured
            ? await services.GetRequiredService<HomePortClient>().FetchAsync(connection.Url!, connection.Token!, CancellationToken.None)
            : null;
    }
}