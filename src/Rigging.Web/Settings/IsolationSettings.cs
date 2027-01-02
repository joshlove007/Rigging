using System.Net;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Data;

namespace Rigging.Web.Settings;

/// <summary>The range the networks for isolated apps come from (docs/design-isolation.md §2), for every host.</summary>
public static class IsolationSettings
{
    public const string PoolKey = "isolation.pool";

    /// <summary>The saved range, or the default; a hand-edited row that isn't a usable range is ignored.</summary>
    public static async Task<IPNetwork> PoolAsync(RiggingDb db, CancellationToken ct)
    {
        var stored = await db.Settings.AsNoTracking().Where(s => s.Key == PoolKey).Select(s => s.Value).FirstOrDefaultAsync(ct);
        return FirewallPools.Parse(stored) ?? FirewallPools.Parse(FirewallPools.Default)!.Value;
    }

    public static Task SetPoolAsync(RiggingDb db, IPNetwork pool, string actor, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        return HomePortSettings.WriteAsync(db, PoolKey, setting => setting.Value = pool.ToString(), actor, address,
            "settings.isolation.pool", $"set to {pool}", ct);
    }
}
