using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Agents;

/// <summary>A paired host, as the Hosts page shows it.</summary>
public sealed record HostSummary(
    string Id,
    string Name,
    string Fingerprint,
    DateTimeOffset PairedAt,
    DateTimeOffset? LastSeenAt,
    string? AgentVersion,
    bool Connected);

/// <summary>The paired hosts: list and remove. Pairing itself is <see cref="PairingCodes"/>.</summary>
public sealed class Hosts(AgentConnections connections, HostLocks locks, HostChanges changes, TimeProvider time)
{
    /// <summary>Active (not removed) hosts by name.</summary>
    public async Task<IReadOnlyList<HostSummary>> ListAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var hosts = await db.Hosts.AsNoTracking().Where(h => !h.Removed).OrderBy(h => h.Name).ToListAsync(ct);
        return [.. hosts.Select(ToSummary)];
    }

    /// <summary>One active host, or null.</summary>
    public async Task<HostSummary?> GetAsync(RiggingDb db, string hostId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var host = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId && !h.Removed, ct);
        return host is null ? null : ToSummary(host);
    }

    /// <summary>
    /// Marks the host removed (its row stays for history, its inventory goes), audits <c>host.removed</c> and closes
    /// its connection. Its key is no longer accepted; pairing it again needs a new code. False when there's no such
    /// active host. Runs under the host's lock, so an inventory save in flight finishes first and one after it sees
    /// the host removed; either way no inventory is left behind.
    /// </summary>
    public async Task<bool> RemoveAsync(RiggingDb db, int adminId, string hostId, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(db);
        using var hostLock = await locks.AcquireAsync(hostId, ct);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId && !h.Removed, ct);
        if (host is null)
        {
            return false;
        }

        host.Removed = true;
        await db.Inventories.Where(i => i.HostId == hostId).ExecuteDeleteAsync(ct);
        // So a machine paired again isn't taken to share its address with its old self.
        var detected = Status.HostWirings.DetectedKey(hostId);
        await db.Settings.Where(s => s.Key == detected).ExecuteDeleteAsync(ct);
        var health = Health.HealthWatch.KeyPrefix + hostId;
        var vpn = Vpn.VpnWatch.KeyPrefix + hostId;
        await db.Settings.Where(s => s.Key == health || s.Key == vpn).ExecuteDeleteAsync(ct);
        var admin = await db.Admins.Where(a => a.Id == adminId).Select(a => a.UserName).FirstOrDefaultAsync(ct);
        AgentAudit.Add(db, time, $"admin {admin ?? adminId.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
            "host.removed", AgentAudit.Agent(host.Name, host.Id), address);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        connections.Revoke(hostId);
        changes.Notify();
        return true;
    }

    private HostSummary ToSummary(AgentHost h) =>
        new(h.Id, h.Name, h.Fingerprint, h.PairedAt, h.LastSeenAt, h.AgentVersion, connections.IsConnected(h.Id));
}
