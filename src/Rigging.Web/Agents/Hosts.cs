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
public sealed class Hosts(AgentConnections connections, TimeProvider time)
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
    /// active host.
    /// </summary>
    public async Task<bool> RemoveAsync(RiggingDb db, int adminId, string hostId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hostId && !h.Removed, ct);
        if (host is null)
        {
            return false;
        }

        host.Removed = true;
        await db.Inventories.Where(i => i.HostId == hostId).ExecuteDeleteAsync(ct);
        var admin = await db.Admins.Where(a => a.Id == adminId).Select(a => a.UserName).FirstOrDefaultAsync(ct);
        AgentAudit.Add(db, time, $"admin {admin ?? adminId.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
            "host.removed", AgentAudit.Agent(host.Name, host.Id), null);
        await db.SaveChangesAsync(ct);
        connections.Disconnect(hostId);
        return true;
    }

    private HostSummary ToSummary(AgentHost h) =>
        new(h.Id, h.Name, h.Fingerprint, h.PairedAt, h.LastSeenAt, h.AgentVersion, connections.IsConnected(h.Id));
}
