using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Settings;

namespace Rigging.Web.Status;

/// <summary>
/// Apps an admin said not to list while they're down (UX-011). Kept until they're shown again, or seen running
/// properly, so the next time one goes down it's news. Stored as settings, <c>quiet:&lt;host id&gt;:&lt;app id&gt;</c>.
/// </summary>
public static class QuietApps
{
    public const string QuietAction = "app.quiet";
    public const string ShownAction = "app.unquiet";

    private const string Prefix = "quiet:";

    public static async Task<IReadOnlySet<(string HostId, string AppId)>> ListAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var keys = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(Prefix)).Select(s => s.Key).ToListAsync(ct);
        // Host ids have no colon; app ids (compose:photos) do.
        return keys.Select(k => k[Prefix.Length..].Split(':', 2)).Where(p => p.Length == 2)
            .Select(p => (p[0], p[1])).ToHashSet();
    }

    /// <param name="name">The app and its host, for the audit; untrusted text.</param>
    public static Task QuietAsync(
        RiggingDb db, string hostId, string appId, string name, string actor, string? address, CancellationToken ct) =>
        HomePortSettings.WriteAsync(db, Key(hostId, appId), s => s.Value = "true", actor, address, QuietAction,
            Details(hostId, appId, name), ct);

    public static async Task ShowAsync(
        RiggingDb db, string hostId, string appId, string name, string actor, string? address, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var key = Key(hostId, appId);
        if (await db.Settings.Where(s => s.Key == key).ExecuteDeleteAsync(ct) == 0)
        {
            return;
        }

        // A copy this context still tracks would stop the same key being added again.
        foreach (var entry in db.ChangeTracker.Entries<Setting>().Where(e => e.Entity.Key == key).ToList())
        {
            entry.State = EntityState.Detached;
        }

        AuditLog.Add(db, actor, ShownAction, Details(hostId, appId, name), address);
        await db.SaveChangesAsync(ct);
    }

    private static string Key(string hostId, string appId) => $"{Prefix}{hostId}:{appId}";

    // The tag puts it in the app's history.
    private static string Details(string hostId, string appId, string name) => $"{name} [{Wiring.WiringStore.Key(hostId, appId)}]";
}
