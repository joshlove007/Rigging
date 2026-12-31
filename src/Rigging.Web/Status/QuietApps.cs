using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Settings;

namespace Rigging.Web.Status;

/// <summary>
/// Apps an admin said not to list, or alert about, while they're down (UX-011). Kept until they're shown again, or seen
/// running properly, so the next time one goes down it's news. Stored as settings, <c>quiet:&lt;host id&gt;:&lt;app id&gt;</c>;
/// the value says who can see it recover: <see cref="ContainersDown"/> or <see cref="GateOnly"/>.
/// </summary>
public static class QuietApps
{
    public const string QuietAction = "app.quiet";
    public const string ShownAction = "app.unquiet";

    /// <summary>
    /// Its containers weren't all well: every inventory can see them recover (<see cref="Health.HealthWatch"/>),
    /// whether or not anyone is looking.
    /// </summary>
    public const string ContainersDown = "containers";

    /// <summary>Only HomePort's gate called it unhealthy, so only the status report can see that end.</summary>
    public const string GateOnly = "gate";

    private const string Prefix = "quiet:";

    /// <returns>The quieted apps, each with <see cref="ContainersDown"/> or <see cref="GateOnly"/>.</returns>
    public static async Task<IReadOnlyDictionary<(string HostId, string AppId), string?>> ListAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var settings = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(Prefix)).Select(s => new { s.Key, s.Value })
            .ToListAsync(ct);
        // Host ids have no colon; app ids (compose:photos) do.
        return settings.Select(s => (Parts: s.Key[Prefix.Length..].Split(':', 2), s.Value)).Where(s => s.Parts.Length == 2)
            .ToDictionary(s => (s.Parts[0], s.Parts[1]), s => s.Value);
    }

    /// <param name="name">The app and its host, for the audit; untrusted text.</param>
    /// <param name="why"><see cref="ContainersDown"/> or <see cref="GateOnly"/>.</param>
    public static Task QuietAsync(
        RiggingDb db, string hostId, string appId, string name, string why, string actor, string? address, CancellationToken ct) =>
        HomePortSettings.WriteAsync(db, Key(hostId, appId), s => s.Value = why, actor, address, QuietAction,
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
