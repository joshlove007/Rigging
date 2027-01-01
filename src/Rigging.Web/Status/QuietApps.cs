using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Settings;

namespace Rigging.Web.Status;

/// <summary>
/// Apps an admin said not to list, or alert about, while they're down (UX-011). Stored as settings,
/// <c>quiet:&lt;host id&gt;:&lt;app id&gt;</c>, with the containers that were down or unhealthy then. The quiet ends when the
/// admin says so, when those are running properly again, or when a container that was fine breaks: that's news. With no
/// containers in it, only HomePort's gate or Rigging's own check was complaining, and the status report ends it when the
/// gate stops or the app answers the check.
/// </summary>
public static class QuietApps
{
    public const string QuietAction = "app.quiet";
    public const string ShownAction = "app.unquiet";

    private const string Prefix = "quiet:";

    /// <summary>Not running, or failing its health check.</summary>
    public static bool IsDown(ContainerInfo container)
    {
        ArgumentNullException.ThrowIfNull(container);
        return container.State != ContainerState.Running || container.Health == HealthState.Unhealthy;
    }

    /// <summary>The names of the containers that are down now, finished one-shot steps aside.</summary>
    public static IReadOnlyList<string> Down(IEnumerable<ContainerInfo> containers, IReadOnlyList<string>? finished) =>
        [.. containers.Where(IsDown).Select(AppGrouping.ContainerName).Except(finished ?? [], StringComparer.Ordinal)];

    /// <returns>The quieted apps, each with the containers that were down when it was quieted.</returns>
    public static async Task<IReadOnlyDictionary<(string HostId, string AppId), IReadOnlySet<string>>> ListAsync(
        RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var settings = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(Prefix)).Select(s => new { s.Key, s.Value })
            .ToListAsync(ct);
        // Host ids have no colon; app ids (compose:photos) do.
        return settings.Select(s => (Parts: s.Key[Prefix.Length..].Split(':', 2), s.Value)).Where(s => s.Parts.Length == 2)
            .ToDictionary(s => (s.Parts[0], s.Parts[1]), s => (IReadOnlySet<string>)Names(s.Value));
    }

    /// <param name="name">The app and its host, for the audit; untrusted text.</param>
    /// <param name="down">The containers <see cref="Down"/> names now.</param>
    public static Task QuietAsync(
        RiggingDb db, string hostId, string appId, string name, IReadOnlyList<string> down, string actor, string? address,
        CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        return HomePortSettings.WriteAsync(db, Key(hostId, appId), s => s.Value = JsonSerializer.Serialize(down), actor, address,
            QuietAction, Details(hostId, appId, name), ct);
    }

    /// <summary>
    /// Rewrites which containers a quiet is waiting for. Nothing happens if the app was listed again meanwhile.
    /// </summary>
    public static Task NarrowAsync(
        RiggingDb db, string hostId, string appId, IReadOnlyList<string> down, DateTimeOffset now, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var key = Key(hostId, appId);
        var value = JsonSerializer.Serialize(down);
        return db.Settings.Where(s => s.Key == key)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.Value, value).SetProperty(x => x.UpdatedAt, now), ct);
    }

    // A value Rigging can't read names nothing, so the first container down ends the quiet.
    private static HashSet<string> Names(string? json)
    {
        try
        {
            return new(JsonSerializer.Deserialize<string[]>(json ?? "[]") ?? [], StringComparer.Ordinal);
        }
        catch (JsonException)
        {
            return new(StringComparer.Ordinal);
        }
    }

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
