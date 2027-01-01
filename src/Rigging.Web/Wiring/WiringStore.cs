using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Settings;

namespace Rigging.Web.Wiring;

/// <summary>
/// What Rigging made for one app. <see cref="OwnerRef"/> is on every HomePort item of the wiring, which is how
/// Unwire finds them again; <see cref="Dns"/> is a record and <see cref="Proxy"/> a reverse proxy rule this wiring
/// created. <see cref="Done"/>: finished without anything in HomePort, as asked. <see cref="Gated"/>: what was asked of
/// HomePort includes a gate route. <see cref="Upstream"/> is where the app listens, as it was rigged; null for wirings from
/// before it was kept, or that needed none.
/// </summary>
public sealed record WiringRecord(
    string AppName, string Address, string OwnerRef, PlanRef Wire, PlanRef? Unwire = null, WiringDns? Dns = null,
    WiringProxy? Proxy = null, string? Portal = null, string? HealthPath = null, bool Done = false, bool Gated = false,
    string? Upstream = null);

/// <param name="Name">The full name.</param>
/// <param name="Zone">The zone it was made in; null for wirings from before there could be several.</param>
public sealed record WiringDns(string HostId, string Name, string Type, string? Zone = null);

/// <param name="ConnectionId">Null when the save's answer never came: the agent's first proxy.</param>
/// <param name="RuleId">Null until DSM has confirmed the rule; it's then found by the wiring's name.</param>
/// <param name="ToGate">DSM confirmed the rule points at HomePort's gate rather than the app.</param>
public sealed record WiringProxy(string HostId, string? ConnectionId = null, string? RuleId = null, bool ToGate = false);

/// <summary>Stored as settings, <c>wiring:&lt;host id&gt;:&lt;app id&gt;</c>, so it needs no schema of its own.</summary>
public static class WiringStore
{
    public static string Key(string hostId, string appId) => $"wiring:{hostId}:{appId}";

    public static async Task<WiringRecord?> GetAsync(RiggingDb db, string key, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var value = (await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == key, ct))?.Value;
        return value is null ? null : JsonSerializer.Deserialize<WiringRecord>(value);
    }

    /// <summary>Whether another app's wiring already uses this address.</summary>
    public static async Task<bool> IsTakenAsync(RiggingDb db, string key, string address, CancellationToken ct) =>
        (await OtherAddressesAsync(db, key, ct)).Contains(address);

    /// <summary>The addresses every other app's wiring uses.</summary>
    public static async Task<IReadOnlySet<string>> OtherAddressesAsync(RiggingDb db, string key, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var others = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith("wiring:") && s.Key != key)
            .Select(s => s.Value).ToListAsync(ct);
        return others.OfType<string>().Select(v => JsonSerializer.Deserialize<WiringRecord>(v)?.Address).OfType<string>()
            .ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>Saves and audits. With <paramref name="isNew"/>, throws if the app already has a wiring.</summary>
    public static Task SaveAsync(
        RiggingDb db, string key, WiringRecord record, bool isNew, string actor, string? address, string action, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(record);
        return HomePortSettings.WriteAsync(db, key, setting =>
        {
            if (isNew && setting.Value is not null)
            {
                throw new InvalidOperationException("This app is already rigged.");
            }

            setting.Value = JsonSerializer.Serialize(record);
        }, actor, address, action, $"{record.AppName} at {record.Address} (plan {(record.Unwire ?? record.Wire).PlanId ?? "not known yet"}) [{key}]", ct);
    }

    public static async Task DeleteAsync(RiggingDb db, string key, string actor, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(db);
        await db.Settings.Where(s => s.Key == key).ExecuteDeleteAsync(ct);
        // A copy this context still tracks would stop the same key being added again.
        foreach (var entry in db.ChangeTracker.Entries<Setting>().Where(e => e.Entity.Key == key).ToList())
        {
            entry.State = EntityState.Detached;
        }

        AuditLog.Add(db, actor, "wiring.removed", key, address);
        await db.SaveChangesAsync(ct);
    }
}
