using System.Net;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Status;

/// <summary>
/// How a host is reached: whether HomePort's edge runs there (and in which container), which only the admin can say,
/// and the host's own addresses, which gate upstreams may use to reach its published ports.
/// </summary>
/// <param name="Addresses">
/// The ones in use, as normalised IP addresses and host names, lower case: what the admin typed, else what Rigging found.
/// </param>
public sealed record HostWiring(bool RunsEdge, string? EdgeContainer, IReadOnlyList<string> Addresses)
{
    public static readonly HostWiring None = new(false, null, []);

    /// <summary>What Rigging found, whether or not it's in use.</summary>
    public IReadOnlyList<string> Detected { get; init; } = [];

    /// <summary>True when nothing was typed, so <see cref="Addresses"/> are the ones Rigging found.</summary>
    public bool FromDetection { get; init; }

    public IReadOnlyList<string> Typed => FromDetection ? [] : Addresses;

    /// <summary>The found addresses that aren't used with nothing typed, because another host has them too.</summary>
    public IReadOnlyList<AddressConflict> Conflicts { get; init; } = [];
}

/// <summary>Why a found address isn't used.</summary>
/// <param name="Hosts">The other hosts' names.</param>
/// <param name="Typed">Whether it's typed for them, rather than only found on them.</param>
public sealed record AddressConflict(string Address, string Hosts, bool Typed)
{
    public string Reason => Typed
        ? $"Rigging found {Address} but doesn't use it here: it's typed as the address of {Hosts}. If that's wrong, correct it on that host's page."
        : $"Rigging found {Address} on {Hosts} too and can't tell which is right, so it doesn't use it here. Type it on the page of the host that's really reached there.";
}

/// <summary>
/// Stores <see cref="HostWiring"/> as settings, <c>host:&lt;id&gt;:edge</c>, <c>host:&lt;id&gt;:edge-container</c>,
/// <c>host:&lt;id&gt;:addresses</c> (typed) and <c>host:&lt;id&gt;:detected</c>, so it needs no schema of its own.
/// </summary>
public static partial class HostWirings
{
    public static string EdgeKey(string hostId) => $"host:{hostId}:edge";

    public static string EdgeContainerKey(string hostId) => $"host:{hostId}:edge-container";

    public static string AddressesKey(string hostId) => $"host:{hostId}:addresses";

    public static string DetectedKey(string hostId) => $"host:{hostId}:detected";

    public const string DetectedAction = "host.address.detected";

    /// <summary>
    /// The wiring of every host that has any, by host id. Removed hosts have none: their rows stay, and mustn't keep an
    /// address from the same machine paired again.
    /// </summary>
    public static async Task<IReadOnlyDictionary<string, HostWiring>> GetAllAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var settings = await db.Settings.AsNoTracking()
            .Where(s => s.Key.StartsWith("host:"))
            .ToDictionaryAsync(s => s.Key, s => s.Value, StringComparer.Ordinal, ct);

        var hosts = await db.Hosts.AsNoTracking().Select(h => new { h.Id, h.Name, h.Removed }).ToListAsync(ct);
        var removed = hosts.Where(h => h.Removed).Select(h => h.Id);
        var names = hosts.ToDictionary(h => h.Id, h => h.Name, StringComparer.Ordinal);
        var hostIds = settings.Keys.Select(HostIdOf).OfType<string>().Distinct(StringComparer.Ordinal)
            .Except(removed, StringComparer.Ordinal);
        var wirings = hostIds.ToDictionary(id => id, id => Read(settings, id), StringComparer.Ordinal);

        // A found address is only used when it can't be another host's: not typed for one, and not found on two.
        var typed = wirings.SelectMany(w => w.Value.Addresses.Select(a => (Id: w.Key, Address: a))).ToLookup(x => x.Address, x => x.Id, StringComparer.Ordinal);
        var found = wirings.SelectMany(w => w.Value.Detected.Select(a => (Id: w.Key, Address: a))).ToLookup(x => x.Address, x => x.Id, StringComparer.Ordinal);
        foreach (var (id, wiring) in wirings.Where(w => w.Value.Detected.Count > 0).ToList())
        {
            var conflicts = new List<AddressConflict>();
            foreach (var address in wiring.Detected)
            {
                var typedFor = typed[address].Where(other => other != id).ToList();
                var others = typedFor.Count > 0 ? typedFor : found[address].Where(other => other != id).ToList();
                if (others.Count > 0)
                {
                    var named = others.Select(other => names.GetValueOrDefault(other) ?? "another host").Order(StringComparer.Ordinal);
                    conflicts.Add(new(address, string.Join(", ", named), typedFor.Count > 0));
                }
            }

            var usable = wiring.Addresses.Count > 0 ? [] : wiring.Detected.Except(conflicts.Select(c => c.Address), StringComparer.Ordinal).ToList();
            wirings[id] = usable.Count > 0
                ? wiring with { Addresses = usable, FromDetection = true, Conflicts = conflicts }
                : wiring with { Conflicts = conflicts };
        }

        return wirings;
    }

    public static async Task<HostWiring> GetAsync(RiggingDb db, string hostId, CancellationToken ct) =>
        (await GetAllAsync(db, ct)).GetValueOrDefault(hostId) ?? HostWiring.None;

    /// <summary>
    /// Keeps what was found for a host, auditing a change. True when it changed. The caller saves the changes.
    /// </summary>
    public static async Task<bool> SetDetectedAsync(RiggingDb db, AgentHost host, IReadOnlyList<string> found, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(found);
        var value = found.Count == 0 ? null : string.Join(",", found);
        var key = DetectedKey(host.Id);
        if ((await db.Settings.FindAsync([key], ct))?.Value == value)
        {
            return false;
        }

        await SetAsync(db, key, value, ct);
        AuditLog.Add(db, "system", DetectedAction,
            $"host {host.Name} ({host.Id}): {(value is null ? "no address found now" : $"found {string.Join(", ", found)}")}", null);
        return true;
    }

    /// <summary>
    /// Checks and normalises what the admin typed: a container name or id, and addresses separated by commas or
    /// spaces. Returns the problem as a sentence, or null.
    /// </summary>
    public static string? TryParse(bool runsEdge, string? edgeContainer, string? addresses, out HostWiring wiring)
    {
        wiring = HostWiring.None;
        var container = string.IsNullOrWhiteSpace(edgeContainer) ? null : edgeContainer.Trim().TrimStart('/');
        if (container is not null && !ContainerNamePattern().IsMatch(container))
        {
            return "The edge container is a container name or id: letters, digits, dots, dashes and underscores.";
        }

        var list = new List<string>();
        foreach (var item in (addresses ?? "").Split([',', ' ', ';', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (Normalize(item) is not { } address)
            {
                return "Addresses are IP addresses or host names, separated by commas.";
            }

            if (!list.Contains(address, StringComparer.Ordinal))
            {
                list.Add(address);
            }
        }

        if (list.Count > 32)
        {
            return "That's more than 32 addresses.";
        }

        wiring = new HostWiring(runsEdge, runsEdge ? container : null, list);
        return null;
    }

    /// <summary>Saves a host's wiring and audits the change as <c>host.wiring</c>, from <paramref name="address"/> when known.</summary>
    public static async Task SetAsync(RiggingDb db, string hostId, HostWiring wiring, string actor, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(wiring);
        // BEGIN IMMEDIATE, as in HomePortSettings.WriteAsync: two first saves don't both insert, and the host can't be
        // removed between the check and the save.
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var host = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId && !h.Removed, ct)
            ?? throw new InvalidOperationException("There's no such host.");

        await SetAsync(db, EdgeKey(hostId), wiring.RunsEdge ? "true" : null, ct);
        await SetAsync(db, EdgeContainerKey(hostId), wiring.RunsEdge ? wiring.EdgeContainer : null, ct);
        await SetAsync(db, AddressesKey(hostId), wiring.Addresses.Count == 0 ? null : string.Join(",", wiring.Addresses), ct);

        var edge = !wiring.RunsEdge ? "no edge" : wiring.EdgeContainer is { } c ? $"edge in container {c}" : "edge (container found by image)";
        var addresses = wiring.Addresses.Count == 0 ? "no addresses" : $"addresses {string.Join(", ", wiring.Addresses)}";
        AuditLog.Add(db, actor, "host.wiring", $"host {host.Name} ({host.Id}): {edge}, {addresses}", address);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }

    /// <summary>Deletes a host's wiring, for example after it's removed. The caller saves the changes.</summary>
    public static async Task ClearAsync(RiggingDb db, string hostId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var keys = new[] { EdgeKey(hostId), EdgeContainerKey(hostId), AddressesKey(hostId), DetectedKey(hostId) };
        await db.Settings.Where(s => keys.Contains(s.Key)).ExecuteDeleteAsync(ct);
    }

    private static async Task SetAsync(RiggingDb db, string key, string? value, CancellationToken ct)
    {
        var setting = await db.Settings.FindAsync([key], ct);
        if (value is null)
        {
            if (setting is not null)
            {
                db.Settings.Remove(setting);
            }

            return;
        }

        if (setting is null)
        {
            setting = new Setting { Key = key };
            db.Settings.Add(setting);
        }

        setting.Value = value;
        setting.UpdatedAt = DateTimeOffset.UtcNow;
    }

    private static HostWiring Read(Dictionary<string, string?> settings, string hostId)
    {
        var runsEdge = settings.GetValueOrDefault(EdgeKey(hostId)) == "true";
        var container = settings.GetValueOrDefault(EdgeContainerKey(hostId));
        var addresses = settings.GetValueOrDefault(AddressesKey(hostId));
        // Stored values were checked when saved; reading them through the same check keeps a hand-edited row harmless.
        var typed = TryParse(runsEdge, container, addresses, out var wiring) is null ? wiring : new HostWiring(runsEdge, null, []);
        return typed with
        {
            Detected = LanAddresses.Of((settings.GetValueOrDefault(DetectedKey(hostId)) ?? "").Split(',')),
        };
    }

    private static string? HostIdOf(string key)
    {
        var parts = key.Split(':');
        return parts is ["host", { Length: > 0 } id, _] ? id : null;
    }

    private static string? Normalize(string address)
    {
        var text = address.Trim();
        if (text.StartsWith('[') && text.EndsWith(']'))
        {
            text = text[1..^1];
        }

        if (IPAddress.TryParse(text, out var ip))
        {
            return ip.ToString();
        }

        text = text.TrimEnd('.').ToLowerInvariant();
        return HostNamePattern().IsMatch(text) ? text : null;
    }

    [GeneratedRegex(@"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")]
    private static partial Regex ContainerNamePattern();

    [GeneratedRegex(@"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")]
    private static partial Regex HostNamePattern();
}
