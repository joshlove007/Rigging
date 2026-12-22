using System.Net;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Status;

/// <summary>
/// What the admin tells Rigging about a host that its agent doesn't report in v0: whether HomePort's edge runs there
/// (and in which container), and the host's own addresses, which gate upstreams may use to reach its published ports.
/// </summary>
/// <param name="Addresses">Normalised IP addresses and host names, lower case.</param>
public sealed record HostWiring(bool RunsEdge, string? EdgeContainer, IReadOnlyList<string> Addresses)
{
    public static readonly HostWiring None = new(false, null, []);
}

/// <summary>
/// Stores <see cref="HostWiring"/> as settings, <c>host:&lt;id&gt;:edge</c>, <c>host:&lt;id&gt;:edge-container</c> and
/// <c>host:&lt;id&gt;:addresses</c>, so it needs no schema of its own.
/// </summary>
public static partial class HostWirings
{
    public static string EdgeKey(string hostId) => $"host:{hostId}:edge";

    public static string EdgeContainerKey(string hostId) => $"host:{hostId}:edge-container";

    public static string AddressesKey(string hostId) => $"host:{hostId}:addresses";

    /// <summary>The wiring of every host that has any, by host id.</summary>
    public static async Task<IReadOnlyDictionary<string, HostWiring>> GetAllAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var settings = await db.Settings.AsNoTracking()
            .Where(s => s.Key.StartsWith("host:"))
            .ToDictionaryAsync(s => s.Key, s => s.Value, StringComparer.Ordinal, ct);

        var hostIds = settings.Keys.Select(HostIdOf).OfType<string>().Distinct(StringComparer.Ordinal);
        return hostIds.ToDictionary(id => id, id => Read(settings, id), StringComparer.Ordinal);
    }

    public static async Task<HostWiring> GetAsync(RiggingDb db, string hostId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var keys = new[] { EdgeKey(hostId), EdgeContainerKey(hostId), AddressesKey(hostId) };
        var settings = await db.Settings.AsNoTracking().Where(s => keys.Contains(s.Key))
            .ToDictionaryAsync(s => s.Key, s => s.Value, StringComparer.Ordinal, ct);
        return Read(settings, hostId);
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
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(wiring);
        var host = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hostId && !h.Removed, ct)
            ?? throw new InvalidOperationException("There's no such host.");

        await SetAsync(db, EdgeKey(hostId), wiring.RunsEdge ? "true" : null, ct);
        await SetAsync(db, EdgeContainerKey(hostId), wiring.RunsEdge ? wiring.EdgeContainer : null, ct);
        await SetAsync(db, AddressesKey(hostId), wiring.Addresses.Count == 0 ? null : string.Join(",", wiring.Addresses), ct);

        var edge = !wiring.RunsEdge ? "no edge" : wiring.EdgeContainer is { } c ? $"edge in container {c}" : "edge (container found by image)";
        var addresses = wiring.Addresses.Count == 0 ? "no addresses" : $"addresses {string.Join(", ", wiring.Addresses)}";
        AuditLog.Add(db, actor, "host.wiring", $"host {host.Name} ({host.Id}): {edge}, {addresses}", address);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>Deletes a host's wiring, for example after it's removed. The caller saves the changes.</summary>
    public static async Task ClearAsync(RiggingDb db, string hostId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var keys = new[] { EdgeKey(hostId), EdgeContainerKey(hostId), AddressesKey(hostId) };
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
        return TryParse(runsEdge, container, addresses, out var wiring) is null ? wiring : new HostWiring(runsEdge, null, []);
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
