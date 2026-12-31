using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Components.Parts;
using Rigging.Web.Data;
using Rigging.Web.Status;

namespace Rigging.Web.Expiry;

/// <summary>One host's secret store, as its last inventory reported it.</summary>
public sealed record HostStore(string HostId, string HostName, SecretStoreInfo Store);

/// <summary>
/// The secrets in each host's agent store (<c>InventorySnapshot.Secrets</c>), read from the stored inventories, so
/// they're listed even while the host is offline. Metadata only: the store reports no values. A certificate's date
/// comes from the store (read from the certificate); every other secret takes a date set by hand.
/// <para>
/// A connection's secret gets the same key as in <see cref="ConnectionsExpirySource"/>, so a date set there stays with
/// it, and that source leaves out what an open store lists: the store wins for what it holds. A store that's locked,
/// damaged or waiting for its recovery key to be saved gets a row of its own.
/// </para>
/// </summary>
internal sealed class StoreExpirySource : IExpirySource
{
    public const string SourceId = "store";

    public string Id => SourceId;

    // It reads the database only.
    public bool Probes => false;

    public async Task<ExpirySourceResult> ReadAsync(ExpiryReadContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        return new ExpirySourceResult(Items(await ReadStoresAsync(context.Db, ct)), []);
    }

    /// <summary>The store each paired host reported last; hosts without one (an older agent) are left out.</summary>
    internal static async Task<IReadOnlyList<HostStore>> ReadStoresAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var hosts = await db.Hosts.AsNoTracking().Where(h => !h.Removed).Select(h => new { h.Id, h.Name }).ToListAsync(ct);
        var ids = hosts.Select(h => h.Id).ToList();
        var records = await db.Inventories.AsNoTracking().Where(i => ids.Contains(i.HostId))
            .ToDictionaryAsync(i => i.HostId, i => i.SnapshotJson, StringComparer.Ordinal, ct);
        return
        [
            .. hosts
                .Select(h => (Host: h, Store: records.TryGetValue(h.Id, out var json) ? StatusService.ReadSnapshot(json)?.Secrets : null))
                .Where(p => p.Store is not null)
                .OrderBy(p => p.Host.Name, StringComparer.OrdinalIgnoreCase)
                .Select(p => new HostStore(p.Host.Id, p.Host.Name, p.Store!)),
        ];
    }

    internal static IReadOnlyList<ExpiryItem> Items(IEnumerable<HostStore> stores)
    {
        ArgumentNullException.ThrowIfNull(stores);
        var items = new List<ExpiryItem>();
        foreach (var (hostId, hostName, store) in stores)
        {
            if (StoreRow(hostId, hostName, store) is { } row)
            {
                items.Add(row);
            }

            if (store.State != SecretStoreStates.Open)
            {
                continue;
            }

            items.AddRange(store.Items.Select(item => Item(hostId, hostName, item)));
        }

        return items;
    }

    /// <summary>The keys of what the open stores hold, for <see cref="ConnectionsExpirySource"/> to leave out.</summary>
    internal static IReadOnlySet<string> Keys(IEnumerable<HostStore> stores) =>
        stores.Where(s => s.Store.State == SecretStoreStates.Open)
            .SelectMany(s => s.Store.Items.Select(i => Key(s.HostId, i)))
            .ToHashSet(StringComparer.Ordinal);

    /// <summary>
    /// A connection's secret: <c>connections:&lt;host&gt;/&lt;connection&gt;:&lt;field&gt;</c>, as the connections source
    /// keys it. The field is the last part of the name (<c>connections/unifi-1a2b3c/apiKey</c>), or for the first Azure
    /// DNS and Arcane settings (<c>settings/…</c>) the kind, which is the field's name. Anything else:
    /// <c>store:&lt;host&gt;:&lt;name&gt;</c>.
    /// </summary>
    internal static string Key(string hostId, SecretItemInfo item)
    {
        ArgumentNullException.ThrowIfNull(item);
        var connection = item.UsedBy.FirstOrDefault(u => u.Kind == SecretUses.Connection);
        if (connection is null)
        {
            return $"{SourceId}:{hostId}:{item.Name}";
        }

        var field = item.Name.StartsWith("connections/", StringComparison.Ordinal) ? item.Name.Split('/')[^1] : item.Kind;
        return $"{ConnectionsExpirySource.SourceId}:{hostId}/{connection.Id}:{field}";
    }

    private static ExpiryItem Item(string hostId, string hostName, SecretItemInfo item)
    {
        var connection = item.UsedBy.FirstOrDefault(u => u.Kind == SecretUses.Connection);
        IReadOnlyList<ExpiryUse> uses = item.UsedBy.Count == 0
            ? [new ExpiryUse($"Kept on {hostName}")]
            : [.. item.UsedBy.Select(u => new ExpiryUse($"{u.Name} on {hostName}"))];
        var known = item.ExpiresAt is not null;
        var replaced = $"Last replaced {ExpiryRules.Date(item.UpdatedAt)}.";
        return new ExpiryItem(
            Key(hostId, item),
            connection?.Name ?? item.Name,
            KindLabel(item.Kind),
            uses,
            item.ExpiresAt,
            ManualDate: !known,
            Note: known ? replaced : $"Its provider doesn't say when it runs out. Set the date it expires, or when you want to replace it. {replaced}",
            Action: new ExpiryAction("Open host", Links.Host(hostId)),
            Steps: item.Kind == SecretKinds.Certificate
                ? ["Replace the certificate where it's used, then the new date shows here after the host reports it."]
                : ["Make a new one where it's issued and enter it where it's used in Settings, then set the next date here."]);
    }

    private static ExpiryItem? StoreRow(string hostId, string hostName, SecretStoreInfo store)
    {
        var note = store.State switch
        {
            SecretStoreStates.Locked =>
                "It's locked: its key file is missing or doesn't fit, so the secrets in it can't be used or listed. Unlock it with its recovery key.",
            SecretStoreStates.Damaged =>
                "It was changed or damaged, so it won't open and the secrets in it can't be listed. Restore the agent's state folder from a backup.",
            SecretStoreStates.Open when store.RecoveryKeyPending =>
                "Its recovery key hasn't been saved yet. You need it to bring the secrets back on a new machine.",
            _ => null,
        };
        return note is null ? null
            : new ExpiryItem($"{SourceId}:{hostId}:state", $"on {hostName}", "Secret store", [new ExpiryUse($"Agent on {hostName}", hostId)],
                null, Warns: false, Note: note, Action: new ExpiryAction("Open host", Links.Host(hostId)),
                Steps: ["Open the host's page and follow the steps under Secrets on this host."]);
    }

    private static string KindLabel(string kind) => kind switch
    {
        SecretKinds.ApiKey => "API key",
        SecretKinds.Password => "Password",
        SecretKinds.Token => "Token",
        SecretKinds.ClientSecret => "Client secret",
        SecretKinds.Certificate => "Certificate",
        SecretKinds.PrivateKey => "Private key",
        _ => "Secret",
    };
}
