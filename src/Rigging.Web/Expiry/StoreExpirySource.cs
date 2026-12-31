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
/// it. This source is registered first, so the list keeps the store's item (it says when the secret was last replaced);
/// what a store can't list (locked, an older agent, HomePort's token, which Rigging keeps) still comes from the
/// connections. A store that's locked, damaged or waiting for its recovery key to be saved gets a row of its own.
/// </para>
/// </summary>
internal sealed class StoreExpirySource : IExpirySource
{
    public const string SourceId = "store";

    // The first Azure DNS and Arcane settings, kept from before there could be several connections: name to field.
    private static readonly Dictionary<string, string> SettingsFields = new(StringComparer.Ordinal)
    {
        ["settings/dns-client-secret"] = "clientSecret",
        ["settings/arcane-api-key"] = "apiKey",
    };

    public string Id => SourceId;

    public async Task<ExpirySourceResult> ReadAsync(ExpiryReadContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        var (stores, unreadable) = await ReadStoresAsync(context.Db, ct);
        return new ExpirySourceResult(Items(stores),
            [.. unreadable.Select(h => $"Rigging couldn't read what {h} reported last, so its secret store isn't listed.")]);
    }

    /// <summary>
    /// The store each paired host reported last (hosts without one, from an older agent, are left out), and the names of
    /// hosts whose last report couldn't be read.
    /// </summary>
    internal static async Task<(IReadOnlyList<HostStore> Stores, IReadOnlyList<string> Unreadable)> ReadStoresAsync(
        RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var hosts = await db.Hosts.AsNoTracking().Where(h => !h.Removed).Select(h => new { h.Id, h.Name }).ToListAsync(ct);
        var ids = hosts.Select(h => h.Id).ToList();
        var records = await db.Inventories.AsNoTracking().Where(i => ids.Contains(i.HostId))
            .ToDictionaryAsync(i => i.HostId, i => i.SnapshotJson, StringComparer.Ordinal, ct);
        var stores = new List<HostStore>();
        var unreadable = new List<string>();
        foreach (var host in hosts.OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (!records.TryGetValue(host.Id, out var json))
            {
                continue;
            }

            if (StatusService.ReadSnapshot(json) is not { } snapshot)
            {
                unreadable.Add(host.Name);
            }
            else if (snapshot.Secrets is { State: not null } store)
            {
                stores.Add(new HostStore(host.Id, host.Name, store));
            }
        }

        return (stores, unreadable);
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

            if (store.State == SecretStoreStates.Open)
            {
                // Whatever the agent sent is checked here: one odd entry is left out, never the whole list.
                // Names under "rigging/" are the agent's own workings (SecretStore.ReservedPrefix), so they're listed only
                // when someone set a date on one. The host's alert target is an admin's own, so it's always listed.
                items.AddRange((store.Items ?? []).Where(i => i is { Name.Length: > 0, Kind: not null })
                    .Select(i => i.Name == AgentAlertWords.TargetSecret
                        ? AlertTarget(hostId, hostName, i)
                        : Item(hostId, hostName, i) with { OnlyWithDate = i.Name.StartsWith("rigging/", StringComparison.Ordinal) }));
            }
        }

        return items;
    }

    /// <summary>
    /// A connection's secret (<c>connections/&lt;id&gt;/&lt;field&gt;</c>, or one of the first Azure DNS and Arcane
    /// settings) is keyed <c>connections:&lt;host&gt;/&lt;connection&gt;:&lt;field&gt;</c>, as the connections source keys it.
    /// Anything else: <c>store:&lt;host&gt;:&lt;name&gt;</c>.
    /// </summary>
    internal static string Key(string hostId, SecretItemInfo item)
    {
        ArgumentNullException.ThrowIfNull(item);
        var connection = Uses(item).FirstOrDefault(u => u.Kind == SecretUses.Connection);
        var parts = item.Name.Split('/');
        var field = connection is null ? null
            : parts is ["connections", var id, var named] && id == connection.Id ? named
            : SettingsFields.GetValueOrDefault(item.Name);
        return field is null
            ? $"{SourceId}:{hostId}:{item.Name}"
            : $"{ConnectionsExpirySource.SourceId}:{hostId}/{connection!.Id}:{field}";
    }

    private static IEnumerable<SecretUse> Uses(SecretItemInfo item) =>
        (item.UsedBy ?? []).Where(u => u is { Kind: not null, Id: not null, Name: not null });

    private static ExpiryItem Item(string hostId, string hostName, SecretItemInfo item)
    {
        var uses = Uses(item).ToList();
        var connection = uses.FirstOrDefault(u => u.Kind == SecretUses.Connection);
        var known = item.ExpiresAt is not null;
        var replaced = $"Last replaced {ExpiryRules.Date(item.UpdatedAt)}.";
        return new ExpiryItem(
            Key(hostId, item),
            connection?.Name ?? item.Name,
            KindLabel(item.Kind),
            uses.Count == 0 ? [new ExpiryUse($"Kept on {hostName}")] : [.. uses.Select(u => new ExpiryUse($"{u.Name} on {hostName}"))],
            item.ExpiresAt,
            ManualDate: !known,
            Note: known ? replaced : $"Its provider doesn't say when it runs out. Set the date it expires, or when you want to replace it. {replaced}",
            DatedNote: replaced,
            Action: new ExpiryAction("Open host", Links.Host(hostId)),
            Steps: item.Kind == SecretKinds.Certificate
                ? ["Replace the certificate where it's used; the new date shows here once the host reports it."]
                : ["Make a new one where it's issued and enter it where it's used in Settings, then set the next date here."]);
    }

    // Its date can't be known: it holds whatever password or token the channel takes.
    private static ExpiryItem AlertTarget(string hostId, string hostName, SecretItemInfo item) => new(
        Key(hostId, item),
        $"Alerts from {hostName}",
        "Alert password or token",
        [new ExpiryUse($"Agent on {hostName}", hostId)],
        item.ExpiresAt,
        ManualDate: item.ExpiresAt is null,
        Note: "Rigging can't see when its password or token runs out. Set a date to be reminded to replace it.",
        DatedNote: "Where this host's own alerts go.",
        Action: new ExpiryAction("Open alerts", Links.AgentAlerts(hostId), TopLevelOnly: true),
        Steps: ["Make a new password or token where it's issued, enter it in Settings > Alerts for this host, then set the next date here."]);

    // Keyed store:<host>, which no secret's key (store:<host>:<name>) can be.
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
            : new ExpiryItem($"{SourceId}:{hostId}", $"on {hostName}", "Secret store", [new ExpiryUse($"Agent on {hostName}", hostId)],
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
