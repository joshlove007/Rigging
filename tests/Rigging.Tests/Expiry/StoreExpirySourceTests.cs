using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.Expiry;
using ConnectionInfo = Rigging.Web.Connections.ConnectionInfo;

namespace Rigging.Tests.Expiry;

public sealed class StoreExpirySourceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly DateTimeOffset Made = new(2026, 12, 1, 9, 0, 0, TimeSpan.Zero);

    private static SecretItemInfo Secret(string name, string kind, DateTimeOffset? expires = null, params SecretUse[] uses) =>
        new(name, kind, Made, Made.AddDays(3), expires, uses);

    private static readonly SecretUse Unifi = new(SecretUses.Connection, "unifi-1a2b3c", "Dream Machine");

    private static HostStore Open(params SecretItemInfo[] items) => new("h1", "nas", new SecretStoreInfo(SecretStoreStates.Open, false, items));

    [Fact]
    public void A_connection_s_secret_takes_a_date_by_hand_under_the_connection_s_key()
    {
        var item = Assert.Single(StoreExpirySource.Items([Open(Secret("connections/unifi-1a2b3c/apiKey", SecretKinds.ApiKey, null, Unifi))]));

        Assert.Equal("connections:h1/unifi-1a2b3c:apiKey", item.Key);
        Assert.Equal(("Dream Machine", "API key", "Dream Machine on nas"), (item.Name, item.Kind, item.UsedBy.Single().Text));
        Assert.True(item.ManualDate);
        Assert.Null(item.ExpiresAt);
        Assert.EndsWith("Last replaced 4 Dec 2026.", item.Note, StringComparison.Ordinal);
        Assert.Equal("/hosts/h1", item.Action!.Href);
    }

    [Fact]
    public void A_certificate_s_date_comes_from_the_store()
    {
        var expires = Made.AddDays(90);
        var item = Assert.Single(StoreExpirySource.Items([Open(Secret("certs/wildcard", SecretKinds.Certificate, expires))]));

        Assert.Equal("store:h1:certs/wildcard", item.Key);
        Assert.Equal(expires, item.ExpiresAt);
        Assert.False(item.ManualDate);
        Assert.Equal(("certs/wildcard", "Certificate", "Kept on nas"), (item.Name, item.Kind, item.UsedBy.Single().Text));
    }

    [Fact]
    public void The_first_Azure_DNS_and_Arcane_settings_key_by_their_field()
    {
        var dns = new SecretUse(SecretUses.Connection, ProviderCatalog.AzureDns, "Azure DNS");
        var arcane = new SecretUse(SecretUses.Connection, ProviderCatalog.Arcane, "Arcane");

        var items = StoreExpirySource.Items([Open(
            Secret("settings/dns-client-secret", SecretKinds.ClientSecret, null, dns),
            Secret("settings/arcane-api-key", SecretKinds.ApiKey, null, arcane))]);

        Assert.Equal(["connections:h1/azure-dns:clientSecret", "connections:h1/arcane:apiKey"], items.Select(i => i.Key));
    }

    [Theory]
    [InlineData(SecretStoreStates.Locked, false, "It's locked")]
    [InlineData(SecretStoreStates.Damaged, false, "It was changed or damaged")]
    [InlineData(SecretStoreStates.Open, true, "Its recovery key hasn't been saved yet")]
    public void A_store_that_needs_someone_gets_a_row(string state, bool pending, string note)
    {
        var store = new HostStore("h1", "nas", new SecretStoreInfo(state, pending, []));

        var row = Assert.Single(StoreExpirySource.Items([store]));

        Assert.Equal(("store:h1:state", "on nas", "Secret store"), (row.Key, row.Name, row.Kind));
        Assert.StartsWith(note, row.Note, StringComparison.Ordinal);
        Assert.False(row.Warns);
        Assert.Equal("/hosts/h1", row.Action!.Href);
    }

    [Fact]
    public void A_healthy_or_empty_store_has_no_row_of_its_own()
    {
        var saved = new HostStore("h1", "nas", new SecretStoreInfo(SecretStoreStates.Open, false, [], Made));
        var none = new HostStore("h2", "pi", new SecretStoreInfo(SecretStoreStates.None, false, []));

        Assert.Empty(StoreExpirySource.Items([saved, none]));
    }

    [Fact]
    public void A_secret_in_an_open_store_is_listed_once_by_the_store()
    {
        var connections = new[]
        {
            new ConnectionInfo("h1/unifi-1a2b3c", ConnectionKind.Router, ProviderCatalog.Unifi, "Dream Machine", "h1", "nas", true, null,
                new Dictionary<string, SettingValue> { ["apiKey"] = new(SettingValue.Masked, SettingSource.Ui) }),
            new ConnectionInfo("cp/1", ConnectionKind.Portal, ProviderCatalog.HomePort, "HomePort", null, null, true, null,
                new Dictionary<string, SettingValue> { ["token"] = new(SettingValue.Masked, SettingSource.Ui) }),
        };
        var stores = new[] { Open(Secret("connections/unifi-1a2b3c/apiKey", SecretKinds.ApiKey, null, Unifi)) };
        var locked = new[] { new HostStore("h1", "nas", new SecretStoreInfo(SecretStoreStates.Locked, false, [])) };

        // Open: the store lists the UniFi key, the connections source only HomePort's token (Rigging keeps that one).
        var fromConnections = ConnectionsExpirySource.Items(connections, StoreExpirySource.Keys(stores));
        Assert.Equal(["connections:cp/1:token"], fromConnections.Select(i => i.Key));
        Assert.Equal(["connections:h1/unifi-1a2b3c:apiKey"], StoreExpirySource.Items(stores).Select(i => i.Key));

        // Locked: the store can't list it, so the connections source still does.
        Assert.Equal(2, ConnectionsExpirySource.Items(connections, StoreExpirySource.Keys(locked)).Count);
    }

    [Fact]
    public async Task Stores_are_read_from_each_host_s_last_inventory()
    {
        await using var factory = new RiggingFactory();
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var expires = Made.AddDays(60);
        var store = new SecretStoreInfo(SecretStoreStates.Open, false, [Secret("certs/wildcard", SecretKinds.Certificate, expires)], Made);
        db.Hosts.AddRange(
            new AgentHost { Id = "h1", Name = "nas", AgentSigningKey = "k1", Fingerprint = "f" },
            new AgentHost { Id = "h2", Name = "old", AgentSigningKey = "k2", Fingerprint = "f" },
            new AgentHost { Id = "h3", Name = "gone", AgentSigningKey = "k3", Fingerprint = "f", Removed = true });
        db.Inventories.AddRange(
            new InventoryRecord { HostId = "h1", TakenAt = Made, SnapshotJson = JsonSerializer.Serialize(new InventorySnapshot(Made, [], [], store), RiggingJson.Options) },
            // An older agent reports no store.
            new InventoryRecord { HostId = "h2", TakenAt = Made, SnapshotJson = JsonSerializer.Serialize(new InventorySnapshot(Made, []), RiggingJson.Options) },
            new InventoryRecord { HostId = "h3", TakenAt = Made, SnapshotJson = JsonSerializer.Serialize(new InventorySnapshot(Made, [], [], store), RiggingJson.Options) });
        await db.SaveChangesAsync(Ct);
        var source = factory.Services.GetServices<IExpirySource>().OfType<StoreExpirySource>().Single();

        var result = await source.ReadAsync(new ExpiryReadContext(db, scope.ServiceProvider, DateTimeOffset.UtcNow), Ct);

        var item = Assert.Single(result.Items);
        Assert.Equal(("store:h1:certs/wildcard", expires), (item.Key, item.ExpiresAt));
    }
}
