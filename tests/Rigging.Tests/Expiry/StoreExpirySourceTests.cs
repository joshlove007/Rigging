using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Builder;
using Rigging.Contracts;
using Rigging.Web;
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

        Assert.Equal(("store:h1", "on nas", "Secret store"), (row.Key, row.Name, row.Kind));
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
    public void The_agent_s_own_entries_are_listed_only_with_a_date_set_by_hand()
    {
        var items = StoreExpirySource.Items([Open(
            Secret("rigging/write-probe", SecretKinds.Other),
            Secret("rigging/alerts/pending", SecretKinds.Other),
            Secret("certs/wildcard", SecretKinds.Certificate))]);

        Assert.Equal(["store:h1:certs/wildcard"], ExpiryService.ApplyDates(items, new Dictionary<string, ManualDate>()).Select(i => i.Key));
        var dated = ExpiryService.ApplyDates(items, new Dictionary<string, ManualDate>
        {
            ["store:h1:rigging/alerts/pending"] = new(new DateOnly(2027, 3, 1), ExpiryDateKind.RotateBy, "rigging/alerts/pending", "Secret", []),
        });
        Assert.Equal(["store:h1:rigging/alerts/pending", "store:h1:certs/wildcard"], dated.Select(i => i.Key));
        Assert.Equal(ManualDate.EndOf(new DateOnly(2027, 3, 1)), dated[0].ExpiresAt);
        Assert.Equal("/hosts/h1", dated[0].Action!.Href);
    }

    [Fact]
    public void A_host_s_alert_target_is_listed_so_it_can_be_given_a_first_date()
    {
        var item = Assert.Single(ExpiryService.ApplyDates(
            StoreExpirySource.Items([Open(Secret(AgentAlertWords.TargetSecret, SecretKinds.Other))]),
            new Dictionary<string, ManualDate>()));

        Assert.Equal(("store:h1:rigging/alerts/target", "Alerts from nas"), (item.Key, item.Name));
        Assert.True(item.ManualDate);
        Assert.Null(item.ExpiresAt);
        Assert.Equal("/settings/alerts?host=h1#agent-alerts", item.Action!.Href);
    }

    [Fact]
    public void Only_known_names_take_a_connection_s_key()
    {
        var items = StoreExpirySource.Items([Open(
            Secret("settings/something-new", SecretKinds.Other, null, Unifi),
            Secret("connections/another-id/apiKey", SecretKinds.ApiKey, null, Unifi))]);

        // A name the control plane doesn't know, or one under another connection's folder, is the store's own.
        Assert.Equal(["store:h1:settings/something-new", "store:h1:connections/another-id/apiKey"], items.Select(i => i.Key));
    }

    [Fact]
    public void A_secret_in_an_open_store_is_listed_once_and_from_the_store()
    {
        var connections = new[]
        {
            new ConnectionInfo("h1/unifi-1a2b3c", ConnectionKind.Router, ProviderCatalog.Unifi, "Dream Machine", "h1", "nas", true, null,
                new Dictionary<string, SettingValue> { ["apiKey"] = new(SettingValue.Masked, SettingSource.Ui) }),
            new ConnectionInfo("cp/1", ConnectionKind.Portal, ProviderCatalog.HomePort, "HomePort", null, null, true, null,
                new Dictionary<string, SettingValue> { ["token"] = new(SettingValue.Masked, SettingSource.Ui) }),
        };
        var store = StoreExpirySource.Items([Open(Secret("connections/unifi-1a2b3c/apiKey", SecretKinds.ApiKey, null, Unifi))]);
        var date = new ManualDate(new DateOnly(2027, 3, 1), ExpiryDateKind.RotateBy, "Dream Machine", "API key", ["UniFi on nas"]);

        // In the order the sources are registered: the store before the connections.
        var items = ExpiryService.ApplyDates([.. store, .. ConnectionsExpirySource.Items(connections)],
            new Dictionary<string, ManualDate> { ["connections:h1/unifi-1a2b3c:apiKey"] = date });

        Assert.Equal(["connections:h1/unifi-1a2b3c:apiKey", "connections:cp/1:token"], items.Select(i => i.Key));
        var unifi = items[0];
        Assert.Equal(date.At, unifi.ExpiresAt);
        // The store's item, and its note survives the date.
        Assert.Equal("Last replaced 4 Dec 2026.", unifi.Note);
    }

    [Fact]
    public void The_store_is_registered_before_the_connections()
    {
        var builder = WebApplication.CreateBuilder();
        builder.AddExpiry();

        var order = builder.Services.Where(d => d.ServiceType == typeof(IExpirySource)).Select(d => d.ImplementationType).ToList();

        Assert.True(order.IndexOf(typeof(StoreExpirySource)) < order.IndexOf(typeof(ConnectionsExpirySource)));
    }

    [Fact]
    public void Odd_entries_from_an_agent_are_left_out_not_the_whole_store()
    {
        var json = """
            {"state":"open","recoveryKeyPending":false,"items":[
              {"name":"connections/unifi-1a2b3c/apiKey","kind":"apiKey","createdAt":"2026-12-01T09:00:00Z","updatedAt":"2026-12-04T09:00:00Z"},
              {"kind":"token","createdAt":"2026-12-01T09:00:00Z","updatedAt":"2026-12-01T09:00:00Z"}]}
            """;
        var store = System.Text.Json.JsonSerializer.Deserialize<SecretStoreInfo>(json, RiggingJson.Options)!;

        var item = Assert.Single(StoreExpirySource.Items([new HostStore("h1", "nas", store)]));

        // No uses came with it, so it can't be tied to its connection.
        Assert.Equal("store:h1:connections/unifi-1a2b3c/apiKey", item.Key);
        Assert.Equal("Kept on nas", item.UsedBy.Single().Text);
        Assert.Empty(StoreExpirySource.Items([new HostStore("h1", "nas",
            System.Text.Json.JsonSerializer.Deserialize<SecretStoreInfo>("""{"state":"open","items":null}""", RiggingJson.Options)!)]));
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
        // One whose report can't be read says so.
        db.Hosts.Add(new AgentHost { Id = "h4", Name = "broken", AgentSigningKey = "k4", Fingerprint = "f" });
        db.Inventories.Add(new InventoryRecord { HostId = "h4", TakenAt = Made, SnapshotJson = "{" });
        await db.SaveChangesAsync(Ct);
        var source = factory.Services.GetServices<IExpirySource>().OfType<StoreExpirySource>().Single();

        var result = await source.ReadAsync(new ExpiryReadContext(db, scope.ServiceProvider, DateTimeOffset.UtcNow), Ct);

        var item = Assert.Single(result.Items);
        Assert.Equal(("store:h1:certs/wildcard", expires), (item.Key, item.ExpiresAt));
        Assert.Equal(["Rigging couldn't read what broken reported last, so its secret store isn't listed."], result.Notes);
    }
}
