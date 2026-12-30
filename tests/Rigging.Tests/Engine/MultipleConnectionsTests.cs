using Microsoft.EntityFrameworkCore;
using Rigging.Agent.Settings;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Web.Connections;
using Rigging.Web.DnsRecords;

namespace Rigging.Tests.Engine;

public sealed class MultipleConnectionsTests
{
    [Fact]
    public async Task A_second_Azure_connection_adds_its_zones_and_records_go_to_the_zone_they_end_in()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var connections = h.Get<ConnectionsService>();
        var sub = Guid.NewGuid().ToString();
        var draft = new ConnectionDraft(ProviderCatalog.AzureDns, "Lab zones",
            new Dictionary<string, string>
            {
                ["tenantId"] = "tenant",
                ["clientId"] = Guid.NewGuid().ToString(),
                ["zones"] = $"{sub}/rg/one.example.com\n{sub}/rg/two.example.com",
            },
            new Dictionary<string, string> { ["clientSecret"] = "second-secret" }, HostId: h.HostId);

        var tested = await connections.TestConnectionAsync(draft, h.Ct);
        var saved = await connections.SaveConnectionAsync(draft, EngineHarness.Admin, h.Ct);

        Assert.True(tested.Ok, tested.Message);
        Assert.True(saved.Ok, saved.Message);
        var listed = Assert.Single((await connections.ListConnectionsAsync(h.Ct)).Connections);
        Assert.Equal((saved.Id, ConnectionKind.Dns, true), (listed.Key, listed.Kind, listed.Configured));
        Assert.Equal(SettingValue.Masked, listed.Values["clientSecret"].Value);

        var dns = h.Get<DnsService>();
        Assert.Equal(["one.example.com", "two.example.com"], (await dns.ZonesAsync(h.Ct)).Select(z => z.Zone));
        var made = await dns.SaveAsync(null, "photos.two.example.com", "home.example.net", EngineHarness.Admin, h.Ct);
        Assert.Equal(DnsStates.Applied, made.State);
        Assert.Equal("two.example.com", (await dns.ListAsync(null, "two.example.com", h.Ct)).Zone);
        var outside = await dns.SaveAsync(null, "photos.other.com", "home.example.net", EngineHarness.Admin, h.Ct);
        Assert.Equal(DnsStates.Refused, outside.State);

        var stored = await AgentTestHost.WithDbAsync(h.App, async db =>
            string.Join('\n', await db.Audit.Select(a => a.Details).ToListAsync(h.Ct)));
        Assert.DoesNotContain("second-secret", stored + h.AgentLog, StringComparison.Ordinal);

        Assert.True((await connections.DeleteConnectionAsync(saved.Id!, EngineHarness.Admin, h.Ct)).Ok);
        Assert.Empty(await dns.ZonesAsync(h.Ct));
    }

    [Fact]
    public async Task Portals_can_be_added_beside_the_first_HomePort_and_keep_their_token_to_one_address()
    {
        await using var h = await EngineHarness.StartAsync();
        var connections = h.Get<ConnectionsService>();
        ConnectionDraft Portal(string name, string url, string? token, string? key = null) => new(
            ProviderCatalog.HomePort, name, new Dictionary<string, string> { ["url"] = url },
            token is null ? null : new Dictionary<string, string> { ["token"] = token }, Key: key);

        var first = await connections.SaveConnectionAsync(Portal("HomePort", "http://one.test", "t1"), EngineHarness.Admin, h.Ct);
        var second = await connections.SaveConnectionAsync(Portal("Office", "http://two.test", "t2"), EngineHarness.Admin, h.Ct);
        var moved = await connections.SaveConnectionAsync(
            Portal("Office", "http://elsewhere.test", null, second.Id), EngineHarness.Admin, h.Ct);

        Assert.True(first.Ok && second.Ok, first.Message + second.Message);
        Assert.Equal("cp/homeport", first.Id);
        Assert.False(moved.Ok);
        var listed = (await connections.ListConnectionsAsync(h.Ct)).Connections;
        Assert.Equal(2, listed.Count(c => c.Kind == ConnectionKind.Portal && c.Configured));
        Assert.Equal(2, listed.Count(c => c.Derived));

        Assert.True((await connections.DeleteConnectionAsync(second.Id!, EngineHarness.Admin, h.Ct)).Ok);
        Assert.Single((await connections.ListConnectionsAsync(h.Ct)).Connections, c => c.Kind == ConnectionKind.Portal);
    }

    [Fact]
    public async Task The_first_Azure_connection_is_edited_with_the_same_fields_and_keeps_its_zone()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var connections = h.Get<ConnectionsService>();
        var sub = Guid.NewGuid().ToString();
        await connections.SaveDnsAsync(h.HostId, new("tenant", sub, "rg", "lab.example.com", Guid.NewGuid().ToString()),
            "first-secret", clearSecret: false, EngineHarness.Admin, h.Ct);
        var listed = Assert.Single((await connections.ListConnectionsAsync(h.Ct)).Connections);
        ConnectionDraft Draft(string zones) => new(ProviderCatalog.AzureDns, listed.Name,
            new Dictionary<string, string>
            {
                ["tenantId"] = "tenant",
                ["clientId"] = listed.Values["clientId"].Value!,
                ["zones"] = zones,
            }, Key: listed.Key);

        var saved = await connections.SaveConnectionAsync(Draft(listed.Values["zones"].Value!), EngineHarness.Admin, h.Ct);
        var two = await connections.SaveConnectionAsync(
            Draft($"{sub}/rg/one.example.com\n{sub}/rg/two.example.com"), EngineHarness.Admin, h.Ct);

        Assert.True(saved.Ok, saved.Message);
        Assert.False(two.Ok);
        Assert.Equal("lab.example.com", Assert.Single(await h.Get<DnsService>().ZonesAsync(h.Ct)).Zone);
    }

    [Fact]
    public async Task Removing_the_first_Arcane_connection_forgets_its_web_address()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var connections = h.Get<ConnectionsService>();
        await connections.SaveArcaneAsync(h.HostId, new("http://arcane.test:3552", WebUrl: "https://arcane.example.com"),
            h.Arcane.ApiKey, clearKey: false, EngineHarness.Admin, h.Ct);
        var key = Assert.Single((await connections.ListConnectionsAsync(h.Ct)).Connections).Key;

        Assert.True((await connections.DeleteConnectionAsync(key, EngineHarness.Admin, h.Ct)).Ok);

        Assert.Empty((await connections.ListConnectionsAsync(h.Ct)).Connections);
        var settings = Assert.Single((await connections.GetAsync(h.Ct)).Hosts).Settings!;
        Assert.Null(settings.Arcane.WebUrl!.Value);
    }

    [Fact]
    public void A_saved_secret_is_not_given_to_a_different_address()
    {
        var folder = Path.Combine(AppContext.BaseDirectory, $"connection-test-{Guid.NewGuid():N}");
        try
        {
            var store = new ConnectionStore(folder, new AgentSettings(folder, _ => null));
            var secrets = new Dictionary<string, string> { ["apiKey"] = "key" };
            var none = new Dictionary<string, string>();
            var id = store.Save(null, ProviderCatalog.Unifi, "Router",
                new Dictionary<string, string> { ["url"] = "https://10.0.0.1" }, secrets, []);

            Assert.Equal("key", store.Secret(id, "apiKey"));
            var draft = store.Draft(id, ProviderCatalog.Unifi, "Router", new Dictionary<string, string>(), none, ["apiKey"]);
            Assert.Null(draft.Secret("apiKey"));
            Assert.ThrowsAny<Exception>(() => store.Save(null, ProviderCatalog.AzureDns, "Zones",
                new Dictionary<string, string> { ["zones"] = "not a zone line" }, none, []));
            var moved = new Dictionary<string, string> { ["url"] = "https://10.0.0.2" };
            Assert.ThrowsAny<Exception>(() => store.Save(id, ProviderCatalog.Unifi, "Router", moved,
                new Dictionary<string, string> { ["other"] = "value" }, []));
            store.Save(id, ProviderCatalog.Unifi, "Router", moved, none, []);
            Assert.Null(store.Secret(id, "apiKey"));
            Assert.Equal(id, Assert.Single(store.List(ConnectionKind.Router)).Id);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
