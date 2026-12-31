using Microsoft.EntityFrameworkCore;
using Rigging.Agent.Settings;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Web.Connections;

namespace Rigging.Tests.Engine;

public sealed class RegistryConnectionTests
{
    [Fact]
    public async Task A_registry_sign_in_is_added_in_Settings_and_stays_with_the_agent()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var connections = h.Get<ConnectionsService>();
        var draft = new ConnectionDraft(ProviderCatalog.Registry, "Images",
            new Dictionary<string, string> { ["url"] = "registry.example.com:5000", ["username"] = "deploy" },
            new Dictionary<string, string> { ["password"] = "example-registry-token" }, HostId: h.HostId);

        var tested = await connections.TestConnectionAsync(draft, h.Ct);
        var saved = await connections.SaveConnectionAsync(draft, EngineHarness.Admin, h.Ct);

        Assert.True(tested.Ok, tested.Message);
        Assert.True(saved.Ok, saved.Message);
        var listed = Assert.Single((await connections.ListConnectionsAsync(h.Ct)).Connections);
        Assert.Equal((ConnectionKind.Registry, true), (listed.Kind, listed.Configured));
        Assert.Equal(SettingValue.Masked, listed.Values["password"].Value);
        var audit = await AgentTestHost.WithDbAsync(h.App, async db =>
            string.Join('\n', await db.Audit.Select(a => a.Details).ToListAsync(h.Ct)));
        Assert.DoesNotContain("example-registry-token", audit + h.AgentLog, StringComparison.Ordinal);
    }

    [Fact]
    public void A_password_is_only_handed_out_for_the_registry_it_was_saved_for()
    {
        var folder = Path.Combine(AppContext.BaseDirectory, $"registry-test-{Guid.NewGuid():N}");
        try
        {
            var store = new ConnectionStore(folder, new AgentSettings(folder, _ => null));
            var none = new Dictionary<string, string>();
            var values = new Dictionary<string, string> { ["url"] = "docker.io", ["username"] = "deploy" };
            var password = new Dictionary<string, string> { ["password"] = "key" };
            var id = store.Save(null, ProviderCatalog.Registry, "Hub", values, password, []);

            Assert.Equal("key", store.RegistryLogin("registry-1.docker.io")!.Password);
            Assert.Null(store.RegistryLogin("ghcr.io"));

            // Pointing the connection at another registry drops the password rather than send it there.
            store.Save(id, ProviderCatalog.Registry, "Hub", new Dictionary<string, string> { ["url"] = "ghcr.io", ["username"] = "deploy" }, none, []);
            Assert.Null(store.RegistryLogin("ghcr.io"));
            Assert.Null(store.RegistryLogin("registry-1.docker.io"));

            Assert.ThrowsAny<Exception>(() => store.Save(null, ProviderCatalog.Registry, "Plain",
                new Dictionary<string, string> { ["url"] = "http://registry.example.com", ["username"] = "deploy" }, password, []));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
