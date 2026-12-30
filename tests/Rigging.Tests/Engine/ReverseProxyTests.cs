using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Web.Connections;
using Rigging.Web.ReverseProxies;

namespace Rigging.Tests.Engine;

public sealed class ReverseProxyTests
{
    [Fact]
    public async Task A_DSM_rule_Rigging_made_can_be_changed_and_removed_but_others_are_left_alone()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        h.Synology.Add("hand.example.com", 5000);
        var connections = h.Get<ConnectionsService>();
        var draft = new ConnectionDraft(ProviderCatalog.SynologyProxy, "NAS",
            new Dictionary<string, string> { ["url"] = "https://192.168.0.10:5001", ["account"] = "rigging" },
            new Dictionary<string, string> { ["password"] = h.Synology.Password }, HostId: h.HostId);
        var tested = await connections.TestConnectionAsync(draft, h.Ct);
        var plain = await connections.TestConnectionAsync(
            draft with { Values = new Dictionary<string, string> { ["url"] = "http://192.168.0.10:5000", ["account"] = "rigging" } }, h.Ct);
        Assert.False(plain.Ok);
        var saved = await connections.SaveConnectionAsync(draft, EngineHarness.Admin, h.Ct);
        Assert.True(tested.Ok && saved.Ok, tested.Message + saved.Message);
        var routes = h.Get<RoutesService>();

        var made = await routes.SaveRuleAsync(h.HostId,
            new(null, "photos.example.com", "http", "192.168.0.10", 2283, "Photos"), EngineHarness.Admin, h.Ct);
        var changed = await routes.SaveRuleAsync(h.HostId,
            new(null, "photos.example.com", "http", "192.168.0.10", 2284, "Photos"), EngineHarness.Admin, h.Ct);
        var foreign = await routes.SaveRuleAsync(h.HostId,
            new(null, "hand.example.com", "http", "192.168.0.10", 1, "x"), EngineHarness.Admin, h.Ct);

        Assert.True(made.Ok && made.Created, made.Message);
        Assert.True(changed.Ok && !changed.Created, changed.Message);
        Assert.Equal(made.Id, changed.Id);
        Assert.False(foreign.Ok);
        var rules = (await routes.ListRulesAsync(h.Ct)).Rules;
        Assert.Equal([false, true], rules.OrderBy(r => r.Rule.Owned).Select(r => r.Rule.Owned));
        var chain = (await routes.ListRoutesAsync(h.Ct)).Routes.Single(r => r.Name == "photos.example.com");
        Assert.Equal("http://192.168.0.10:2284", Assert.Single(chain.Hops).Target);

        var hand = rules.Single(r => !r.Rule.Owned).Rule;
        Assert.False((await routes.DeleteRuleAsync(h.HostId, hand.ConnectionId, hand.Id, EngineHarness.Admin, h.Ct)).Ok);
        Assert.True((await routes.DeleteRuleAsync(h.HostId, made.ConnectionId!, made.Id!, EngineHarness.Admin, h.Ct)).Ok);
        Assert.Equal("made by hand", (string?)Assert.Single(h.Synology.Rules.Values)["description"]);

        var stored = await AgentTestHost.WithDbAsync(h.App, async db =>
            string.Join('\n', await db.Audit.Select(a => a.Details).ToListAsync(h.Ct)));
        Assert.DoesNotContain(h.Synology.Password, stored + h.AgentLog, StringComparison.Ordinal);
    }
}
