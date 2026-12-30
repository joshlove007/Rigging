using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Tests.Status;
using Rigging.Web.Components.Parts;
using Rigging.Web.Connections;
using Rigging.Web.Network;

namespace Rigging.Tests.Network;

public sealed class NetworkTests
{
    private static PortForwardInfo Forward(string name, string external, string ip, string port, bool enabled = true) =>
        new(name, new(name, external, ip, port, Enabled: enabled), ForwardOwner.Other, "r");

    private static readonly LanHost Nas = new("h1", "nas", ["192.168.1.10"],
    [
        // The admin page is on the host's 443; the proxy's HTTPS listener is on 4443.
        Inv.Container("npm", "jc21/nginx-proxy-manager:2",
            ports: [Inv.Port("0.0.0.0", 443, 81), Inv.Port("0.0.0.0", 4443, 443), Inv.Port("0.0.0.0", 8181, 80)]),
        Inv.Container("sonarr", "linuxserver/sonarr", ports: [Inv.Port("0.0.0.0", 8989, 8989)]),
    ]);

    [Fact]
    public void Risky_forwards_are_flagged_and_the_reverse_proxy_is_suggested_for_443()
    {
        PortForwardInfo[] forwards =
        [
            Forward("web", "80", "192.168.1.10", "8181"),
            Forward("sonarr", "8989", "192.168.1.10", "8989"),
            Forward("remote", "2222", "192.168.1.30", "22"),
            Forward("off", "3389", "192.168.1.30", "3389", enabled: false),
        ];

        var findings = ForwardAudit.Findings(forwards, [Nas]);
        var suggestion = ForwardAudit.Suggest443(forwards, [Nas]);

        Assert.Equal(["remote", "sonarr", "web"], findings.Select(f => f.ForwardId).Order(StringComparer.Ordinal));
        Assert.Equal(Tone.Bad, findings.Single(f => f.ForwardId == "remote").Tone);
        Assert.Contains("plain HTTP", findings.Single(f => f.ForwardId == "web").Title, StringComparison.Ordinal);
        Assert.Contains("container sonarr", findings.Single(f => f.ForwardId == "sonarr").Title, StringComparison.Ordinal);
        Assert.Equal(new PortForwardSpec("HTTPS to npm", "443", "192.168.1.10", "4443"), suggestion!.Forward);
        Assert.Null(ForwardAudit.Suggest443([.. forwards, Forward("https", "443", "192.168.1.10", "4443")], [Nas]));
        // A device's name is only a guess at the host's address, and is said to be one.
        Assert.True(ForwardAudit.Suggest443(forwards, [Nas with { Addresses = [], Guessed = "192.168.1.66" }])!.Guessed);
        Assert.False(suggestion.Guessed);
        // Judged by the port inside the container, and a /0 source is everyone.
        var admin = Forward("admin", "4444", "192.168.1.10", "443");
        var finding = Assert.Single(ForwardAudit.Findings([admin with { Forward = admin.Forward with { Source = "0.0.0.0/0" } }], [Nas]));
        Assert.Equal(Tone.Bad, finding.Tone);
        Assert.Contains("Nginx Proxy Manager admin", finding.Title, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Changes_from_the_UI_reach_the_router_through_the_agent_and_are_audited()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var theirs = h.UniFi.Add("Game", "25565", "192.168.1.20", "25565");
        var network = h.Get<NetworkService>();
        var connected = await h.Get<ConnectionsService>().SaveConnectionAsync(
            new("unifi", "Home router", new Dictionary<string, string> { ["url"] = "https://192.168.1.1" },
                new Dictionary<string, string> { ["apiKey"] = FakeUniFi.Key }, HostId: h.HostId),
            EngineHarness.Admin, h.Ct);
        Assert.True(connected.Ok, connected.Message);

        var view = await network.GetAsync(null, h.Ct);
        var added = await network.SaveAsync(
            view.Selected!, null, new("HTTPS", "443", "192.168.1.10", "443"), false, EngineHarness.Admin, h.Ct);
        var game = view.Overview!.Forwards.Single(f => f.Id == theirs);
        var refused = await network.DeleteAsync(view.Selected!, game, false, EngineHarness.Admin, h.Ct);
        var deleted = await network.DeleteAsync(view.Selected!, game, true, EngineHarness.Admin, h.Ct);

        Assert.Equal(RouterStates.Applied, added.State);
        Assert.Equal(RouterStates.Refused, refused.State);
        Assert.Equal(RouterStates.Applied, deleted.State);
        Assert.Equal("HTTPS", (string?)Assert.Single(h.UniFi.Forwards).Value["name"]);
        var audit = await AgentTestHost.WithDbAsync(h.App, async db =>
            await db.Audit.Where(a => a.Action.StartsWith("router.")).OrderBy(a => a.Id).Select(a => a.Action + " " + a.Details).ToListAsync(h.Ct));
        Assert.Equal(6, audit.Count);
        Assert.StartsWith("router.forward.deleted.refused", audit[3], StringComparison.Ordinal);
        Assert.Contains("confirmed although Rigging didn't make it", audit[^1], StringComparison.Ordinal);
    }
}
