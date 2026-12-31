using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Tests.WebAuth;
using Rigging.Web.Components.Parts;
using Rigging.Web.Connections;
using Rigging.Web.DnsRecords;
using Rigging.Web.Drift;
using Rigging.Web.HomePort;
using Rigging.Web.Network;
using Rigging.Web.ReverseProxies;
using Rigging.Web.Wiring;

namespace Rigging.Tests.Drift;

public sealed class DriftTests
{
    private const string App = "compose:who";
    private const string Name = "who.lab.example.com";
    private static readonly DateTimeOffset Now = new(2026, 12, 31, 12, 0, 0, TimeSpan.Zero);
    private static readonly string Owner = WiringStore.Key("h1", App);
    private static readonly HashSet<string> None = [];

    private static DnsRecordInfo Record(string type, string value, DnsRecordOwner owner) => new("who", type, [value], 60, owner, Name);

    private static Observation Dns(Seen? seen, params DnsRecordInfo[] records) =>
        DriftRules.Dns(new WiringDns("h1", Name, "CNAME"), "lab.example.com", records, seen, Owner, "h1", App, Now);

    [Fact]
    public void A_record_is_fine_while_its_Rigging_s_and_says_how_it_isnt()
    {
        var ours = Dns(null, Record("CNAME", "home.lab.example.com", DnsRecordOwner.Rigging));
        Assert.Null(ours.Print);
        Assert.Equal("home.lab.example.com", ours.Now!.Target);
        // Rigging's own change of kind isn't drift.
        Assert.Null(Dns(ours.Now, Record("A", "192.168.1.10", DnsRecordOwner.Rigging)).Print);

        var changed = Dns(ours.Now, Record("CNAME", "other.example.com", DnsRecordOwner.RiggingChangedElsewhere));
        Assert.Contains("was changed", changed.Finding!.Title, StringComparison.Ordinal);
        Assert.False(changed.Finding.CanPutBack);

        var replaced = Dns(ours.Now, Record("A", "192.168.1.99", DnsRecordOwner.Other));
        Assert.Contains("was replaced", replaced.Finding!.Title, StringComparison.Ordinal);
        Assert.False(replaced.Finding.CanPutBack);

        Assert.True(Dns(ours.Now).Finding!.CanPutBack);
        // Without knowing what it pointed at, it can't be made again.
        Assert.False(Dns(null).Finding!.CanPutBack);
    }

    [Fact]
    public void A_gate_route_that_was_never_there_says_nothing_and_a_loosened_one_is_serious()
    {
        var record = new WiringRecord("Who", Name, "rigging-who", new PlanRef("p"), Gated: true);
        Assert.Null(DriftRules.Gate(record, [], null, Owner, "h1", App, Now));

        var route = new GateApp(Name, "http://192.168.1.10:8123", WireAccess.SignIn, null, GateHealth.Healthy, OwnerRef: "rigging-who");
        var first = DriftRules.Gate(record, [route], null, Owner, "h1", App, Now)!;
        Assert.Null(first.Print);
        var was = new Tracked(first.Source, Owner, first.Now);

        var open = DriftRules.Gate(record, [route with { Mode = WireAccess.Public }], was, Owner, "h1", App, Now)!;
        Assert.True(open.Finding!.Serious);
        Assert.Null(DriftRules.Gate(record, [route with { Mode = WireAccess.Public }], new(first.Source, Owner, open.Now), Owner, "h1", App, Now)!.Print);

        Assert.Contains("is gone", DriftRules.Gate(record, [], was, Owner, "h1", App, Now)!.Finding!.Title, StringComparison.Ordinal);
    }

    [Fact]
    public void Who_gets_in_widening_with_the_mode_unchanged_is_listed_and_serious()
    {
        const string Admins = "Everywhere: Admins only, signed in";
        const string Everyone = "Everywhere: any signed-in user except the Guest group · /api: anyone, no sign-in";
        var record = new WiringRecord("Who", Name, "rigging-who", new PlanRef("p"), Gated: true);
        var route = new GateApp(Name, "http://192.168.1.10:8123", WireAccess.SignIn, Admins, GateHealth.Healthy, OwnerRef: "rigging-who");
        var first = DriftRules.Gate(record, [route], null, Owner, "h1", App, Now)!;
        var was = new Tracked(first.Source, Owner, first.Now);

        var wider = DriftRules.Gate(record, [route with { Summary = Everyone }], was, Owner, "h1", App, Now)!;
        Assert.True(wider.Finding!.Serious);
        Assert.Contains(Everyone, wider.Finding.Detail, StringComparison.Ordinal);
        // Turned off and widened at once: both are said, and a later widening changes the print.
        var off = DriftRules.Gate(record, [route with { Enabled = false, Summary = Everyone }], was, Owner, "h1", App, Now)!;
        Assert.True(off.Finding!.Serious);
        Assert.Contains("turned off", off.Finding.Title, StringComparison.Ordinal);
        Assert.Contains(Everyone, off.Finding.Detail, StringComparison.Ordinal);
        Assert.NotEqual(off.Print, DriftRules.Gate(record, [route with { Enabled = false }], was, Owner, "h1", App, Now)!.Print);

        // Sign-in on some paths only is more people; only a surely tighter mode isn't red.
        Assert.True(DriftRules.Gate(record, [route with { Mode = "paths", Summary = Everyone }], was, Owner, "h1", App, Now)!.Finding!.Serious);
        var lan = new Tracked(first.Source, Owner, first.Now! with { Mode = WireAccess.LanOpen });
        Assert.False(DriftRules.Gate(record, [route with { Summary = "Everywhere: Admins only" }], lan, Owner, "h1", App, Now)!.Finding!.Serious);
    }

    [Fact]
    public void A_change_is_alerted_once_when_it_lasts_kept_until_it_changes_and_carried_while_unread()
    {
        var owners = new HashSet<string> { Owner };
        Observation Gone(DateTimeOffset at, string print = "gone") => new("k", "dns:lab.example.com", Owner, Print: print,
            Finding: new("k", "The DNS record for who is gone", "", false, at));
        var read = new HashSet<string> { "dns:lab.example.com" };

        var (first, started, _) = DriftRules.Merge(new Dictionary<string, Tracked>(), [Gone(Now)], read, owners, None, Now);
        Assert.Empty(started);
        var later = Now + DriftRules.AlertAfter;
        var (second, alerted, _) = DriftRules.Merge(first, [Gone(later)], read, owners, None, later);
        Assert.Equal(Now, Assert.Single(alerted).Since);
        Assert.Empty(DriftRules.Merge(second, [Gone(later)], read, owners, None, later.AddHours(1)).Started);

        var kept = new Dictionary<string, Tracked> { ["k"] = second["k"] with { Kept = "gone", Announced = null } };
        Assert.False(DriftRules.Merge(kept, [Gone(later)], read, owners, None, later).Tracked["k"].Listed);
        Assert.True(DriftRules.Merge(kept, [Gone(later, "changed:x")], read, owners, None, later).Tracked["k"].Listed);

        // Carried while it can't be read or is being changed, forgotten with its wiring, over when it's right again.
        Assert.Single(DriftRules.Merge(second, [], None, owners, None, later).Tracked);
        Assert.Single(DriftRules.Merge(second, [], read, owners, owners, later).Tracked);
        Assert.Empty(DriftRules.Merge(second, [], None, None, None, later).Tracked);
        var (_, _, ended) = DriftRules.Merge(second, [new("k", "dns:lab.example.com", Owner)], read, owners, None, later);
        Assert.Equal(["The DNS record for who is gone"], ended);
    }

    [Fact]
    public async Task What_was_removed_outside_Rigging_is_listed_put_back_or_kept()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var homePort = new FakeHomePort { DirectAllowed = true };
        await using var h = await WirePipelineTests.StartAsync(homePort);
        var saved = await h.Get<ConnectionsService>().SaveConnectionAsync(new ConnectionDraft(ProviderCatalog.SynologyProxy, "NAS",
            new Dictionary<string, string> { ["url"] = "https://192.168.1.10:5001", ["account"] = "rigging" },
            new Dictionary<string, string> { ["password"] = h.Synology.Password }, HostId: h.HostId), EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
        var pipeline = h.Get<WirePipeline>();
        var watcher = h.Get<DriftWatcher>();
        pipeline.Start(new WireRequest(h.HostId, App, Name, "Who", Proxy: new(h.HostId, null, "http://192.168.1.10:8123")),
            EngineHarness.Admin);
        var run = (await pipeline.WaitAsync(h.HostId, App, h.Ct))!;
        Assert.True(run.Succeeded, string.Join("; ", run.Steps));

        await watcher.CheckAsync(h.Ct);
        Assert.Empty(await watcher.ListAsync(h.Ct));
        // The schedule doesn't sign in to DSM again this soon.
        var requests = 0;
        h.Synology.OnRequest = () => requests++;
        await watcher.CheckAsync(scheduled: true, h.Ct);
        Assert.Equal(0, requests);
        h.Synology.OnRequest = null;

        h.Azure.Records.Clear();
        h.Synology.Rules.Clear();
        homePort.Tabs.Clear();
        var route = Assert.Single(homePort.GateApps.Values);
        route["mode"] = WireAccess.Public;
        await watcher.CheckAsync(h.Ct);

        var found = await watcher.ListAsync(h.Ct);
        var all = string.Join("; ", found.Select(f => f.Title));
        Assert.True(found.Count == 4, all);
        Assert.All(found, f => Assert.Equal((h.HostId, App), (f.HostId, f.AppId)));
        var gate = found[0];
        Assert.True(gate.Serious && gate.Key.StartsWith("gate|", StringComparison.Ordinal), all);
        var dns = found.Single(f => f.Key.StartsWith("dns|", StringComparison.Ordinal));
        var proxy = found.Single(f => f.Key.StartsWith("proxy|", StringComparison.Ordinal));
        var tab = found.Single(f => f.Key.StartsWith("tab|", StringComparison.Ordinal));
        Assert.True(dns.CanPutBack && proxy.CanPutBack && !tab.CanPutBack && !gate.CanPutBack, all);

        // Both pages that list it render with its buttons.
        using var client = h.App.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false, HandleCookies = false,
        });
        var (admin, _) = await WebAuthSupport.CreateAdminAsync(h.App, "sam");
        var session = await WebAuthSupport.AddSessionAsync(h.App, admin.Id);
        foreach (var path in new[] { "/", Links.App(h.HostId, App) })
        {
            var page = await (await WebAuthSupport.GetWithSessionAsync(client, path, session)).Content.ReadAsStringAsync(h.Ct);
            Assert.Contains("Put it back: The DNS record for who.lab.example.com is gone", page, StringComparison.Ordinal);
        }

        var (dnsOk, dnsMessage) = await watcher.PutBackAsync(dns.Key, EngineHarness.Admin, h.Ct);
        Assert.True(dnsOk, dnsMessage);
        Assert.Equal("home.lab.example.com", h.Azure.Cname("who"));
        var (proxyOk, proxyMessage) = await watcher.PutBackAsync(proxy.Key, EngineHarness.Admin, h.Ct);
        Assert.True(proxyOk, proxyMessage);
        Assert.Single(h.Synology.Rules);
        Assert.True(await watcher.KeepAsync(gate.Key, EngineHarness.Admin, h.Ct));
        await watcher.CheckAsync(h.Ct);
        Assert.Equal(tab.Key, Assert.Single(await watcher.ListAsync(h.Ct)).Key);

        // Deleted on Rigging's own pages isn't drift.
        var rule = Assert.Single((await h.Get<RoutesService>().ListRulesAsync(h.Ct)).Rules);
        var removed = await h.Get<RoutesService>().DeleteRuleAsync(rule, EngineHarness.Admin, h.Ct);
        Assert.True(removed.Ok, removed.Message);
        var deleted = await h.Get<DnsService>().DeleteAsync(h.HostId, Name, "CNAME", EngineHarness.Admin, h.Ct);
        Assert.Equal(DnsStates.Applied, deleted.State);
        await watcher.CheckAsync(h.Ct);
        Assert.Equal(tab.Key, Assert.Single(await watcher.ListAsync(h.Ct)).Key);
        // Nor can a page opened before make them again.
        Assert.False((await watcher.PutBackAsync(proxy.Key, EngineHarness.Admin, h.Ct)).Ok);
        Assert.False((await watcher.PutBackAsync(dns.Key, EngineHarness.Admin, h.Ct)).Ok);
        Assert.Empty(h.Synology.Rules);

        // There's nothing to put back where Rigging has no way to.
        Assert.False((await watcher.PutBackAsync(tab.Key, EngineHarness.Admin, h.Ct)).Ok);

        var audit = await AgentTestHost.WithDbAsync(h.App, async db =>
            await db.Audit.Where(a => a.Action.StartsWith("drift.")).Select(a => a.Action).ToListAsync(h.Ct));
        Assert.Contains(DriftWatcher.PutBackAction, audit);
        Assert.Contains(DriftWatcher.KeptAction, audit);

        // Unrigging takes its drift with it.
        pipeline.Unwire(h.HostId, App, EngineHarness.Admin);
        Assert.True((await pipeline.WaitAsync(h.HostId, App, h.Ct))!.Succeeded);
        await watcher.CheckAsync(h.Ct);
        Assert.Empty(await watcher.ListAsync(h.Ct));
    }

    [Fact]
    public async Task A_port_forward_removed_on_the_router_is_listed_but_not_one_deleted_in_Rigging()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var connected = await h.Get<ConnectionsService>().SaveConnectionAsync(
            new("unifi", "Home router", new Dictionary<string, string> { ["url"] = "https://192.168.1.1" },
                new Dictionary<string, string> { ["apiKey"] = Rigging.Tests.Network.FakeUniFi.Key }, HostId: h.HostId),
            EngineHarness.Admin, h.Ct);
        Assert.True(connected.Ok, connected.Message);
        var network = h.Get<NetworkService>();
        var watcher = h.Get<DriftWatcher>();
        var view = await network.GetAsync(null, h.Ct);
        await network.SaveAsync(view.Selected!, null, new("HTTPS", "443", "192.168.1.10", "443"), false, EngineHarness.Admin, h.Ct);

        await watcher.CheckAsync(h.Ct);
        Assert.Empty(await watcher.ListAsync(h.Ct));
        h.UniFi.Forwards.Clear();
        await watcher.CheckAsync(h.Ct);
        var gone = Assert.Single(await watcher.ListAsync(h.Ct));
        Assert.True(gone.CanPutBack);

        var (ok, message) = await watcher.PutBackAsync(gone.Key, EngineHarness.Admin, h.Ct);
        Assert.True(ok, message);
        Assert.Single(h.UniFi.Forwards);
        Assert.Empty(await watcher.ListAsync(h.Ct));

        // Kept removed: a page that was open before can't open the port again.
        h.UniFi.Forwards.Clear();
        await watcher.CheckAsync(h.Ct);
        var again = Assert.Single(await watcher.ListAsync(h.Ct));
        Assert.True(await watcher.KeepAsync(again.Key, EngineHarness.Admin, h.Ct));
        Assert.False((await watcher.PutBackAsync(again.Key, EngineHarness.Admin, h.Ct)).Ok);
        Assert.Empty(h.UniFi.Forwards);
        await network.SaveAsync(view.Selected!, null, new("HTTPS", "443", "192.168.1.10", "443"), false, EngineHarness.Admin, h.Ct);

        var made = (await network.GetAsync(null, h.Ct)).Overview!.Forwards.Single();
        Assert.Equal(RouterStates.Applied, (await network.DeleteAsync(view.Selected!, made, false, EngineHarness.Admin, h.Ct)).State);
        await watcher.CheckAsync(h.Ct);
        Assert.Empty(await watcher.ListAsync(h.Ct));
    }
}
