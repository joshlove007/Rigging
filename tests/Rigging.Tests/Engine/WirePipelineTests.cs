using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Apps;
using Rigging.Web.Connections;
using Rigging.Web.HomePort;
using Rigging.Web.Settings;
using Rigging.Web.Status;
using Rigging.Web.Wiring;

namespace Rigging.Tests.Engine;

public sealed class WirePipelineTests
{
    private const string Token = "hp_wire_token_0123456789";

    private static readonly PortBinding[] Published = [new("0.0.0.0", 8123, 80, "tcp")];

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "auth.high-risk")]
    [InlineData(HttpStatusCode.Forbidden, "auth.scope")]
    [InlineData(HttpStatusCode.Forbidden, "owner.not-yours")]
    [InlineData(HttpStatusCode.NotFound, "not-found")]
    public async Task A_refused_direct_write_becomes_a_plan_that_waits_for_approval_and_unwire_reverses_it(
        HttpStatusCode refused, string code)
    {
        var homePort = new FakeHomePort { Refusal = (refused, code) };
        await using var h = await StartAsync(homePort);
        var pipeline = h.Get<WirePipeline>();

        pipeline.Start(new WireRequest(h.HostId, "compose:who", "Who.lab.example.com", "Who"), EngineHarness.Admin);
        while (pipeline.Get(h.HostId, "compose:who")!.Step(WireSteps.HomePort) is not { State: StepState.Waiting } step
            || step.Link is null)
        {
            Assert.False(pipeline.Get(h.HostId, "compose:who")!.Finished,
                string.Join("; ", pipeline.Get(h.HostId, "compose:who")!.Steps));
            await Task.Delay(20, h.Ct);
        }

        Assert.EndsWith("/admin/plans/pl_1", pipeline.Get(h.HostId, "compose:who")!.Step(WireSteps.HomePort).Link, StringComparison.Ordinal);
        homePort.PlanStatus = "applied";
        var run = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.True(run.Succeeded, string.Join("; ", run.Steps));
        // The LAN address comes from Arcane's own address, since none is set on Hosts.
        Assert.StartsWith("http://192.168.1.10:8123", run.Step(WireSteps.Upstream).Message, StringComparison.Ordinal);
        Assert.Equal("home.lab.example.com", h.Azure.Cname("who"));
        Assert.Contains(homePort.GateApps.Values, a => (string?)a["host"] == "who.lab.example.com");
        // Kept for Rigging's own health check, which asks the port that was rigged.
        Assert.Equal("http://192.168.1.10:8123", (await AgentTestHost.WithDbAsync(h.App,
            db => WiringStore.GetAsync(db, WiringStore.Key(h.HostId, "compose:who"), h.Ct)))!.Upstream);

        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.True(unwired.Succeeded, string.Join("; ", unwired.Steps));
        Assert.Equal(2, homePort.Writes.Count(w => w == "POST plans"));
        // Rigging needed approval to add them, so it deletes neither ahead of the plan that removes both.
        Assert.DoesNotContain(homePort.Writes, w => w.StartsWith("DELETE", StringComparison.Ordinal));
        Assert.Empty(homePort.GateApps);
        Assert.Empty(homePort.Tabs);
        Assert.Empty(h.Azure.Records);
        Assert.Null(await AgentTestHost.WithDbAsync(h.App,
            db => WiringStore.GetAsync(db, WiringStore.Key(h.HostId, "compose:who"), h.Ct)));
    }

    [Fact]
    public async Task With_the_scopes_to_write_directly_nothing_waits_and_an_existing_name_is_left_alone()
    {
        var homePort = new FakeHomePort { DirectAllowed = true };
        var site = new Site();
        await using var h = await StartAsync(homePort, site);
        h.Azure.Add("CNAME/who", "elsewhere.example.com");
        var pipeline = h.Get<WirePipeline>();

        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who"), EngineHarness.Admin);
        var run = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.True(run.Succeeded, string.Join("; ", run.Steps));
        Assert.Equal(StepState.Skipped, run.Step(WireSteps.Dns).State);
        Assert.Equal(["POST gate/import", "POST tabs"], homePort.Writes);

        // Once HomePort's route is gone, the catch-all brings the name to HomePort, which doesn't know it.
        site.Status = HttpStatusCode.NotFound;
        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;
        Assert.True(unwired.Succeeded, string.Join("; ", unwired.Steps));
        Assert.Equal(new WireStep(WireSteps.Edge, "Check what answers for the name", StepState.Ok,
            "HomePort no longer routes who.lab.example.com."), unwired.Step(WireSteps.Edge));
        Assert.Equal("elsewhere.example.com", h.Azure.Cname("who"));
        Assert.Empty(homePort.GateApps);
        Assert.Empty(homePort.Tabs);
        Assert.DoesNotContain("POST plans", homePort.Writes);
    }

    [Fact]
    public async Task Only_the_gate_apps_delete_being_refused_sends_both_into_one_plan()
    {
        var homePort = new FakeHomePort { DirectAllowed = true };
        await using var h = await StartAsync(homePort);
        var pipeline = h.Get<WirePipeline>();
        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who"), EngineHarness.Admin);
        Assert.True((await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!.Succeeded);

        homePort.RefuseWrite = write => write.StartsWith("DELETE gate/apps/", StringComparison.Ordinal)
            ? (HttpStatusCode.Forbidden, "auth.high-risk")
            : null;
        homePort.PlanStatus = "rejected";
        homePort.Writes.Clear();
        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.Equal("The plan to unrig it is rejected. Still in HomePort: gate app who.lab.example.com, tab Who.",
            unwired.Step(WireSteps.HomePort).Message);
        Assert.Equal(2, homePort.Writes.Count);
        Assert.StartsWith("DELETE gate/apps/", homePort.Writes[0], StringComparison.Ordinal);
        Assert.Equal("POST plans", homePort.Writes[1]);
        Assert.Single(homePort.GateApps);
        Assert.Single(homePort.Tabs);
    }

    [Theory]
    [InlineData("rejected", "The plan to unrig it is rejected.")]
    [InlineData("expired", "The plan to unrig it is expired.")]
    public async Task A_tab_delete_that_doesnt_get_approved_says_the_tab_is_whats_left(string status, string said)
    {
        var homePort = new FakeHomePort { DirectAllowed = true };
        await using var h = await StartAsync(homePort);
        var pipeline = h.Get<WirePipeline>();
        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who"), EngineHarness.Admin);
        Assert.True((await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!.Succeeded);

        homePort.RefuseWrite = write => write.StartsWith("DELETE tabs/", StringComparison.Ordinal)
            ? (HttpStatusCode.Forbidden, "owner.not-yours")
            : null;
        homePort.PlanStatus = status;
        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.False(unwired.Succeeded);
        Assert.Equal($"{said} Still in HomePort: tab Who.", unwired.Step(WireSteps.HomePort).Message);
        Assert.Empty(homePort.GateApps);
        Assert.Single(homePort.Tabs);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_DSM_rule_that_claims_the_name_after_wiring_is_shown_and_doesnt_hold_up_unwire(bool seen)
    {
        Assert.SkipUnless(!seen || SealedSecrets.IsSupported, "X25519 isn't available here.");
        var homePort = new FakeHomePort { DirectAllowed = true };
        var site = new Site();
        await using var h = await StartAsync(homePort, site);
        var pipeline = h.Get<WirePipeline>();
        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who"), EngineHarness.Admin);
        Assert.True((await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!.Succeeded);

        // Someone adds an exact DSM rule for the name after wiring: it wins over the catch-all, so the edge never gives
        // HomePort's unknown-host 404 again.
        if (seen)
        {
            var saved = await h.Get<ConnectionsService>().SaveConnectionAsync(new ConnectionDraft(ProviderCatalog.SynologyProxy, "NAS",
                new Dictionary<string, string> { ["url"] = "https://192.168.1.10:5001", ["account"] = "rigging" },
                new Dictionary<string, string> { ["password"] = h.Synology.Password }, HostId: h.HostId), EngineHarness.Admin, h.Ct);
            Assert.True(saved.Ok, saved.Message);
            h.Synology.Add("who.lab.example.com", 9000);
        }

        site.Status = HttpStatusCode.OK;
        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.True(unwired.Succeeded, string.Join("; ", unwired.Steps));
        var edge = unwired.Step(WireSteps.Edge);
        Assert.Equal(StepState.Warning, edge.State);
        Assert.Contains(seen
            ? "A DSM rule now claims this name: \"made by hand\" on "
            : "Something other than HomePort answers for who.lab.example.com (HTTP 200)", edge.Message, StringComparison.Ordinal);
        Assert.Contains("removes the DNS record it made", edge.Message, StringComparison.Ordinal);
        Assert.Equal(StepState.Ok, unwired.Step(WireSteps.Dns).State);
        Assert.Empty(homePort.GateApps);
        Assert.Empty(h.Azure.Records);
        Assert.Null(await AgentTestHost.WithDbAsync(h.App,
            db => WiringStore.GetAsync(db, WiringStore.Key(h.HostId, "compose:who"), h.Ct)));
    }

    [Fact]
    public async Task A_host_that_doesnt_list_its_rules_in_time_doesnt_hold_up_unwire()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var homePort = new FakeHomePort { DirectAllowed = true };
        var site = new Site();
        await using var h = await StartAsync(homePort, site);
        var pipeline = h.Get<WirePipeline>();
        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who"), EngineHarness.Admin);
        Assert.True((await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!.Succeeded);
        var saved = await h.Get<ConnectionsService>().SaveConnectionAsync(new ConnectionDraft(ProviderCatalog.SynologyProxy, "NAS",
            new Dictionary<string, string> { ["url"] = "https://192.168.1.10:5001", ["account"] = "rigging" },
            new Dictionary<string, string> { ["password"] = h.Synology.Password }, HostId: h.HostId), EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);

        h.Synology.HoldList = new(TaskCreationOptions.RunContinuationsAsynchronously);
        pipeline.RuleLookupLimit = TimeSpan.FromMilliseconds(200);
        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;
        h.Synology.HoldList.SetResult();

        Assert.True(unwired.Succeeded, string.Join("; ", unwired.Steps));
        var edge = unwired.Step(WireSteps.Edge);
        Assert.Equal(StepState.Skipped, edge.State);
        Assert.StartsWith("Rigging's hosts didn't list their reverse proxy rules in time", edge.Message, StringComparison.Ordinal);
        Assert.Equal(StepState.Ok, unwired.Step(WireSteps.Dns).State);
        Assert.Empty(h.Azure.Records);
    }

    [Theory]
    [InlineData("https://home.lab.example.com/", true)]
    [InlineData("https://login.unrelated.example/", false)]
    [InlineData("http://home.lab.example.com:8080/", false)]
    public async Task Only_a_redirect_to_HomePorts_own_home_page_counts_as_HomePort_answering(string location, bool home)
    {
        var homePort = new FakeHomePort { DirectAllowed = true };
        var site = new Site();
        await using var h = await StartAsync(homePort, site);
        var pipeline = h.Get<WirePipeline>();
        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who"), EngineHarness.Admin);
        Assert.True((await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!.Succeeded);

        site.Location = new Uri(location);
        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.True(unwired.Succeeded, string.Join("; ", unwired.Steps));
        var edge = unwired.Step(WireSteps.Edge);
        if (home)
        {
            Assert.Equal((StepState.Ok, "HomePort no longer routes who.lab.example.com."), (edge.State, edge.Message));
        }
        else
        {
            Assert.Equal(StepState.Warning, edge.State);
            Assert.Contains($"redirects to {location}, which Rigging can't confirm is HomePort's home page",
                edge.Message, StringComparison.Ordinal);
        }

        Assert.Empty(homePort.GateApps);
        Assert.Empty(h.Azure.Records);
    }

    [Fact]
    public async Task Unwire_keeps_the_rest_until_HomePort_shows_its_part_is_gone()
    {
        var homePort = new FakeHomePort { DirectAllowed = true };
        var site = new Site { Status = HttpStatusCode.NotFound };
        await using var h = await StartAsync(homePort, site);
        var pipeline = h.Get<WirePipeline>();
        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who"), EngineHarness.Admin);
        Assert.True((await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!.Succeeded);

        // HomePort answers the deletes as done, but its lists still show the gate app and tab.
        homePort.KeepDeleted = true;
        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var held = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.False(held.Succeeded);
        Assert.Equal(StepState.Failed, held.Step(WireSteps.HomePort).State);
        Assert.Contains("still lists this rig's gate app or tab", held.Step(WireSteps.HomePort).Message, StringComparison.Ordinal);
        Assert.Equal((StepState.Skipped, StepState.Skipped), (held.Step(WireSteps.Edge).State, held.Step(WireSteps.Dns).State));
        Assert.Equal("home.lab.example.com", h.Azure.Cname("who"));
        Assert.NotNull(await AgentTestHost.WithDbAsync(h.App,
            db => WiringStore.GetAsync(db, WiringStore.Key(h.HostId, "compose:who"), h.Ct)));

        homePort.KeepDeleted = false;
        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.True(unwired.Succeeded, string.Join("; ", unwired.Steps));
        Assert.Empty(homePort.GateApps);
        Assert.Empty(homePort.Tabs);
        Assert.Empty(h.Azure.Records);
    }

    [Fact]
    public async Task A_DNS_record_made_before_HomePort_refuses_is_still_unwired()
    {
        var homePort = new FakeHomePort();
        homePort.Tabs[1] = System.Text.Json.Nodes.JsonNode.Parse("""{ "id": 1, "name": "Who", "url": "https://x.example.com/", "enabled": true }""")!;
        await using var h = await StartAsync(homePort);
        var pipeline = h.Get<WirePipeline>();

        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who"), EngineHarness.Admin);
        var run = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;
        Assert.Equal(StepState.Failed, run.Step(WireSteps.HomePort).State);
        Assert.NotEmpty(h.Azure.Records);

        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        Assert.True((await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!.Succeeded);
        Assert.Empty(h.Azure.Records);
    }

    [Fact]
    public async Task A_refused_DNS_target_doesnt_stop_HomePort_wiring()
    {
        var homePort = new FakeHomePort { DirectAllowed = true };
        await using var h = await StartAsync(homePort);
        var pipeline = h.Get<WirePipeline>();

        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who", DnsTarget: "bad_target"),
            EngineHarness.Admin);
        var run = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.Equal(StepState.Failed, run.Step(WireSteps.Dns).State);
        Assert.Equal(StepState.Ok, run.Step(WireSteps.HomePort).State);
    }

    [Fact]
    public async Task App_actions_go_through_Arcane_and_a_missing_permission_is_named()
    {
        await using var h = await StartAsync(new FakeHomePort());
        var apps = h.Get<AppsService>();

        var details = (await apps.GetAsync(h.HostId, "compose:who", h.Ct))!;
        Assert.Equal("who", details.ArcaneProject?.Name);
        Assert.Contains(AppAction.Redeploy, details.Actions);

        var stopped = await apps.RunAsync(h.HostId, "compose:who", AppAction.Stop, EngineHarness.Admin, null, h.Ct);
        Assert.Equal(JobStates.Succeeded, stopped.State);
        Assert.Contains(h.Arcane.Requests, r => r.Line.EndsWith("?action=stop", StringComparison.Ordinal));

        h.Arcane.Missing.Add("containers:restart");
        var restarted = await apps.RunAsync(h.HostId, "compose:who", AppAction.Restart, EngineHarness.Admin, null, h.Ct);
        Assert.Equal(JobStates.Failed, restarted.State);
        Assert.Contains("lacks the containers:restart permission", restarted.Message, StringComparison.Ordinal);

        var redeployed = await apps.RunAsync(h.HostId, "compose:who", AppAction.Redeploy, EngineHarness.Admin, null, h.Ct);
        Assert.Equal(JobStates.Succeeded, redeployed.State);
        Assert.Contains(h.Arcane.Requests, r => r.Line.EndsWith("/projects/p1/deploy?action=redeploy", StringComparison.Ordinal));

        var self = await apps.RunAsync(h.HostId, "compose:arcane", AppAction.Stop, EngineHarness.Admin, null, h.Ct);
        Assert.Equal(JobStates.Failed, self.State);
    }

    [Fact]
    public async Task A_redeploy_that_would_lose_writable_layer_data_is_refused_until_asked_to_go_ahead()
    {
        await using var h = await StartAsync(new FakeHomePort());
        var apps = h.Get<AppsService>();
        bool Redeployed() => h.Arcane.Requests.Any(r => r.Line.EndsWith("?action=redeploy", StringComparison.Ordinal));

        Assert.Equal(("Redeploy", false), Prompt(await apps.WritableAsync(h.HostId, "compose:who", h.Ct)));

        h.Docker.Writable["who"] = new WritableLayer("who", 3, ["/data/app.db", "/data/b", "/srv/c"], 4);
        var kept = await apps.WritableAsync(h.HostId, "compose:who", h.Ct);
        Assert.Equal("who keeps 3 files in its writable layer, such as /data/app.db, /data/b, /srv/c", kept.Report!.Describe());
        Assert.Equal(("Redeploy anyway", true), Prompt(kept));
        Assert.StartsWith("Rigging holds this back: who keeps 3 files", AppsService.RedeployPrompt(kept).Message, StringComparison.Ordinal);

        // The agent refuses by itself, whoever asks; a restart keeps the container, so it isn't held back.
        var refused = await apps.RunAsync(h.HostId, "compose:who", AppAction.Redeploy, EngineHarness.Admin, null, h.Ct);
        Assert.Equal(JobStates.Failed, refused.State);
        Assert.Contains("Move it to a volume first, or choose Redeploy anyway.", refused.Message, StringComparison.Ordinal);
        Assert.False(Redeployed());
        Assert.Equal(JobStates.Succeeded,
            (await apps.RunAsync(h.HostId, "compose:who", AppAction.Restart, EngineHarness.Admin, null, h.Ct)).State);

        var anyway = await apps.RunAsync(h.HostId, "compose:who", AppAction.Redeploy, EngineHarness.Admin, null, h.Ct,
            discardWritable: true);
        Assert.Equal(JobStates.Succeeded, anyway.State);
        Assert.True(Redeployed());
        Assert.Contains("discarding its writable layer",
            (await apps.GetExtrasAsync(h.HostId, "compose:who", h.Ct))!.History.First(e => e.Action == "app.redeploy").Details,
            StringComparison.Ordinal);

        // A layer Docker can't report is refused the same way.
        h.Docker.Writable.Clear();
        h.Docker.WritableFails.Add("who");
        var unknown = await apps.WritableAsync(h.HostId, "compose:who", h.Ct);
        Assert.Equal("Docker couldn't say what who keeps in the writable layer.", unknown.Report!.Problem);
        Assert.Equal(("Redeploy anyway", true), Prompt(unknown));
        var unchecked_ = await apps.RunAsync(h.HostId, "compose:who", AppAction.Redeploy, EngineHarness.Admin, null, h.Ct);
        Assert.Equal(JobStates.Failed, unchecked_.State);
        Assert.StartsWith("Docker couldn't say what who keeps", unchecked_.Message, StringComparison.Ordinal);

        // A check that couldn't be asked doesn't turn the agent's own check off.
        Assert.Equal(("Redeploy", false), Prompt(new WritableCheck(null, "the agent didn't answer in time")));
        // An agent older than the check wouldn't check either, so only an explicit go-ahead redeploys there.
        Assert.Equal(("Redeploy anyway", true), Prompt(new WritableCheck(null, "too old", Unsupported: true)));
        // The agent's own check would take as long, so a timed-out one offers only going ahead.
        Assert.Equal(("Redeploy anyway", true), Prompt(new WritableCheck(null, "too slow", TimedOut: true)));

        static (string Yes, bool Discard) Prompt(WritableCheck layers) =>
            AppsService.RedeployPrompt(layers) is var (_, yes, discard) ? (yes, discard) : default;
    }

    [Fact]
    public async Task Rigging_with_a_DSM_rule_and_no_tab_sends_it_where_DSM_sends_the_portal_and_unwire_removes_it()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var homePort = new FakeHomePort { DirectAllowed = true };
        await using var h = await StartAsync(homePort);
        h.Synology.Add("home.lab.example.com", 4443);
        var saved = await h.Get<ConnectionsService>().SaveConnectionAsync(new ConnectionDraft(ProviderCatalog.SynologyProxy, "NAS",
            new Dictionary<string, string> { ["url"] = "https://192.168.1.10:5001", ["account"] = "rigging" },
            new Dictionary<string, string> { ["password"] = h.Synology.Password }, HostId: h.HostId), EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
        var pipeline = h.Get<WirePipeline>();
        var options = (await pipeline.OptionsAsync(h.HostId, "compose:who", null, h.Ct))!;
        Assert.Equal("NAS", options.Proxy!.Name);

        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who", Tab: false, Access: WireAccess.LanOpen,
            HealthPath: "/ping", Proxy: new(options.Proxy.HostId, options.Proxy.ConnectionId)), EngineHarness.Admin);
        var run = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.True(run.Succeeded, string.Join("; ", run.Steps));
        Assert.Contains("http://localhost:4443", run.Step(WireSteps.Proxy).Message, StringComparison.Ordinal);
        Assert.Contains("who.lab.example.com/ping answers", run.Step(WireSteps.Verify).Message, StringComparison.Ordinal);
        Assert.Equal(["POST gate/import"], homePort.Writes);
        Assert.Equal("lan", (string?)Assert.Single(homePort.GateApps.Values)["mode"]);
        // Through the gate, the rule's destination is the gate: what's kept is where the app listens.
        Assert.Equal("http://192.168.1.10:8123", (await AgentTestHost.WithDbAsync(h.App,
            db => WiringStore.GetAsync(db, WiringStore.Key(h.HostId, "compose:who"), h.Ct)))!.Upstream);

        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.True(unwired.Succeeded, string.Join("; ", unwired.Steps));
        Assert.Equal(StepState.Ok, unwired.Step(WireSteps.Proxy).State);
        Assert.Equal("made by hand", (string?)Assert.Single(h.Synology.Rules.Values)["description"]);
        Assert.Empty(homePort.GateApps);
        Assert.Empty(h.Azure.Records);
    }

    [Fact]
    public async Task The_app_page_gets_Arcane_links_a_masked_compose_file_and_history()
    {
        await using var h = await StartAsync(new FakeHomePort());
        var apps = h.Get<AppsService>();
        await apps.RunAsync(h.HostId, "compose:who", AppAction.Restart, EngineHarness.Admin, null, h.Ct);

        var extras = (await apps.GetExtrasAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.Null(extras.Problem);
        Assert.Equal("http://192.168.1.10:3552/projects/p1?env=0", extras.ProjectUrl);
        var container = Assert.Single(extras.ContainerUrls).Url;
        Assert.StartsWith("http://192.168.1.10:3552/containers/", container, StringComparison.Ordinal);
        Assert.EndsWith("?env=0", container, StringComparison.Ordinal);
        // Arcane picks the tab from the query.
        Assert.EndsWith("?env=0&tab=logs", Rigging.Web.Components.Parts.Links.ArcaneTab(container, "logs"), StringComparison.Ordinal);
        Assert.DoesNotContain("abc123", extras.Compose!, StringComparison.Ordinal);
        Assert.DoesNotContain("hunter2", extras.Env!, StringComparison.Ordinal);
        Assert.Contains("TZ=Europe/Paris", extras.Env!, StringComparison.Ordinal);
        Assert.Equal(["app.restart.result", "app.restart"], extras.History.Select(e => e.Action));
    }

    [Fact]
    public async Task A_gated_rig_whose_DSM_save_failed_can_be_rigged_again()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await StartAsync(new FakeHomePort { DirectAllowed = true });
        h.Synology.Add("home.lab.example.com", 4443);
        await h.Get<ConnectionsService>().SaveConnectionAsync(new ConnectionDraft(ProviderCatalog.SynologyProxy, "NAS",
            new Dictionary<string, string> { ["url"] = "https://192.168.1.10:5001", ["account"] = "rigging" },
            new Dictionary<string, string> { ["password"] = h.Synology.Password }, HostId: h.HostId), EngineHarness.Admin, h.Ct);
        var pipeline = h.Get<WirePipeline>();
        var request = new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who", Proxy: new(h.HostId));

        h.Synology.Refuse = 4000;
        pipeline.Start(request, EngineHarness.Admin);
        var failed = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;
        h.Synology.Refuse = null;
        pipeline.Start(request, EngineHarness.Admin);
        var retried = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.Equal((StepState.Failed, StepState.Ok), (failed.Step(WireSteps.Proxy).State, failed.Step(WireSteps.HomePort).State));
        Assert.True(retried.Succeeded, string.Join("; ", retried.Steps));
        Assert.Equal(2, h.Synology.Rules.Count);
    }

    [Fact]
    public async Task A_tab_alone_is_added_without_a_gate_route()
    {
        var homePort = new FakeHomePort { DirectAllowed = true };
        await using var h = await StartAsync(homePort);
        var pipeline = h.Get<WirePipeline>();

        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who", Gate: false), EngineHarness.Admin);
        var run = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.True(run.Succeeded, string.Join("; ", run.Steps));
        Assert.Equal(["POST tabs"], homePort.Writes);
    }

    // Straight to the app, the rule's destination is where the app listens, and that's what Rigging's own check asks.
    [Fact]
    public async Task Without_the_gate_a_given_proxy_destination_is_kept_as_the_upstream()
    {
        var homePort = new FakeHomePort { DirectAllowed = true };
        await using var h = await StartAsync(homePort);
        h.Synology.Add("home.lab.example.com", 4443);
        var saved = await h.Get<ConnectionsService>().SaveConnectionAsync(new ConnectionDraft(ProviderCatalog.SynologyProxy, "NAS",
            new Dictionary<string, string> { ["url"] = "https://192.168.1.10:5001", ["account"] = "rigging" },
            new Dictionary<string, string> { ["password"] = h.Synology.Password }, HostId: h.HostId), EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
        var pipeline = h.Get<WirePipeline>();
        var proxy = (await pipeline.OptionsAsync(h.HostId, "compose:who", null, h.Ct))!.Proxy!;

        pipeline.Start(new WireRequest(h.HostId, "compose:who", "who.lab.example.com", "Who", Gate: false,
            Proxy: new(proxy.HostId, proxy.ConnectionId, "http://192.168.1.10:9000")), EngineHarness.Admin);
        await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct);

        Assert.Equal("http://192.168.1.10:9000", (await AgentTestHost.WithDbAsync(h.App,
            db => WiringStore.GetAsync(db, WiringStore.Key(h.HostId, "compose:who"), h.Ct)))!.Upstream);
    }

    [Fact]
    public void The_upstream_falls_back_to_a_shared_network_and_says_when_only_loopback_is_published()
    {
        var shared = new NetworkAttachment[] { new("proxy", "172.20.0.3", []) };
        var homePort = FakeDocker.Container("homeport", "joshlove007/homeport", networks: shared);
        var loopback = FakeDocker.Container("photos", "nginx", ports: [new("127.0.0.1", 8080, 80, "tcp")], networks: shared);
        var alone = FakeDocker.Container("photos", "nginx", ports: [new("127.0.0.1", 8080, 80, "tcp")]);
        var database = FakeDocker.Container("db", "postgres", ports: [new("0.0.0.0", 5432, 5432, "tcp")]);

        Assert.Equal("http://photos:80", UpstreamPicker.Pick([loopback], [loopback, homePort], HostWiring.None, [], null).Upstream);
        var none = UpstreamPicker.Pick([alone], [alone, homePort], HostWiring.None, ["192.168.1.10"], null);
        Assert.Null(none.Upstream);
        Assert.Contains("127.0.0.1 only", none.Note, StringComparison.Ordinal);
        Assert.Null(UpstreamPicker.Pick([database], [database], HostWiring.None, ["192.168.1.10"], null).Upstream);

        // SSH published, the web app only on the shared network: the web port wins. A database there is no upstream.
        var gitea = FakeDocker.Container("gitea", "gitea/gitea", ports: [new("0.0.0.0", 222, 22, "tcp")], networks: shared,
            exposed: [new(3000, "tcp")]);
        Assert.Equal("http://gitea:3000",
            UpstreamPicker.Pick([gitea], [gitea, homePort], HostWiring.None, ["192.168.1.10"], null).Upstream);
        var db = FakeDocker.Container("nextcloud-db", "postgres", networks: shared, exposed: [new(5432, "tcp")]);
        Assert.Null(UpstreamPicker.Pick([db], [db, homePort], HostWiring.None, [], 80).Upstream);
    }

    internal static async Task<EngineHarness> StartAsync(FakeHomePort homePort, Site? site = null)
    {
        site ??= new Site();
        FakeAzure? azure = null;
        var h = await EngineHarness.StartAsync(services =>
        {
            services.AddHttpClient<HomePortClient>().ConfigurePrimaryHttpMessageHandler(() => homePort);
            services.AddHttpClient<WiringService>().ConfigurePrimaryHttpMessageHandler(() => homePort);
            services.AddHttpClient("wire-verify").ConfigurePrimaryHttpMessageHandler(() => site);
            services.AddSingleton(sp => new StatusProbes
            {
                ResolveAsync = (name, _) => name.EndsWith(".lab.example.com", StringComparison.Ordinal)
                    && azure!.Records.Keys.Any(k => name.StartsWith(k.Split('/')[1] + ".", StringComparison.Ordinal))
                        ? Task.FromResult(new[] { IPAddress.Parse("203.0.113.7") })
                        : Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound)),
                CertificateAsync = (_, _, _) => Task.FromResult<CertificateStatus?>(null),
                IsConnected = sp.GetRequiredService<AgentConnections>().IsConnected,
            });
        });
        azure = h.Azure;

        var secret = Path.GetTempFileName();
        File.WriteAllText(secret, "s3cret");
        var key = Path.GetTempFileName();
        File.WriteAllText(key, h.Arcane.ApiKey);
        foreach (var (name, value) in new[]
        {
            ("RIGGING_DNS_TENANT_ID", "tenant"), ("RIGGING_DNS_SUBSCRIPTION_ID", Guid.NewGuid().ToString()),
            ("RIGGING_DNS_RESOURCE_GROUP", "rg"), ("RIGGING_DNS_ZONE", "lab.example.com"),
            ("RIGGING_DNS_CLIENT_ID", Guid.NewGuid().ToString()), ("RIGGING_DNS_CLIENT_SECRET_FILE", secret),
            ("RIGGING_ARCANE_URL", "http://192.168.1.10:3552"), ("RIGGING_ARCANE_API_KEY_FILE", key),
        })
        {
            h.AgentEnvironment[name] = value;
        }

        h.Docker.Containers = () =>
        [
            FakeDocker.Container("who", "traefik/whoami", "who", Published),
            FakeDocker.Container("arcane", "ghcr.io/getarcaneapp/arcane", "arcane", [new("0.0.0.0", 3552, 3552, "tcp")]),
        ];

        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            await HomePortSettings.SetUrlAsync(db, "https://home.lab.example.com/", "test", null, h.Ct);
            await HomePortSettings.SetTokenAsync(db,
                h.Get<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(), Token, "test", null, h.Ct);
            return true;
        });
        await h.Get<InventoryRefresh>().RefreshNowAsync(h.HostId, h.Ct);
        var pipeline = h.Get<WirePipeline>();
        (pipeline.PollEvery, pipeline.VerifyDelay) = (TimeSpan.FromMilliseconds(20), TimeSpan.FromMilliseconds(20));
        h.Get<AppsService>().PollEvery = TimeSpan.FromMilliseconds(20);
        return h;
    }

    /// <summary>The edge: what every name answers.</summary>
    internal sealed class Site : HttpMessageHandler
    {
        public HttpStatusCode Status { get; set; } = HttpStatusCode.Redirect;

        public Uri? Location { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = new HttpResponseMessage(Status);
            response.Headers.Location = Location;
            return Task.FromResult(response);
        }
    }
}
