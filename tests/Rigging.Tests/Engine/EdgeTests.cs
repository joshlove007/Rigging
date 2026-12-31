using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Rigging.Agent.Edge;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Connections;
using Rigging.Web.Drift;
using Rigging.Web.ReverseProxies;
using Rigging.Web.Wiring;

namespace Rigging.Tests.Engine;

public sealed class EdgeTests
{
    private const string NoProjects = """{"success":true,"data":[],"pagination":{"totalItems":0}}""";

    private const string OurProject =
        """{"success":true,"data":[{"id":"p1","name":"rigging-edge","status":"running","serviceCount":1,"runningCount":1}],"pagination":{"totalItems":1}}""";

    private static async Task<EngineHarness> StartAsync(bool synology = false)
    {
        var h = await EngineHarness.StartAsync();
        var key = Path.Combine(Path.GetDirectoryName(h.StateDirectory)!, "arcane-key");
        await File.WriteAllTextAsync(key, h.Arcane.ApiKey, h.Ct);
        h.AgentEnvironment["RIGGING_ARCANE_URL"] = "http://192.168.1.10:3552";
        h.AgentEnvironment["RIGGING_ARCANE_API_KEY_FILE"] = key;
        h.Arcane.Projects = NoProjects;
        FollowArcane(h);
        if (synology)
        {
            await AddDsmAsync(h);
        }

        return h;
    }

    // Containers follow what Arcane was last told to do.
    private static void FollowArcane(EngineHarness h)
    {
        var others = h.Docker.Containers;
        h.Docker.Containers = () =>
        {
            var last = h.Arcane.Requests.LastOrDefault(r => r.Line.StartsWith("DELETE ", StringComparison.Ordinal)
                || r.Line.Contains("/deploy?", StringComparison.Ordinal)).Line;
            return last?.Contains("/deploy?", StringComparison.Ordinal) == true
                ? [.. others(), FakeDocker.Container("rigging-edge-caddy-1", "caddy:2.11.9-alpine", EdgeNames.Project)]
                : others();
        };
    }

    private static async Task<string> AddDsmAsync(EngineHarness h)
    {
        var saved = await h.Get<ConnectionsService>().SaveConnectionAsync(
            new ConnectionDraft(ProviderCatalog.SynologyProxy, "NAS",
                new Dictionary<string, string> { ["url"] = "https://192.168.1.10:5001", ["account"] = "rigging" },
                new Dictionary<string, string> { ["password"] = h.Synology.Password }, HostId: h.HostId),
            EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
        return (await h.Get<ConnectionsService>().ListConnectionsAsync(h.Ct)).Connections
            .Single(c => c.Provider == ProviderCatalog.SynologyProxy).Key[(h.HostId.Length + 1)..];
    }

    private static Task<T> CallAsync<T>(EngineHarness h, string op, object? args = null) =>
        h.Get<AgentConnections>().CallAsync<T>(h.HostId, op, args, TimeSpan.FromSeconds(50), h.Ct);

    private static async Task<EdgeStatus> SetUpAsync(EngineHarness h)
    {
        var started = await CallAsync<EdgeStatus>(h, AgentOps.EdgeDeploy);
        Assert.Null(started.Problem);
        return await SettledAsync(h);
    }

    private static async Task<EdgeStatus> SettledAsync(EngineHarness h)
    {
        while (true)
        {
            var status = await CallAsync<EdgeStatus>(h, AgentOps.EdgeStatus);
            if (status.State is not (EdgeStates.Deploying or EdgeStates.Removing))
            {
                return status;
            }

            await Task.Delay(20, h.Ct);
        }
    }

    // The project part of Arcane's multipart form is one line of JSON.
    private static string Compose(EngineHarness h) => (string)JsonNode.Parse(
        h.Arcane.Requests.Last(r => r.Line.StartsWith("POST ", StringComparison.Ordinal) && r.Line.EndsWith("/projects", StringComparison.Ordinal))
            .Body.Split('\n').Single(line => line.StartsWith("{\"name\":", StringComparison.Ordinal)))!["composeContent"]!;

    private static Task<ProxyChange> SaveAsync(EngineHarness h, string name, string host, int port, bool? front = null, string scheme = "http") =>
        CallAsync<ProxyChange>(h, AgentOps.ProxySave,
            new ProxySaveArgs(EdgeNames.ConnectionId, name, scheme, host, port, "App", Front: front));

    [Fact]
    public async Task Nothing_is_made_until_an_admin_sets_it_up()
    {
        await using var h = await StartAsync();

        var status = await CallAsync<EdgeStatus>(h, AgentOps.EdgeStatus);
        var rules = await CallAsync<ProxyRuleList>(h, AgentOps.ProxyRules);
        var save = await SaveAsync(h, "photos.example.com", "192.168.1.10", 2283);
        await h.Edge.CheckAsync(h.Ct);

        Assert.Equal(EdgeStates.None, status.State);
        Assert.Null(status.Problem);
        Assert.Equal((443, 80, null), (status.HttpsPort, status.HttpPort, status.BackPort));
        Assert.Empty(rules.Rules);
        Assert.False(save.Ok);
        Assert.False(Directory.Exists(Path.Combine(h.StateDirectory, EdgeOperations.Folder)));
        Assert.DoesNotContain(h.Arcane.Requests, r => !r.Line.StartsWith("GET ", StringComparison.Ordinal));
        Assert.Empty(h.Caddy.Orders);
    }

    [Fact]
    public async Task Setting_it_up_deploys_a_locked_down_Caddy_with_no_port_for_its_admin_API()
    {
        await using var h = await StartAsync();

        var status = await SetUpAsync(h);

        Assert.Equal(EdgeStates.Running, status.State);
        var compose = Compose(h);
        Assert.Contains($"\"{EdgeConfig.Image}\"", compose, StringComparison.Ordinal);
        Assert.Contains("\"443:8443\"", compose, StringComparison.Ordinal);
        Assert.Contains("\"80:8080\"", compose, StringComparison.Ordinal);
        Assert.Contains("\"ALL\"", compose, StringComparison.Ordinal);
        Assert.Contains("\"no-new-privileges:true\"", compose, StringComparison.Ordinal);
        Assert.DoesNotContain("2019", compose, StringComparison.Ordinal);
        Assert.DoesNotContain("docker.sock", compose, StringComparison.Ordinal);
        var config = JsonNode.Parse(await File.ReadAllTextAsync(Path.Combine(h.StateDirectory, "edge", "config", "caddy.json"), h.Ct))!;
        Assert.Equal("unix//run/rigging-edge/admin.sock", (string?)config["admin"]!["listen"]);
        Assert.True((bool)config["apps"]!["http"]!["servers"]!["https"]!["automatic_https"]!["disable"]!);
        var connection = Assert.Single((await CallAsync<AgentConnectionList>(h, AgentOps.ConnectionsList)).Connections,
            c => c.Provider == ProviderCatalog.CaddyEdge);
        Assert.True((await CallAsync<ConnectionReply>(h, AgentOps.ConnectionsTest,
            new ConnectionArgs(connection.Id, connection.Provider, connection.Name, new Dictionary<string, string>()))).Ok);
    }

    [Fact]
    public async Task Where_443_is_taken_it_listens_on_8443_and_says_why()
    {
        await using var h = await StartAsync();
        h.Caddy.Listening.UnionWith([80, 443]);

        var before = await CallAsync<EdgeStatus>(h, AgentOps.EdgeStatus);
        var status = await SetUpAsync(h);

        Assert.Equal((8443, null, 8480), (before.HttpsPort, before.HttpPort, before.BackPort));
        Assert.Contains("8443", before.PortNote, StringComparison.Ordinal);
        Assert.Equal(EdgeStates.Running, status.State);
        var compose = Compose(h);
        Assert.Contains("\"8443:8443\"", compose, StringComparison.Ordinal);
        Assert.Contains("\"127.0.0.1:8480:8081\"", compose, StringComparison.Ordinal);
        Assert.DoesNotContain("\"80:", compose, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Where_443_and_8443_are_both_taken_it_says_what_holds_them()
    {
        await using var h = await StartAsync();
        h.Caddy.Listening.UnionWith([80, 443, 8443]);

        var status = await CallAsync<EdgeStatus>(h, AgentOps.EdgeStatus);

        Assert.StartsWith("Ports 443 and 8443 are both in use", status.Problem, StringComparison.Ordinal);
        Assert.Contains("Port 443 is held by", status.Problem, StringComparison.Ordinal);
        Assert.Contains("Web Station", status.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Drift_says_when_DSM_s_rule_to_Caddy_is_removed_and_puts_it_back()
    {
        await using var h = await StartAsync(synology: true);
        h.Caddy.Listening.UnionWith([80, 443]);
        await SetUpAsync(h);
        var made = await h.Get<RoutesService>().SaveRuleAsync(h.HostId,
            new(EdgeNames.ConnectionId, "photos.example.com", "http", "localhost", 2283, "Photos", Front: true),
            EngineHarness.Admin, h.Ct);
        Assert.True(made.Ok, made.Message);
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            await WiringStore.SaveAsync(db, WiringStore.Key(h.HostId, "compose:photos"),
                new WiringRecord("Photos", "photos.example.com", "rigging-photos", new PlanRef("p"),
                    Proxy: new(h.HostId, made.ConnectionId, made.Id), Done: true),
                isNew: true, "sam", null, "wiring.wire", h.Ct);
            return true;
        });
        var watcher = h.Get<DriftWatcher>();
        await watcher.CheckAsync(h.Ct);
        Assert.Empty(await watcher.ListAsync(h.Ct));

        h.Synology.Rules.Clear();
        await watcher.CheckAsync(h.Ct);

        var found = Assert.Single(await watcher.ListAsync(h.Ct));
        Assert.Equal("DSM's rule that sends photos.example.com to Caddy is gone", found.Title);
        Assert.True(found.CanPutBack);
        var (ok, message) = await watcher.PutBackAsync(found.Key, EngineHarness.Admin, h.Ct);
        Assert.True(ok, message);
        Assert.Single(h.Synology.Rules);
        Assert.Empty(await watcher.ListAsync(h.Ct));
    }

    [Fact]
    public async Task A_route_gets_its_own_certificate_and_its_key_stays_on_the_host()
    {
        await using var h = await StartAsync();
        await SetUpAsync(h);

        var made = await SaveAsync(h, "Photos.Example.com", "localhost", 2283);
        var rules = await CallAsync<ProxyRuleList>(h, AgentOps.ProxyRules);

        Assert.True(made.Ok && made.Created, made.Message);
        Assert.Contains("certificate is in place", made.Message, StringComparison.Ordinal);
        Assert.Equal(["photos.example.com"], Assert.Single(h.Caddy.Orders).Names);
        var rule = Assert.Single(rules.Rules);
        Assert.Equal((EdgeNames.ConnectionId, "photos.example.com", 443, "localhost", 2283, true),
            (rule.ConnectionId, rule.SourceHost, rule.SourcePort, rule.DestinationHost, rule.DestinationPort, rule.Owned));
        var config = h.Caddy.Loads.Last();
        var handler = config["apps"]!["http"]!["servers"]!["https"]!["routes"]![0]!["handle"]![0]!;
        Assert.Equal("host.docker.internal:2283", (string?)handler["upstreams"]![0]!["dial"]);
        Assert.Equal("Remote-*", (string?)handler["headers"]!["request"]!["delete"]![0]);
        var files = config["apps"]!["tls"]!["certificates"]!["load_files"]!.AsArray();
        var keyFile = Path.GetFileName((string)Assert.Single(files)!["key"]!);
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----",
            await File.ReadAllTextAsync(Path.Combine(h.StateDirectory, "edge", "certs", keyFile), h.Ct), StringComparison.Ordinal);
        Assert.DoesNotContain("PRIVATE KEY", h.AgentLog.ToString(), StringComparison.Ordinal);

        var removed = await CallAsync<ProxyChange>(h, AgentOps.ProxyDelete, new ProxyDeleteArgs(EdgeNames.ConnectionId, made.Id!));
        Assert.True(removed.Ok, removed.Message);
        Assert.Empty((await CallAsync<ProxyRuleList>(h, AgentOps.ProxyRules)).Rules);
        Assert.Empty(Directory.GetFiles(Path.Combine(h.StateDirectory, "edge", "certs")));
    }

    [Theory]
    [InlineData("*.example.com", "192.168.1.10", 80)]
    [InlineData("photos", "192.168.1.10", 80)]
    [InlineData("{env.HOME}.example.com", "192.168.1.10", 80)]
    [InlineData("photos.example.com", "unix//run/rigging-edge/admin.sock", 80)]
    [InlineData("photos.example.com", "{env.HOME}", 80)]
    [InlineData("photos.example.com", "localhost", 443)]
    [InlineData("photos.example.com", "photos.example.com", 443)]
    [InlineData("photos.example.com", "2001:db8::1%{http.request.header.x-t}", 80)]
    [InlineData("photos.example.com", "fe80::1%a b", 80)]
    public async Task Names_and_destinations_Caddy_would_read_as_something_else_are_refused(string name, string host, int port)
    {
        await using var h = await StartAsync();
        await SetUpAsync(h);

        var made = await SaveAsync(h, name, host, port);

        Assert.False(made.Ok, made.Message);
        Assert.Empty(h.Caddy.Orders);
        Assert.Empty((await CallAsync<ProxyRuleList>(h, AgentOps.ProxyRules)).Rules);
    }

    [Fact]
    public async Task A_route_Caddy_refuses_is_not_kept()
    {
        await using var h = await StartAsync();
        await SetUpAsync(h);
        h.Caddy.Refuses = "no";

        var made = await SaveAsync(h, "photos.example.com", "192.168.1.10", 2283);

        Assert.False(made.Ok);
        Assert.Contains("kept what it had", made.Message, StringComparison.Ordinal);
        Assert.Empty((await CallAsync<ProxyRuleList>(h, AgentOps.ProxyRules)).Rules);
    }

    [Fact]
    public async Task A_certificate_that_does_not_come_is_said_and_asked_for_again_later()
    {
        await using var h = await StartAsync();
        await SetUpAsync(h);
        h.Caddy.NoCertificate = "DNS said no.";

        var made = await SaveAsync(h, "photos.example.com", "192.168.1.10", 2283);
        var rules = await CallAsync<ProxyRuleList>(h, AgentOps.ProxyRules);
        var status = await CallAsync<EdgeStatus>(h, AgentOps.EdgeStatus);

        Assert.True(made.Ok, made.Message);
        Assert.Contains("DNS said no.", made.Message, StringComparison.Ordinal);
        // Not a proxy that couldn't be read: the name's row carries it.
        Assert.Empty(rules.Problems);
        Assert.Contains("DNS said no.", Assert.Single(status.Routes).CertificateProblem, StringComparison.Ordinal);
        Assert.Null(status.Routes[0].CertificateNotAfter);

        h.Caddy.NoCertificate = null;
        await h.Edge.CheckAsync(h.Ct);

        status = await CallAsync<EdgeStatus>(h, AgentOps.EdgeStatus);
        Assert.NotNull(Assert.Single(status.Routes).CertificateNotAfter);
        Assert.Null(status.Routes[0].CertificateProblem);
    }

    [Fact]
    public async Task A_certificate_close_to_its_end_is_renewed()
    {
        await using var h = await StartAsync();
        await SetUpAsync(h);
        h.Caddy.Life = TimeSpan.FromMinutes(1);
        await SaveAsync(h, "photos.example.com", "192.168.1.10", 2283);
        var files = Path.Combine(h.StateDirectory, "edge", "certs");
        var first = Directory.GetFiles(files).Order().ToList();

        h.Caddy.Life = TimeSpan.FromDays(90);
        await h.Edge.CheckAsync(h.Ct);
        await h.Edge.CheckAsync(h.Ct);

        Assert.Equal(2, h.Caddy.Orders.Count);
        var now = Directory.GetFiles(files).Order().ToList();
        Assert.Equal(2, now.Count);
        Assert.Empty(now.Intersect(first));
    }

    [Fact]
    public async Task A_name_can_also_be_sent_by_DSM_and_only_Riggings_rule_is_removed()
    {
        await using var h = await StartAsync(synology: true);
        h.Synology.Add("hand.example.com", 5000);
        h.Caddy.Listening.UnionWith([80, 443]);
        var status = await SetUpAsync(h);

        var made = await SaveAsync(h, "photos.example.com", "192.168.1.10", 2283, front: true);
        var hand = await SaveAsync(h, "hand.example.com", "192.168.1.10", 2284, front: true);

        Assert.True(status.CanFront);
        Assert.Contains("DSM sends https://photos.example.com", made.Message, StringComparison.Ordinal);
        Assert.False(hand.Ok);
        Assert.Contains("DSM rule wasn't made", hand.Message, StringComparison.Ordinal);
        Assert.Equal(2, h.Synology.Rules.Count);
        var front = h.Caddy.Loads.Last()["apps"]!["http"]!["servers"]!["front"]!;
        Assert.Equal(":8081", (string?)front["listen"]![0]);
        Assert.Null(front["tls_connection_policies"]);

        var removed = await CallAsync<ProxyChange>(h, AgentOps.ProxyDelete, new ProxyDeleteArgs(EdgeNames.ConnectionId, made.Id!));

        Assert.True(removed.Ok, removed.Message);
        Assert.Equal("made by hand", (string?)Assert.Single(h.Synology.Rules.Values)["description"]);
    }

    [Fact]
    public async Task While_DSM_cannot_remove_its_rule_nothing_is_removed_and_it_says_why()
    {
        await using var h = await StartAsync(synology: true);
        h.Caddy.Listening.UnionWith([80, 443]);
        await SetUpAsync(h);
        var made = await SaveAsync(h, "photos.example.com", "192.168.1.10", 2283, front: true);
        h.Arcane.Projects = OurProject;
        var password = h.Synology.Password;
        h.Synology.Password = "changed";

        var deleted = await CallAsync<ProxyChange>(h, AgentOps.ProxyDelete, new ProxyDeleteArgs(EdgeNames.ConnectionId, made.Id!));
        var off = await SaveAsync(h, "photos.example.com", "192.168.1.10", 2283, front: false);
        await CallAsync<EdgeStatus>(h, AgentOps.EdgeRemove);
        var status = await SettledAsync(h);

        Assert.False(deleted.Ok);
        Assert.Contains("Nothing was removed", deleted.Message, StringComparison.Ordinal);
        Assert.False(off.Ok);
        Assert.Contains("DSM may still send", off.Message, StringComparison.Ordinal);
        Assert.Equal(EdgeStates.Running, status.State);
        Assert.Contains("Caddy is still here", status.Problem, StringComparison.Ordinal);
        Assert.True(Assert.Single(status.Routes).Front);
        Assert.Single(h.Synology.Rules);
        Assert.DoesNotContain(h.Arcane.Requests, r => r.Line.StartsWith("DELETE ", StringComparison.Ordinal));

        h.Synology.Password = password;
        await CallAsync<EdgeStatus>(h, AgentOps.EdgeRemove);
        status = await SettledAsync(h);

        Assert.Equal(EdgeStates.None, status.State);
        Assert.Empty(h.Synology.Rules);
    }

    [Fact]
    public async Task The_control_plane_sets_it_up_lists_it_as_a_proxy_and_audits_that()
    {
        await using var h = await StartAsync(synology: true);
        h.Caddy.Listening.UnionWith([80, 443]);
        var routes = h.Get<RoutesService>();
        Assert.Equal(EdgeStates.None, Assert.Single(await routes.ListEdgesAsync(h.Ct)).Status.State);

        // Setting it up opens a way into the host, so it takes a confirm first.
        var refused = await routes.DeployEdgeAsync(h.HostId, EngineHarness.Admin, null, h.Ct);
        Assert.Contains("Confirm it's you", refused.Message, StringComparison.Ordinal);
        Assert.Equal(EdgeStates.None, Assert.Single(await routes.ListEdgesAsync(h.Ct)).Status.State);

        var session = await Recovery.StepUpSession.StartAsync(h);
        var started = await routes.DeployEdgeAsync(h.HostId, EngineHarness.Admin, session, h.Ct);
        Assert.Null(started.Problem);
        await SettledAsync(h);
        var made = await routes.SaveRuleAsync(h.HostId,
            new(EdgeNames.ConnectionId, "photos.example.com", "http", "localhost", 2283, "Photos", Front: true),
            EngineHarness.Admin, h.Ct);

        Assert.True(made.Ok, made.Message);
        var rules = (await routes.ListRulesAsync(h.Ct)).Rules;
        Assert.Equal([(EdgeNames.ConnectionId, 8443, 2283), ("dsm", 443, 8480)],
            rules.Select(r => (r.Rule.ConnectionId == EdgeNames.ConnectionId ? EdgeNames.ConnectionId : "dsm",
                r.Rule.SourcePort, r.Rule.DestinationPort)).OrderByDescending(r => r.SourcePort));
        var connections = h.Get<ConnectionsService>();
        var caddy = Assert.Single((await connections.ListConnectionsAsync(h.Ct)).Connections,
            c => c.Provider == ProviderCatalog.CaddyEdge);
        Assert.True(caddy is { Configured: true, Derived: true });
        var check = await connections.CheckAsync(caddy, h.Ct);
        Assert.True(check.Ok, check.Message);
        var actions = await AgentTestHost.WithDbAsync(h.App, db => db.Audit.Select(a => a.Action).ToListAsync(h.Ct));
        Assert.Contains("proxy.caddy.deploy", actions);
    }

    [Fact]
    public async Task A_name_no_certificate_comes_for_does_not_stop_drift_checks_of_DSM_rules()
    {
        await using var h = await StartAsync();
        var dsm = await AddDsmAsync(h);
        h.Caddy.Listening.UnionWith([80, 443]);
        await SetUpAsync(h);
        var made = await h.Get<RoutesService>().SaveRuleAsync(h.HostId,
            new(dsm, "who.example.com", "http", "localhost", 8123, "Who"), EngineHarness.Admin, h.Ct);
        Assert.True(made.Ok, made.Message);
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            await WiringStore.SaveAsync(db, WiringStore.Key(h.HostId, "compose:who"),
                new WiringRecord("Who", "who.example.com", "rigging-who", new PlanRef("p"), Proxy: new(h.HostId, made.ConnectionId, made.Id)),
                isNew: true, "test", null, "wiring.wire", h.Ct);
            return true;
        });
        h.Caddy.NoCertificate = "DNS said no.";
        await SaveAsync(h, "photos.example.com", "192.168.1.10", 2283);
        var watcher = h.Get<DriftWatcher>();
        await watcher.CheckAsync(h.Ct);

        h.Synology.Rules.Clear();
        await watcher.CheckAsync(h.Ct);

        Assert.Contains("who.example.com is gone", Assert.Single(await watcher.ListAsync(h.Ct)).Title, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Rig_fails_the_proxy_step_when_nothing_on_443_sends_the_name_to_Caddy(bool dsmRefuses)
    {
        const string Name = "who.lab.example.com";
        await using var h = await WirePipelineTests.StartAsync(new FakeHomePort { DirectAllowed = true });
        h.Arcane.Projects = NoProjects;
        FollowArcane(h);
        h.Caddy.Listening.UnionWith([80, 443]);
        if (dsmRefuses)
        {
            await AddDsmAsync(h);
            h.Synology.Add(Name, 9000);
        }

        await SetUpAsync(h);
        var pipeline = h.Get<WirePipeline>();
        var offered = (await pipeline.OptionsAsync(h.HostId, "compose:who", null, h.Ct))!.Proxies;
        // Without DSM nothing could bring https://name to it, so it isn't offered.
        Assert.Equal(dsmRefuses, offered.Any(p => p.ConnectionId == EdgeNames.ConnectionId));

        pipeline.Start(new WireRequest(h.HostId, "compose:who", Name, "Who", Proxy: new(h.HostId, EdgeNames.ConnectionId, "http://192.168.1.10:8123")),
            EngineHarness.Admin);
        var run = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;

        Assert.False(run.Succeeded);
        Assert.Equal(StepState.Failed, run.Step(WireSteps.Proxy).State);
        Assert.Contains($"https://{Name} itself doesn't reach it", run.Step(WireSteps.Proxy).Message, StringComparison.Ordinal);
        Assert.Contains(dsmRefuses ? "DSM rule wasn't made" : "no DSM connection", run.Step(WireSteps.Proxy).Message, StringComparison.Ordinal);
        Assert.Equal(StepState.Skipped, run.Step(WireSteps.Verify).State);

        pipeline.Unwire(h.HostId, "compose:who", EngineHarness.Admin);
        var unwired = (await pipeline.WaitAsync(h.HostId, "compose:who", h.Ct))!;
        Assert.True(unwired.Succeeded, string.Join("; ", unwired.Steps));
        Assert.Empty((await CallAsync<EdgeStatus>(h, AgentOps.EdgeStatus)).Routes);
    }

    [Fact]
    public async Task Removing_it_takes_only_the_project_the_agent_made()
    {
        await using var h = await StartAsync();
        await SetUpAsync(h);
        await SaveAsync(h, "photos.example.com", "192.168.1.10", 2283);
        h.Arcane.Projects = OurProject;

        await CallAsync<EdgeStatus>(h, AgentOps.EdgeRemove);
        var status = await SettledAsync(h);

        Assert.Equal(EdgeStates.None, status.State);
        Assert.Single(h.Arcane.Requests, r => r.Line.StartsWith("DELETE ", StringComparison.Ordinal));
        Assert.False(Directory.Exists(Path.Combine(h.StateDirectory, "edge")));
    }

    [Fact]
    public async Task A_project_of_that_name_someone_else_made_is_left_alone()
    {
        await using var h = await StartAsync();
        h.Arcane.Projects = OurProject.Replace("\"p1\"", "\"theirs\"", StringComparison.Ordinal);

        await CallAsync<EdgeStatus>(h, AgentOps.EdgeDeploy);
        var status = await SettledAsync(h);

        Assert.Equal(EdgeStates.Failed, status.State);
        Assert.Contains("didn't make", status.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(h.Arcane.Requests, r => !r.Line.StartsWith("GET ", StringComparison.Ordinal));
    }
}
