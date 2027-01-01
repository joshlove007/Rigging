using Microsoft.EntityFrameworkCore;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;
using Rigging.Contracts;
using Rigging.Web.Settings;
using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;
using static Rigging.Tests.UiPages.StatusHarness;

namespace Rigging.Tests.UiPages;

public sealed class StatusServiceTests
{
    private static readonly InventorySnapshot Nas = Snapshot(
        Edge("proxy"),
        Container("sonarr", "linuxserver/sonarr:latest", project: "media", service: "sonarr",
            ports: [Port("0.0.0.0", 8989, 8989)], networks: [Net("proxy", "sonarr")]),
        Container("radarr", "linuxserver/radarr:latest", project: "media2", service: "radarr",
            ports: [Port("127.0.0.1", 7878, 7878)], networks: [Net("proxy", "radarr")]),
        Container("whoami", "traefik/whoami"));

    private static HttpResponseMessage HomePort(HttpRequestMessage request) => request.RequestUri!.AbsolutePath switch
    {
        "/api/admin/v1/gate/apps" => StatusHarness.Json("""
            { "items": [
              { "id": 1, "host": "sonarr.example.com", "upstream": "http://sonarr:8989", "mode": "admins", "owner": "homeport",
                "enabled": true, "maintenance": false, "whoGetsIn": "Admins only",
                "health": { "status": "up", "statusCode": 200, "served": true } },
              { "id": 2, "host": "radarr.example.com", "upstream": "http://radarr:7878", "mode": "admins", "owner": "rigging",
                "ownerRef": "compose:media2", "enabled": true, "maintenance": false, "whoGetsIn": "Admins only",
                "health": { "status": "unknown", "statusCode": null, "served": false } }
            ] }
            """),
        "/api/admin/v1/tabs" => StatusHarness.Json("""
            { "items": [
              { "id": 5, "name": "Sonarr", "url": "https://tv.example.com/", "localUrl": null, "categoryId": 2, "opens": "this-window",
                "group": 1, "groupMax": 0, "addToAdmin": false, "enabled": true, "default": false, "order": 1,
                "owner": "homeport", "ownerRef": null, "gatedAppId": 1, "docked": false }
            ] }
            """),
        "/api/admin/v1/categories" => StatusHarness.Json("""{ "items": [ { "id": 3, "categoryId": 2, "name": "Media", "image": null, "default": false, "order": 1, "owner": "homeport", "ownerRef": null } ] }"""),
        _ => new HttpResponseMessage(HttpStatusCode.NotFound),
    };

    [Fact]
    public async Task Apps_HomePort_does_not_check_are_asked_over_HTTP_by_their_own_connected_hosts_agent()
    {
        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "nas", Snapshot(
            Container("blog", ports: [Port("0.0.0.0", 8081, 80)]), Container("wiki", ports: [Port("0.0.0.0", 8082, 80)])));
        await harness.AddHostAsync("h2", "a-pi", Snapshot(Container("dash", ports: [Port("0.0.0.0", 8083, 80)])));
        harness.Connected.Add("h1");
        var asked = new List<(string Host, HttpProbeTarget Target)>();
        harness.Http = (hostId, args) =>
        {
            lock (asked)
            {
                asked.AddRange(args.Targets.Select(t => (hostId, t)));
            }

            var blog = args.Targets.Single(t => t.Port == 8081);
            // Besides the one answer that was asked for: one for a target that wasn't, and a status that isn't one.
            return new HttpProbeReport(
            [
                new(blog, HttpProbeOutcome.Answered, 503, 12),
                new(new HttpProbeTarget("id-dash", 8083, "/"), HttpProbeOutcome.Refused),
                new(args.Targets.Single(t => t.Port == 8082), HttpProbeOutcome.Answered, 9999),
            ]);
        };

        var report = await harness.CreateService().RefreshAsync(Ct);

        Assert.All(asked, a => Assert.Equal("h1", a.Host));
        Assert.Equal([8081, 8082], asked.Select(a => a.Target.Port).Order());
        var health = report.Apps.ToDictionary(a => a.Status.AppId, a => a.Status.Health);
        Assert.Equal((HealthVerdict.Unhealthy, 503), (health["container:blog"].Overall, health["container:blog"].Check!.StatusCode));
        Assert.Null(health["container:wiki"].Check);
        Assert.Null(health["container:dash"].Check);
        Assert.Contains("\"check\":{\"port\":8081", JsonSerializer.Serialize(report, RiggingJson.Options), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_check_that_fails_leaves_the_report_as_it_was()
    {
        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "nas", Snapshot(Container("blog", ports: [Port("0.0.0.0", 8081, 80)])));
        harness.Connected.Add("h1");
        harness.Http = (_, _) => throw new InvalidOperationException("older agent");

        var app = Assert.Single((await harness.CreateService().RefreshAsync(Ct)).Apps);

        Assert.Null(app.Status.Health.Check);
        Assert.Equal(HealthVerdict.NoCheck, app.Status.Health.Overall);
    }

    // Quieted for Rigging's check alone: only an answer lists it again, not a round that couldn't ask.
    [Fact]
    public async Task An_app_quieted_for_its_check_stays_quiet_until_it_answers()
    {
        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "nas", Snapshot(Container("blog", ports: [Port("0.0.0.0", 8081, 80)])));
        harness.Connected.Add("h1");
        HttpProbeAnswer Answer(HttpProbeTarget target, int status) => new(target, HttpProbeOutcome.Answered, status, 5);
        harness.Http = (_, args) => new HttpProbeReport([Answer(args.Targets[0], 500)]);
        var service = harness.CreateService();
        async Task<AppStatus> BlogAsync() => Assert.Single((await service.RefreshAsync(Ct)).Apps).Status;
        Assert.Equal(HealthVerdict.Unhealthy, (await BlogAsync()).Health.Overall);
        var health = (await BlogAsync()).Health;
        await harness.WithDbAsync((db, _) => QuietApps.QuietAsync(
            db, "h1", "container:blog", "blog on nas", QuietApps.Noting([], health), "admin", null, Ct));
        async Task<int> QuietedAsync()
        {
            var count = 0;
            await harness.WithDbAsync(async (db, _) => count = (await QuietApps.ListAsync(db, Ct)).Count);
            return count;
        }

        Assert.True((await BlogAsync()).Quiet);
        foreach (var silent in new Func<string, ProbeHttpArgs, HttpProbeReport?>[]
        {
            (_, _) => new HttpProbeReport([]),
            (_, _) => null,
            (_, _) => throw new InvalidOperationException("busy"),
            (_, args) => new HttpProbeReport([new(args.Targets[0], HttpProbeOutcome.Unreachable)]),
        })
        {
            harness.Http = silent;
            Assert.True((await BlogAsync()).Quiet);
        }

        harness.Connected.Clear();
        Assert.True((await BlogAsync()).Quiet);

        // Not asked at all: it publishes nothing in this inventory, as when it falls past the most apps asked of a host.
        harness.Connected.Add("h1");
        Task SetAsync(ContainerInfo container) => harness.WithDbAsync(async (db, _) =>
        {
            var record = await db.Inventories.SingleAsync(Ct);
            record.SnapshotJson = JsonSerializer.Serialize(Snapshot(container), RiggingJson.Options);
            await db.SaveChangesAsync(Ct);
        });
        await SetAsync(Container("blog"));
        Assert.True((await BlogAsync()).Quiet);
        Assert.Equal(1, await QuietedAsync());

        await SetAsync(Container("blog", ports: [Port("0.0.0.0", 8081, 80)]));
        harness.Http = (_, args) => new HttpProbeReport([Answer(args.Targets[0], 200)]);
        Assert.False((await BlogAsync()).Quiet);
        Assert.Equal(0, await QuietedAsync());
    }

    private static CertificateStatus ValidCertificate(string name) =>
        new(name, 443, true, "Test CA", [name], DateTimeOffset.UtcNow.AddDays(61), true, null);

    [Fact]
    public async Task Status_combines_inventories_homeport_dns_and_certificates_from_the_edge_host()
    {
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.AddHostAsync("h2", "a-pi", Snapshot(Container("pihole", "pihole/pihole:latest")));
        await harness.AddHostAsync("h3", "spare");
        await harness.SetWiringAsync("h1", edge: true, container: "homeport", addresses: "192.168.0.10");
        await harness.ConnectHomePortAsync();
        harness.Connected.UnionWith(["h1", "h2"]);
        harness.Dns = (name, _) => Task.FromResult(new[] { IPAddress.Parse("203.0.113.5") });
        harness.Certificate = (name, _) => Task.FromResult<CertificateStatus?>(ValidCertificate(name));

        var report = await harness.CreateService().RefreshAsync(Ct);

        Assert.Equal(3, report.HostCount);
        Assert.Equal(new HomePortState(true, null), report.HomePort);
        Assert.Contains("spare hasn't reported its containers yet.", report.Notes);
        var sonarr = Assert.Single(report.Apps, r => r.Status.AppId == "compose:media");
        Assert.Equal("nas", sonarr.HostName);
        Assert.Equal("sonarr", Assert.Single(sonarr.Containers).Name);
        Assert.Equal(AddressState.Known, sonarr.Status.Address.State);
        Assert.Equal(["sonarr.example.com"], sonarr.Status.Address.Hosts);
        Assert.Equal(DnsState.Resolves, Assert.Single(sonarr.Status.Dns).State);
        Assert.Equal(CertificateState.Valid, Assert.Single(sonarr.Status.Certificates).State);
        Assert.Equal(RouteState.Routed, sonarr.Status.Route.State);
        Assert.Equal("sonarr.example.com: Admins only (managed in HomePort)", sonarr.Status.Route.Text);
        Assert.Equal((HealthVerdict.Healthy, 200), (sonarr.Status.Health.Overall, sonarr.Status.Health.GateStatusCode));
        Assert.Equal(RouteState.NotServed, report.Apps.Single(r => r.Status.AppId == "compose:media2").Status.Route.State);
        Assert.Equal(TabState.Found, sonarr.Status.Tab.State);
        Assert.Equal("Sonarr (Media): seen by Admins and Co-Admins (managed in HomePort)", sonarr.Status.Tab.Text);
        Assert.Contains(sonarr.Status.Exposure, w => w is { Kind: ExposureKind.PublishedPort, BypassesGate: true });
        Assert.Equal(AddressState.None, report.Apps.Single(r => r.Status.AppId == "container:whoami").Status.Address.State);
        Assert.Equal("a-pi", report.Apps.Single(r => r.Status.AppId == "container:pihole").HostName);

        // Certificates are asked from the edge host even though another connected host sorts first.
        Assert.All(harness.CertificatesAsked, c => Assert.Equal("h1", c.HostId));
        Assert.Equal(["radarr.example.com", "sonarr.example.com"], harness.CertificatesAsked.Select(c => c.Name).Order());
        Assert.Equal(["radarr.example.com", "sonarr.example.com"], harness.Resolved.Order());

        Assert.All(harness.HomePortRequests, r => Assert.Equal(HomePortToken, r.Headers.Authorization?.Parameter));
        Assert.DoesNotContain(HomePortToken, JsonSerializer.Serialize(report, RiggingJson.Options), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Dns_says_wrong_ip_only_once_expected_public_addresses_are_set()
    {
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.SetWiringAsync("h1", edge: true, container: "homeport", addresses: "192.168.0.10");
        await harness.ConnectHomePortAsync();
        harness.Dns = (_, _) => Task.FromResult(new[] { IPAddress.Parse("203.0.113.5"), IPAddress.Parse("2001:db8::5") });
        var service = harness.CreateService();

        static DnsCheck SonarrDns(StatusReport report) =>
            Assert.Single(report.Apps.Single(r => r.Status.AppId == "compose:media").Status.Dns);

        Assert.Equal(DnsState.Resolves, SonarrDns(await service.RefreshAsync(Ct)).State);

        await harness.WithDbAsync(async (db, _) =>
        {
            Assert.Null(PublicAddressSettings.TryParse("203.0.113.7, 2001:db8::5", out var expected));
            await PublicAddressSettings.SetAsync(db, expected, "admin test", null, Ct);
        });
        service.MarkStale();
        var wrong = SonarrDns(await service.GetAsync(Ct));

        Assert.Equal(DnsState.WrongIp, wrong.State);
        Assert.Equal("sonarr.example.com resolves to 203.0.113.5, 2001:db8::5, expected 203.0.113.7, 2001:db8::5", wrong.Text);

        await harness.WithDbAsync((db, _) => PublicAddressSettings.SetAsync(db, [], "admin test", null, Ct));
        service.MarkStale();
        Assert.Equal(DnsState.Resolves, SonarrDns(await service.GetAsync(Ct)).State);
    }

    [Fact]
    public async Task Without_homeport_nothing_is_probed_and_addresses_are_unknown()
    {
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        harness.Connected.Add("h1");

        var report = await harness.CreateService().RefreshAsync(Ct);

        Assert.Equal(HomePortState.NotConfigured, report.HomePort);
        Assert.Empty(harness.HomePortRequests);
        Assert.Empty(harness.Resolved);
        Assert.Empty(harness.CertificatesAsked);
        Assert.All(report.Apps, r => Assert.Equal(AddressState.Unknown, r.Status.Address.State));
    }

    [Fact]
    public async Task Slow_or_failing_probes_are_not_checked_and_a_missing_name_does_not_resolve()
    {
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.SetWiringAsync("h1", edge: true, container: null, addresses: "");
        await harness.ConnectHomePortAsync();
        harness.Connected.Add("h1");
        harness.Dns = async (name, ct) =>
        {
            if (name.StartsWith("radarr", StringComparison.Ordinal))
            {
                throw new SocketException((int)SocketError.HostNotFound);
            }

            await Task.Delay(Timeout.Infinite, ct);
            return [];
        };
        harness.Certificate = async (name, ct) =>
        {
            if (name.StartsWith("radarr", StringComparison.Ordinal))
            {
                // Anything an agent call might throw, not only AgentCallException.
                throw new InvalidOperationException("unexpected");
            }

            // Ignores the token: the service's own timeout must still end the wait.
            await Task.Delay(TimeSpan.FromSeconds(5), CancellationToken.None);
            return null;
        };

        var report = await harness.CreateService(TimeSpan.FromMilliseconds(200), TimeSpan.FromMilliseconds(200)).RefreshAsync(Ct);

        var sonarr = report.Apps.Single(r => r.Status.AppId == "compose:media").Status;
        var radarr = report.Apps.Single(r => r.Status.AppId == "compose:media2").Status;
        Assert.Equal(DnsState.NotChecked, Assert.Single(sonarr.Dns).State);
        Assert.Equal(DnsState.DoesNotResolve, Assert.Single(radarr.Dns).State);
        Assert.Equal(CertificateState.NotChecked, Assert.Single(sonarr.Certificates).State);
        Assert.Equal(CertificateState.NotChecked, Assert.Single(radarr.Certificates).State);
    }

    [Fact]
    public async Task Without_a_connected_agent_certificates_are_not_checked_and_the_report_says_why()
    {
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.SetWiringAsync("h1", edge: true, container: null, addresses: "");
        await harness.ConnectHomePortAsync();

        var report = await harness.CreateService().RefreshAsync(Ct);

        Assert.Empty(harness.CertificatesAsked);
        Assert.Contains("No agent is connected, so certificates weren't checked.", report.Notes);
        Assert.All(report.Apps.SelectMany(r => r.Status.Certificates), c => Assert.Equal(CertificateState.NotChecked, c.State));
    }

    [Fact]
    public async Task A_homeport_problem_is_reported_without_the_token()
    {
        await using var harness = await CreateAsync(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized));
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.ConnectHomePortAsync();

        var report = await harness.CreateService().RefreshAsync(Ct);

        Assert.True(report.HomePort.Configured);
        Assert.StartsWith("HomePort didn't accept the token (HTTP 401).", report.HomePort.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain(HomePortToken, JsonSerializer.Serialize(report, RiggingJson.Options), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Malformed_stored_snapshots_are_reported_as_unreadable_without_breaking_other_hosts()
    {
        var valid = JsonSerializer.SerializeToNode(Snapshot(Container("app")), RiggingJson.Options)!;
        var noName = valid.DeepClone();
        noName["containers"]![0]!.AsObject().Remove("name");
        var nullPort = valid.DeepClone();
        nullPort["containers"]![0]!["ports"] = new JsonArray((JsonNode?)null);
        var nullImage = valid.DeepClone();
        nullImage["containers"]![0]!["image"] = null;

        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "no-containers", rawJson: """{ "at": "2026-12-22T08:00:00Z", "containers": null }""");
        await harness.AddHostAsync("h2", "no-name", rawJson: noName.ToJsonString());
        await harness.AddHostAsync("h3", "null-port", rawJson: nullPort.ToJsonString());
        await harness.AddHostAsync("h4", "null-image", rawJson: nullImage.ToJsonString());
        await harness.AddHostAsync("h5", "fine", Nas);

        var report = await harness.CreateService().RefreshAsync(Ct);

        Assert.Equal(5, report.HostCount);
        foreach (var name in new[] { "no-containers", "no-name", "null-port", "null-image" })
        {
            Assert.Contains($"Rigging couldn't read the containers {name} reported last.", report.Notes);
        }

        Assert.All(report.Apps, r => Assert.Equal("fine", r.HostName));
        Assert.Contains(report.Apps, r => r.Status.AppId == "compose:media");
        Assert.True(SnapshotCheck.IsComplete(JsonSerializer.Deserialize<InventorySnapshot>(valid, RiggingJson.Options)));
        Assert.False(SnapshotCheck.IsComplete(JsonSerializer.Deserialize<InventorySnapshot>(noName, RiggingJson.Options)));
    }

    [Fact]
    public async Task A_failing_timer_round_is_logged_and_the_next_one_works()
    {
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.ConnectHomePortAsync();
        var calls = 0;
        harness.ConnectedCheck = _ => ++calls == 2 ? throw new NotImplementedException("boom") : false;
        var time = new Channel.ManualTime();
        var service = harness.CreateService(time: time);
        var asked = await service.GetAsync(Ct);

        time.Advance(StatusService.Interval);
        await service.TickAsync(Ct);
        Assert.Same(asked, service.Latest);

        time.Advance(StatusService.Interval);
        await service.TickAsync(Ct);
        Assert.NotSame(asked, service.Latest);
        Assert.Equal(3, calls);
    }

    [Fact]
    public async Task A_public_network_no_container_is_on_is_a_note_and_one_in_use_is_app_exposure()
    {
        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "nas", new InventorySnapshot(Now,
            [Container("gluetun", networks: [Net("vpn_bridge")])],
            [new NetworkInfo("vpn_bridge", ["172.10.0.0/16"]), new NetworkInfo("runner_bridge", ["172.72.0.0/16"])]));

        var report = await harness.CreateService().RefreshAsync(Ct);

        var note = Assert.Single(report.Notes, n => n.Contains("public internet address space", StringComparison.Ordinal));
        Assert.StartsWith("On nas, Docker network runner_bridge uses 172.72.0.0/16", note, StringComparison.Ordinal);
        Assert.Contains("such as 172.16.0.0/16", note, StringComparison.Ordinal);
        var app = Assert.Single(report.Apps);
        Assert.Contains(app.Status.Exposure, w => w is { Kind: ExposureKind.PublicSubnet, Network: "vpn_bridge", SuggestedSubnet: "172.17.0.0/16" });
    }

    [Fact]
    public async Task Two_containers_with_the_same_name_make_their_host_unreadable_not_every_host()
    {
        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "twins", Snapshot(Container("app"), Container("/app")));
        await harness.AddHostAsync("h2", "fine", Nas);

        var report = await harness.CreateService().RefreshAsync(Ct);

        Assert.Contains("Rigging couldn't read the containers twins reported last.", report.Notes);
        Assert.All(report.Apps, r => Assert.Equal("fine", r.HostName));
        Assert.NotEmpty(report.Apps);
    }

    [Fact]
    public async Task Timer_rounds_keep_reports_someone_just_asked_for_and_stop_when_nobody_looks()
    {
        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "nas", Nas);
        var time = new Channel.ManualTime();
        var service = harness.CreateService(time: time);

        var asked = await service.GetAsync(Ct);
        time.Advance(TimeSpan.FromSeconds(10));
        await service.TickAsync(Ct);
        Assert.Same(asked, service.Latest);

        // An interval on, the round refreshes; it doesn't count as someone looking, so 15 minutes after the last ask
        // the rounds stop even though they ran in between.
        time.Advance(StatusService.Interval);
        await service.TickAsync(Ct);
        var byTimer = service.Latest;
        Assert.NotSame(asked, byTimer);
        time.Advance(TimeSpan.FromMinutes(13));
        await service.TickAsync(Ct);
        var lastByTimer = service.Latest;
        Assert.NotSame(byTimer, lastByTimer);
        time.Advance(TimeSpan.FromMinutes(2));
        await service.TickAsync(Ct);
        Assert.Same(lastByTimer, service.Latest);
    }

    [Fact]
    public async Task Timer_rounds_keep_any_report_younger_than_an_interval_but_their_own()
    {
        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "nas", Nas);
        var time = new Channel.ManualTime();
        var service = harness.CreateService(time: time);

        // Asked 40 seconds ago, past half an interval: still kept, so two computations are never under an interval apart.
        var asked = await service.GetAsync(Ct);
        time.Advance(TimeSpan.FromSeconds(40));
        await service.TickAsync(Ct);
        Assert.Same(asked, service.Latest);

        time.Advance(TimeSpan.FromSeconds(25));
        await service.TickAsync(Ct);
        var byTimer = service.Latest;
        Assert.NotSame(asked, byTimer);

        // The round's own report doesn't hold the next round off, even when the timer fires a little early.
        time.Advance(StatusService.Interval - TimeSpan.FromSeconds(1));
        await service.TickAsync(Ct);
        var nextByTimer = service.Latest;
        Assert.NotSame(byTimer, nextByTimer);

        // A refresh someone asked for in between does.
        time.Advance(TimeSpan.FromSeconds(30));
        var refreshed = await service.RefreshAsync(Ct);
        time.Advance(TimeSpan.FromSeconds(30));
        await service.TickAsync(Ct);
        Assert.Same(refreshed, service.Latest);
    }

    [Fact]
    public async Task A_round_right_after_a_slow_computation_does_not_redo_it()
    {
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.SetWiringAsync("h1", edge: true, container: null, addresses: "");
        await harness.ConnectHomePortAsync();
        var time = new Channel.ManualTime();
        var service = harness.CreateService(time: time);
        await service.GetAsync(Ct);

        // A round starts a computation that takes longer than an interval; the timer then fires the missed tick at once.
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.Dns = async (_, _) =>
        {
            started.TrySetResult();
            await release.Task;
            return [];
        };
        time.Advance(StatusService.Interval);
        var slowRound = service.TickAsync(Ct);
        await started.Task.WaitAsync(Ct);
        time.Advance(StatusService.Interval + TimeSpan.FromSeconds(10));
        release.SetResult();
        await slowRound;
        var slow = service.Latest;

        await service.TickAsync(Ct);
        Assert.Same(slow, service.Latest);

        // Half an interval after it finished, the next round computes again.
        harness.Dns = (_, _) => Task.FromResult(Array.Empty<IPAddress>());
        time.Advance(StatusService.AutomaticGap);
        await service.TickAsync(Ct);
        Assert.NotSame(slow, service.Latest);
    }

    [Fact]
    public async Task A_change_marked_during_a_slow_computation_still_waits_for_the_gap_but_not_for_someone_asking()
    {
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.SetWiringAsync("h1", edge: true, container: null, addresses: "");
        await harness.ConnectHomePortAsync();
        var time = new Channel.ManualTime();
        var service = harness.CreateService(time: time);
        await service.GetAsync(Ct);

        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.Dns = async (_, _) =>
        {
            started.TrySetResult();
            await release.Task;
            return [];
        };
        time.Advance(StatusService.Interval);
        var slowRound = service.TickAsync(Ct);
        await started.Task.WaitAsync(Ct);
        service.MarkStale();
        time.Advance(StatusService.Interval + TimeSpan.FromSeconds(10));
        release.SetResult();
        await slowRound;
        var slow = service.Latest;
        harness.Dns = (_, _) => Task.FromResult(Array.Empty<IPAddress>());

        await service.TickAsync(Ct);
        Assert.Same(slow, service.Latest);

        var asked = await service.GetAsync(Ct);
        Assert.NotSame(slow, asked);
    }

    [Fact]
    public async Task A_round_that_joins_requested_work_keeps_that_report_fresh_for_an_interval()
    {
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.SetWiringAsync("h1", edge: true, container: null, addresses: "");
        await harness.ConnectHomePortAsync();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.Dns = async (_, _) =>
        {
            started.TrySetResult();
            await release.Task;
            return [];
        };
        var time = new Channel.ManualTime();
        var service = harness.CreateService(time: time);

        // Someone asks; a timer round joins that work while it runs.
        var asked = service.RefreshAsync(Ct);
        await started.Task.WaitAsync(Ct);
        var joined = service.TickAsync(Ct);
        time.Advance(TimeSpan.FromSeconds(10));
        release.SetResult();
        var requested = await asked;
        await joined;

        // An interval after the round, the report someone asked for is 50 seconds old: still theirs, still kept.
        harness.Dns = (_, _) => Task.FromResult(Array.Empty<IPAddress>());
        time.Advance(StatusService.Interval - TimeSpan.FromSeconds(10));
        await service.TickAsync(Ct);
        Assert.Same(requested, service.Latest);

        time.Advance(TimeSpan.FromSeconds(11));
        await service.TickAsync(Ct);
        Assert.NotSame(requested, service.Latest);
    }

    [Fact]
    public async Task A_timer_round_shares_the_work_already_running()
    {
        var dnsStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.SetWiringAsync("h1", edge: true, container: null, addresses: "");
        await harness.ConnectHomePortAsync();
        harness.Dns = async (_, _) =>
        {
            dnsStarted.TrySetResult();
            await release.Task;
            return [];
        };
        var service = harness.CreateService();

        var asked = service.RefreshAsync(Ct);
        await dnsStarted.Task.WaitAsync(Ct);
        var tick = service.TickAsync(Ct);
        release.SetResult();
        var report = await asked;
        await tick;

        Assert.Same(report, service.Latest);
        Assert.Equal(3, harness.HomePortRequests.Count); // gate apps, tabs and categories, once
        Assert.Equal(2, harness.Resolved.Count); // sonarr and radarr, once
    }

    [Fact]
    public async Task A_change_during_a_run_gets_the_next_asks_a_later_shared_run()
    {
        var dnsStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var harness = await CreateAsync(HomePort);
        await harness.AddHostAsync("h1", "nas", Nas);
        await harness.SetWiringAsync("h1", edge: true, container: null, addresses: "");
        await harness.ConnectHomePortAsync();
        harness.Dns = async (_, _) =>
        {
            dnsStarted.TrySetResult();
            await release.Task;
            return [];
        };
        var service = harness.CreateService();

        // The run has read the hosts and waits on DNS when the second host is paired.
        var during = service.GetAsync(Ct);
        await dnsStarted.Task.WaitAsync(Ct);
        await harness.AddHostAsync("h2", "pc");
        service.MarkStale();
        var after = service.GetAsync(Ct);
        var alsoAfter = service.RefreshAsync(Ct);
        release.SetResult();

        Assert.Equal(1, (await during).HostCount);
        var report = await after;
        Assert.Equal(2, report.HostCount);
        Assert.Same(report, await alsoAfter);
        Assert.Same(report, await service.GetAsync(Ct));
    }

    [Fact]
    public async Task Reports_are_cached_until_something_changes()
    {
        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "nas", rawJson: "{ not json");
        var service = harness.CreateService();

        var first = await service.GetAsync(Ct);
        var cached = await service.GetAsync(Ct);
        service.MarkStale();
        var afterChange = await service.GetAsync(Ct);
        var refreshed = await service.RefreshAsync(Ct);

        Assert.Same(first, cached);
        Assert.NotSame(first, afterChange);
        Assert.NotSame(afterChange, refreshed);
        Assert.Same(refreshed, service.Latest);
        Assert.Equal(1, first.HostCount);
        Assert.Empty(first.Apps);
        Assert.Contains("Rigging couldn't read the containers nas reported last.", first.Notes);
    }
}
