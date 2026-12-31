using System.Net;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using Rigging.Web.Status.Catalog;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.Status;

public sealed class StatusColumnsTests
{
    [Theory]
    [InlineData("0.0.0.0", "sonarr is published on 0.0.0.0:8989")]
    [InlineData("::", "sonarr is published on [::]:8989")]
    [InlineData("192.168.0.10", "sonarr is published on 192.168.0.10:8989")]
    public void Ports_bound_to_a_non_loopback_address_are_exposure(string hostIp, string text)
    {
        var warning = Assert.Single(StatusColumns.Exposure(Container("sonarr", ports: [Port(hostIp, 8989, 8989)]), hasRoute: false));

        Assert.Equal(ExposureKind.PublishedPort, warning.Kind);
        Assert.Equal(text, warning.Text);
        Assert.False(warning.BypassesGate);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public void Loopback_ports_are_not_exposure(string hostIp) =>
        Assert.Empty(StatusColumns.Exposure(Container("sonarr", ports: [Port(hostIp, 8989, 8989)]), hasRoute: true));

    [Fact]
    public void With_a_gate_route_a_published_port_bypasses_the_gate()
    {
        var warning = Assert.Single(StatusColumns.Exposure(Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989, "udp")]), hasRoute: true));

        Assert.True(warning.BypassesGate);
        Assert.Equal("sonarr is reachable on 0.0.0.0:8989/udp, bypassing the gate", warning.Text);
    }

    [Fact]
    public void The_default_bridge_and_risk_flags_are_exposure()
    {
        var risky = Container("box", networks: [Net("bridge")], risk: new RiskFlags(true, true, true, true, true, ["NET_ADMIN", "SYS_ADMIN"]));

        var kinds = StatusColumns.Exposure(risky, hasRoute: false).ToList();

        Assert.Equal(
            [ExposureKind.DefaultBridge, ExposureKind.Privileged, ExposureKind.HostNetwork, ExposureKind.HostPid, ExposureKind.DockerSocket, ExposureKind.Devices, ExposureKind.CapAdd],
            kinds.Select(k => k.Kind));
        Assert.Equal("box adds capabilities: NET_ADMIN, SYS_ADMIN", kinds[^1].Text);
    }

    [Theory]
    [InlineData(61.5, true, true, CertificateState.Valid, 61)]
    [InlineData(13.9, true, true, CertificateState.Expiring, 13)]
    [InlineData(-1, true, true, CertificateState.Invalid, -1)]
    [InlineData(90, false, true, CertificateState.Invalid, 90)]
    [InlineData(90, true, false, CertificateState.Unreachable, null)]
    public void Certificate_states(double daysLeft, bool chainValid, bool reachable, CertificateState state, int? days)
    {
        var cert = new CertificateStatus("photos.example.com", 443, reachable, "R11", ["photos.example.com"], Now.AddDays(daysLeft), chainValid, null);

        var check = StatusColumns.Certificate("photos.example.com", cert, Now);

        Assert.Equal(state, check.State);
        Assert.Equal(days, check.DaysLeft);
    }

    [Theory]
    // A 6-day certificate (160 hours) is expiring from 40 hours left, a quarter of its life.
    [InlineData(160.0, 72.0, CertificateState.Valid)]
    [InlineData(160.0, 41.0, CertificateState.Valid)]
    [InlineData(160.0, 40.0, CertificateState.Expiring)]
    // A 90-day one from 14 days, as before.
    [InlineData(2160.0, 337.0, CertificateState.Valid)]
    [InlineData(2160.0, 335.0, CertificateState.Expiring)]
    public void A_certificate_s_life_sets_when_it_s_expiring(double lifeHours, double hoursLeft, CertificateState state)
    {
        var notAfter = Now.AddHours(hoursLeft);
        var cert = new CertificateStatus("photos.example.com", 443, true, "R11", ["photos.example.com"], notAfter, true, null,
            notAfter.AddHours(-lifeHours));

        Assert.Equal(state, StatusColumns.Certificate("photos.example.com", cert, Now).State);
    }

    [Theory]
    [InlineData(5.5, "The certificate for photos.example.com expires in 6 hours")]
    [InlineData(0.5, "The certificate for photos.example.com expires within the hour")]
    [InlineData(30.0, "The certificate for photos.example.com expires in 1 day")]
    public void On_its_last_day_a_certificate_counts_hours(double hoursLeft, string text)
    {
        var notAfter = Now.AddHours(hoursLeft);
        var cert = new CertificateStatus("photos.example.com", 443, true, "R11", ["photos.example.com"], notAfter, true, null,
            notAfter.AddHours(-160));

        var check = StatusColumns.Certificate("photos.example.com", cert, Now);
        Assert.Equal(CertificateState.Expiring, check.State);
        Assert.Equal(text, check.Text);
    }

    [Fact]
    public void Without_a_start_date_a_certificate_is_expiring_under_14_days()
    {
        // An older agent doesn't send NotBefore: the 6-day certificate with 72 hours left is "expiring", as before.
        var cert = new CertificateStatus("photos.example.com", 443, true, "R11", ["photos.example.com"], Now.AddHours(72), true, null);

        Assert.Equal(CertificateState.Expiring, StatusColumns.Certificate("photos.example.com", cert, Now).State);
    }

    [Theory]
    [InlineData("*.example.com", "photos.example.com", true)]
    [InlineData("*.example.com", "a.b.example.com", false)]
    [InlineData("*.example.com", "example.com", false)]
    [InlineData("Photos.Example.com", "photos.example.com", true)]
    [InlineData("other.example.com", "photos.example.com", false)]
    public void Certificate_names_cover_a_host(string name, string host, bool covers) =>
        Assert.Equal(covers, StatusColumns.NameCovers(name, host));

    [Fact]
    public void A_certificate_for_other_names_is_a_mismatch_and_a_missing_one_is_not_checked()
    {
        var cert = new CertificateStatus("photos.example.com", 443, true, "R11", ["*.other.com"], Now.AddDays(30), false, "name mismatch");

        Assert.Equal(CertificateState.NameMismatch, StatusColumns.Certificate("photos.example.com", cert, Now).State);
        Assert.Equal(CertificateState.NotChecked, StatusColumns.Certificate("photos.example.com", null, Now).State);
    }

    [Fact]
    public void Dns_states()
    {
        IPAddress[] expected = [IPAddress.Parse("203.0.113.7")];

        Assert.Equal(DnsState.NotChecked, StatusColumns.Dns("a.example.com", null, expected).State);
        Assert.Equal(DnsState.DoesNotResolve, StatusColumns.Dns("a.example.com", [], expected).State);
        Assert.Equal(DnsState.Resolves, StatusColumns.Dns("a.example.com", [IPAddress.Parse("203.0.113.7"), IPAddress.Parse("2001:db8::1")], expected).State);
        Assert.Equal(DnsState.Resolves, StatusColumns.Dns("a.example.com", [IPAddress.Parse("198.51.100.1")], []).State);
        var wrong = StatusColumns.Dns("a.example.com", [IPAddress.Parse("198.51.100.1")], expected);
        Assert.Equal(DnsState.WrongIp, wrong.State);
        Assert.Equal("a.example.com resolves to 198.51.100.1, expected 203.0.113.7", wrong.Text);
    }

    [Fact]
    public void Health_from_containers_and_gate()
    {
        GateApp[] down = [Gate("a.example.com", "a:1", health: GateHealth.Unhealthy)];

        Assert.Equal(ContainerHealth.AllHealthy, StatusColumns.Health([Container("a", health: HealthState.Healthy), Container("b")], []).Containers);
        Assert.Equal(ContainerHealth.SomeUnhealthy, StatusColumns.Health([Container("a", health: HealthState.Healthy), Container("b", health: HealthState.Unhealthy)], []).Containers);
        Assert.Equal(ContainerHealth.Starting, StatusColumns.Health([Container("a", health: HealthState.Starting)], []).Containers);
        Assert.Equal(ContainerHealth.NotRunning, StatusColumns.Health([Container("a", state: ContainerState.Exited)], []).Containers);

        var noCheck = StatusColumns.Health([Container("a"), Container("b")], down);
        Assert.Equal(ContainerHealth.NoCheck, noCheck.Containers);
        Assert.Equal(GateHealth.Unhealthy, noCheck.Gate);
        Assert.Equal(HealthVerdict.Unhealthy, noCheck.Overall);
        Assert.Equal("No health check (2 of 2 running); gate: can't reach the app", noCheck.Text);
        Assert.Null(StatusColumns.Health([Container("a")], []).Gate);
    }

    // Docker keeps a stopped container's last health status. It's stale: a container that isn't running is never
    // "unhealthy" (or "healthy"), and the gate failing to reach it doesn't make it so either.
    [Theory]
    [InlineData(ContainerState.Exited, HealthState.Unhealthy)] // Exited (137) after failing its check
    [InlineData(ContainerState.Exited, HealthState.None)] // Exited (0), no check
    [InlineData(ContainerState.Exited, HealthState.Healthy)]
    [InlineData(ContainerState.Created, HealthState.None)]
    [InlineData(ContainerState.Restarting, HealthState.Unhealthy)]
    [InlineData(ContainerState.Paused, HealthState.Healthy)]
    [InlineData(ContainerState.Dead, HealthState.Starting)]
    public void A_container_that_is_not_running_is_not_running_whatever_its_last_health(ContainerState state, HealthState lastHealth)
    {
        GateApp[] down = [Gate("a.example.com", "a:1", health: GateHealth.Unhealthy)];

        foreach (var routes in new[] { Array.Empty<GateApp>(), down })
        {
            var health = StatusColumns.Health([Container("a", state: state, health: lastHealth)], routes);

            Assert.Equal(ContainerHealth.NotRunning, health.Containers);
            Assert.Equal(HealthVerdict.NotRunning, health.Overall);
            Assert.StartsWith("Not running (0 of 1 running)", health.Text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void An_app_with_some_containers_stopped_is_partly_running_and_only_running_checks_are_named()
    {
        var health = StatusColumns.Health(
            [
                Container("db", health: HealthState.Unhealthy),
                Container("web", state: ContainerState.Exited, health: HealthState.Unhealthy),
                Container("worker", health: HealthState.Healthy),
            ],
            []);
        var quiet = StatusColumns.Health([Container("web"), Container("init", state: ContainerState.Exited)], []);

        Assert.Equal((ContainerHealth.PartlyRunning, HealthVerdict.PartlyRunning), (health.Containers, health.Overall));
        Assert.Equal("Partly running (2 of 3 running); db is unhealthy", health.Text);
        Assert.Equal((ContainerHealth.PartlyRunning, HealthVerdict.PartlyRunning), (quiet.Containers, quiet.Overall));
        Assert.Equal("Partly running (1 of 2 running)", quiet.Text);
    }

    [Theory]
    [InlineData(HealthState.None, GateHealth.Healthy, 200, HealthVerdict.Healthy, "No health check (1 of 1 running); gate: up (HTTP 200)")]
    [InlineData(HealthState.None, GateHealth.Healthy, 401, HealthVerdict.Healthy, "No health check (1 of 1 running); gate: up (HTTP 401)")]
    [InlineData(HealthState.None, GateHealth.Unknown, null, HealthVerdict.Unknown, "No health check (1 of 1 running); gate: unknown")]
    [InlineData(HealthState.Healthy, GateHealth.Unknown, null, HealthVerdict.Healthy, "Healthy (1 of 1 running); gate: unknown")]
    [InlineData(HealthState.Healthy, GateHealth.Unhealthy, 503, HealthVerdict.Unhealthy, "Healthy (1 of 1 running); gate: the app answers HTTP 503")]
    [InlineData(HealthState.Healthy, GateHealth.Unhealthy, null, HealthVerdict.Unhealthy, "Healthy (1 of 1 running); gate: can't reach the app")]
    [InlineData(HealthState.Starting, GateHealth.Healthy, 200, HealthVerdict.Starting, "Starting (1 of 1 running); gate: up (HTTP 200)")]
    public void The_gates_check_is_extra_evidence_but_never_invents_up(
        HealthState docker, GateHealth gate, int? statusCode, HealthVerdict overall, string text)
    {
        GateApp[] routes = [Gate("a.example.com", "a:1", health: gate) with { HealthStatusCode = statusCode }];

        var health = StatusColumns.Health([Container("a", health: docker)], routes);

        Assert.Equal(overall, health.Overall);
        Assert.Equal(text, health.Text);
        Assert.Equal(statusCode, health.GateStatusCode);
    }

    private static readonly HashSet<string> NoRoutes = [];

    /// <summary>The labels Compose writes on a container whose service waits for <paramref name="service"/> to complete.</summary>
    private static Dictionary<string, string> WaitsFor(string service, string condition = "service_completed_successfully") =>
        new() { ["com.docker.compose.depends_on"] = $"{service}:{condition}:false" };

    [Theory]
    [InlineData("no", 0L, HealthVerdict.Healthy, "Healthy (1 of 1 running); finished: migrate")]
    [InlineData("on-failure", 0L, HealthVerdict.Healthy, "Healthy (1 of 1 running); finished: migrate")]
    [InlineData("on-failure:3", 0L, HealthVerdict.Healthy, "Healthy (1 of 1 running); finished: migrate")]
    [InlineData("no", 1L, HealthVerdict.PartlyRunning, "Partly running (1 of 2 running)")]
    [InlineData("unless-stopped", 0L, HealthVerdict.PartlyRunning, "Partly running (1 of 2 running)")]
    [InlineData("unknown", 0L, HealthVerdict.PartlyRunning, "Partly running (1 of 2 running)")]
    public void A_migrate_step_a_running_service_waits_for_is_finished(string restartPolicy, long exitCode, HealthVerdict overall, string text)
    {
        var web = Container("web", project: "app", health: HealthState.Healthy, labels: WaitsFor("migrate"));
        var migrate = Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: restartPolicy, exitCode: exitCode);

        var health = StatusColumns.Health([web, migrate], [], NoRoutes);

        Assert.Equal(overall, health.Overall);
        Assert.Equal(text, health.Text);
        Assert.Equal(overall == HealthVerdict.Healthy ? "finished" : "exited", StatusChips.ContainerState(migrate, health));
    }

    [Theory]
    [InlineData(0L, HealthVerdict.Healthy, "Healthy (1 of 1 running); finished: seed, migrate")]
    [InlineData(1L, HealthVerdict.PartlyRunning, "Partly running (1 of 3 running)")]
    public void A_step_that_a_finished_step_waits_for_is_finished_too(long seedExitCode, HealthVerdict overall, string text)
    {
        // web waits for seed, and seed for migrate: only web runs. A seed that failed isn't finished, so it vouches for nothing.
        var web = Container("web", project: "app", health: HealthState.Healthy, labels: WaitsFor("seed"));
        var seed = Container("seed", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: seedExitCode, labels: WaitsFor("migrate"));
        var migrate = Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0);

        var health = StatusColumns.Health([web, seed, migrate], [], NoRoutes);

        Assert.Equal((overall, text), (health.Overall, health.Text));
    }

    [Fact]
    public void A_step_with_a_failed_replica_does_not_vouch_for_what_it_waited_for()
    {
        // Compose fails web's wait for seed if any seed replica exits nonzero, so the replica that succeeded says nothing about migrate.
        var web = Container("web", project: "app", health: HealthState.Healthy, labels: WaitsFor("seed"));
        var seedOk = Container("app-seed-1", project: "app", service: "seed", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, labels: WaitsFor("migrate"));
        var seedFailed = Container("app-seed-2", project: "app", service: "seed", state: ContainerState.Exited, restartPolicy: "no", exitCode: 1, labels: WaitsFor("migrate"));
        var migrate = Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0);

        var health = StatusColumns.Health([web, seedOk, seedFailed, migrate], [], NoRoutes);

        Assert.Equal((HealthVerdict.PartlyRunning, "Partly running (1 of 3 running); finished: app-seed-1"), (health.Overall, health.Text));
        Assert.Equal("exited", StatusChips.ContainerState(migrate, health));
    }

    [Fact]
    public void A_failed_hook_runner_is_no_replica_of_its_service()
    {
        // Compose doesn't wait for seed's pre_start hook runner, so its failure doesn't stop seed vouching for migrate.
        var web = Container("web", project: "app", health: HealthState.Healthy, labels: WaitsFor("seed"));
        var seed = Container("seed", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, labels: WaitsFor("migrate"));
        var hook = Container("app-seed-pre_start-1", project: "app", service: "seed", state: ContainerState.Exited, restartPolicy: "no", exitCode: 1,
            labels: new(WaitsFor("migrate")) { ["com.docker.compose.hook"] = "pre_start" });
        var migrate = Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0);

        var health = StatusColumns.Health([web, seed, hook, migrate], [], NoRoutes);

        Assert.Equal("finished", StatusChips.ContainerState(migrate, health));
        Assert.Equal("exited", StatusChips.ContainerState(hook, health));
    }

    [Fact]
    public void A_hook_runner_left_behind_is_not_a_finished_step()
    {
        // web waits for migrate, but migrate's container is gone: Compose never waited for the hook runner that remains.
        var web = Container("web", project: "app", health: HealthState.Healthy, labels: WaitsFor("migrate"));
        var hook = Container("app-migrate-pre_start-1", project: "app", service: "migrate", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0,
            labels: new() { ["com.docker.compose.hook"] = "pre_start" });

        var health = StatusColumns.Health([web, hook], [], NoRoutes);

        Assert.Equal((HealthVerdict.PartlyRunning, "Partly running (1 of 2 running)"), (health.Overall, health.Text));
        Assert.Equal("exited", StatusChips.ContainerState(hook, health));
    }

    [Fact]
    public void A_cycle_of_completion_dependencies_ends_the_walk()
    {
        var web = Container("web", project: "app", health: HealthState.Healthy, labels: WaitsFor("seed"));
        var seed = Container("seed", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, labels: WaitsFor("migrate"));
        var migrate = Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, labels: WaitsFor("seed"));

        var health = StatusColumns.Health([web, seed, migrate], [], NoRoutes);

        Assert.Equal((HealthVerdict.Healthy, "Healthy (1 of 1 running); finished: seed, migrate"), (health.Overall, health.Text));
    }

    [Fact]
    public void A_chain_no_running_service_waits_for_is_not_finished()
    {
        // seed waits for migrate, but nothing running waits for seed: both still count against the app.
        var web = Container("web", project: "app", health: HealthState.Healthy);
        var seed = Container("seed", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, labels: WaitsFor("migrate"));
        var migrate = Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, labels: WaitsFor("seed"));

        var health = StatusColumns.Health([web, seed, migrate], [], NoRoutes);

        Assert.Equal((HealthVerdict.PartlyRunning, "Partly running (1 of 3 running)"), (health.Overall, health.Text));
        Assert.Empty(health.Finished!);
    }

    [Fact]
    public void A_one_off_does_not_vouch_for_what_it_waited_for()
    {
        // Compose ignores one-offs when web waits for seed, so this run's own wait for migrate says nothing about web's.
        var web = Container("web", project: "app", health: HealthState.Healthy, labels: WaitsFor("seed"));
        var seedRun = Container("app-seed-run-1a2b", project: "app", service: "seed", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0,
            labels: new(WaitsFor("migrate")) { ["com.docker.compose.oneoff"] = "True" });
        var migrate = Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0);

        var health = StatusColumns.Health([web, seedRun, migrate], [], NoRoutes);

        Assert.Equal((HealthVerdict.PartlyRunning, "Partly running (1 of 2 running); finished: app-seed-run-1a2b"), (health.Overall, health.Text));
        Assert.Equal("finished", StatusChips.ContainerState(seedRun, health));
        Assert.Equal("exited", StatusChips.ContainerState(migrate, health));
    }

    [Theory]
    [InlineData("service_started")]
    [InlineData("service_healthy")]
    public void A_stopped_internal_database_is_not_a_finished_step(string condition)
    {
        // The web service waits for the db to start or be healthy, not to complete: a db that exited 0 was stopped.
        var web = Container("web", project: "app", labels: WaitsFor("db", condition));
        var db = Container("db", "postgres:16", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0);

        var health = StatusColumns.Health([web, db], [], NoRoutes);

        Assert.Equal((HealthVerdict.PartlyRunning, "Partly running (1 of 2 running)"), (health.Overall, health.Text));
        Assert.Equal("exited", StatusChips.ContainerState(db, health));
    }

    [Fact]
    public void A_stopped_database_nobody_names_is_not_a_finished_step()
    {
        var web = Container("web", project: "app");
        var db = Container("db", "postgres:16", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0);

        Assert.Equal(HealthVerdict.PartlyRunning, StatusColumns.Health([web, db], [], NoRoutes).Overall);
    }

    [Theory]
    [InlineData("True", HealthVerdict.NoCheck)]
    [InlineData("False", HealthVerdict.PartlyRunning)]
    public void A_compose_run_one_off_next_to_a_running_service_is_finished(string oneOff, HealthVerdict overall)
    {
        var web = Container("web", project: "app");
        var task = Container("app-run-1a2b", project: "app", service: "web", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0,
            labels: new() { ["com.docker.compose.oneoff"] = oneOff });

        Assert.Equal(overall, StatusColumns.Health([web, task], [], NoRoutes).Overall);
    }

    [Fact]
    public void A_fully_stopped_compose_app_is_not_running_however_it_stopped()
    {
        // docker stop: SIGTERM, and postgres and nginx exit 0; the default restart policy is "no".
        var web = Container("web", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, labels: WaitsFor("migrate"));
        var migrate = Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0);

        var health = StatusColumns.Health([web, migrate], [], NoRoutes);

        Assert.Equal((HealthVerdict.NotRunning, "Not running (0 of 2 running)"), (health.Overall, health.Text));
        Assert.Empty(health.Finished!);
        Assert.Equal(ChipTone.Bad, StatusChips.Health(health).Tone);
    }

    [Fact]
    public void A_stopped_container_with_a_published_port_is_not_a_finished_step()
    {
        var db = Container("db", project: "app", labels: WaitsFor("web"));
        var web = Container("web", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, ports: [Port("0.0.0.0", 8080, 80)]);

        var health = StatusColumns.Health([db, web], [], NoRoutes);

        Assert.Equal((HealthVerdict.PartlyRunning, "Partly running (1 of 2 running)"), (health.Overall, health.Text));
        Assert.Equal("exited", StatusChips.ContainerState(web, health));
    }

    [Theory]
    [InlineData("web")]
    [InlineData("frontend")]
    public void A_stopped_container_a_gate_route_points_at_is_not_a_finished_step(string upstreamHost)
    {
        var db = Container("db", project: "app", labels: WaitsFor("web"));
        var web = Container("web", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, networks: [Net("edge", "frontend")]);

        Assert.Equal(HealthVerdict.PartlyRunning, StatusColumns.Health([db, web], [], new HashSet<string> { upstreamHost }).Overall);
    }

    [Fact]
    public void Nothing_is_finished_while_the_gate_routes_are_unknown()
    {
        var web = Container("web", project: "app", labels: WaitsFor("migrate"));
        var migrate = Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0);

        Assert.Equal(HealthVerdict.PartlyRunning, StatusColumns.Health([web, migrate], [], upstreamHosts: null).Overall);
    }

    [Fact]
    public void A_standalone_container_that_exited_cleanly_is_not_running()
    {
        var job = Container("job", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0);

        Assert.Equal(HealthVerdict.NotRunning, StatusColumns.Health([job], [], NoRoutes).Overall);
    }

    [Theory]
    [InlineData(true, HealthVerdict.NoCheck)]
    [InlineData(false, HealthVerdict.PartlyRunning)]
    public void The_engine_counts_finished_steps_only_when_HomePorts_routes_were_read(bool routesRead, HealthVerdict overall)
    {
        var host = Host("h1", Snapshot(
            Container("web", project: "app", labels: WaitsFor("migrate")),
            Container("migrate", project: "app", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0)));
        var homePort = routesRead ? HomePort() : new HomePortSnapshot(null, null, Now, "HomePort answered HTTP 500.");

        Assert.Equal(overall, Compute(homePort, host).App("compose:app").Health.Overall);
        Assert.Equal(HealthVerdict.NoCheck, Compute(null, host).App("compose:app").Health.Overall);
    }

    [Fact]
    public void The_engine_passes_doubtful_routes_too()
    {
        // HomePort routes "wiki:3000" to this app, but the port isn't confirmed: only a doubtful match. The stopped
        // container it names is still the app's web service, not a finished step, whatever its labels suggest.
        var host = Host("h1", Snapshot(
            Container("wiki", project: "wiki", state: ContainerState.Exited, restartPolicy: "no", exitCode: 0, networks: [Net("edge")]),
            Container("wiki-db", project: "wiki", networks: [Net("wiki_default")], labels: WaitsFor("wiki")),
            Edge("edge")), edge: true);

        var wiki = Compute(HomePort(Gate("wiki.example.com", "http://wiki:3000")), host).App("compose:wiki");

        Assert.Equal(AddressState.Unknown, wiki.Address.State);
        Assert.Equal(HealthVerdict.PartlyRunning, wiki.Health.Overall);
    }

    [Theory]
    [InlineData("com.docker.compose.depends_on", "", true)]
    [InlineData("com.docker.compose.depends_on", "migrate:service_completed_successfully:false", true)]
    [InlineData("com.docker.compose.depends_on", "db:service_healthy:true,migrate:service_completed_successfully", true)]
    [InlineData("com.docker.compose.depends_on", "db:service_ready:false", false)]
    [InlineData("com.docker.compose.depends_on", "db:service_started:maybe", false)]
    [InlineData("com.docker.compose.depends_on", "db;rm:service_started", false)]
    [InlineData("com.docker.compose.depends_on", "db:service_started,", false)]
    [InlineData("com.docker.compose.oneoff", "True", true)]
    [InlineData("com.docker.compose.oneoff", "False", true)]
    [InlineData("com.docker.compose.oneoff", "yes", false)]
    public void Composes_dependency_labels_pass_only_in_their_own_shape(string key, string value, bool allowed) =>
        Assert.Equal(allowed, LabelPolicy.Allows(key, value));

    [Fact]
    public void Completed_dependencies_are_read_from_the_depends_on_label()
    {
        Assert.Equal(["migrate", "init"], LabelPolicy.CompletedDependencies("db:service_healthy:true,migrate:service_completed_successfully:false,init:service_completed_successfully"));
        Assert.Empty(LabelPolicy.CompletedDependencies("db:service_started:false"));
        Assert.Empty(LabelPolicy.CompletedDependencies("not a label"));
        Assert.Empty(LabelPolicy.CompletedDependencies(null));
    }

    [Fact]
    public void Without_a_gate_route_no_check_stays_no_check() =>
        Assert.Equal(HealthVerdict.NoCheck, StatusColumns.Health([Container("a")], []).Overall);

    [Fact]
    public void A_healthy_route_counts_even_when_another_is_not_checked_yet_but_any_unhealthy_one_wins()
    {
        var up = Gate("a.example.com", "a:1", health: GateHealth.Healthy) with { HealthStatusCode = 200 };
        var notChecked = Gate("b.example.com", "a:1", health: GateHealth.Unknown);
        var down = Gate("c.example.com", "a:1", health: GateHealth.Unhealthy);

        var mixed = StatusColumns.Health([Container("a")], [notChecked, up]);
        var withDown = StatusColumns.Health([Container("a")], [up, notChecked, down]);

        Assert.Equal(HealthVerdict.Healthy, mixed.Overall);
        Assert.Equal(GateHealth.Healthy, mixed.Gate);
        Assert.Equal("No health check (1 of 1 running); gate: up (HTTP 200)", mixed.Text);
        Assert.Equal(HealthVerdict.Unhealthy, withDown.Overall);
        Assert.Equal("No health check (1 of 1 running); gate: can't reach the app", withDown.Text);
    }

    [Fact]
    public void A_tab_turned_off_in_HomePort_is_not_found()
    {
        Tab[] tabs = [new("Photos", "https://photos.example.com", "Media", Enabled: false)];
        var homePort = new HomePortSnapshot([], tabs, Now, null);

        var off = StatusColumns.Tab(homePort, ["photos.example.com"], []);
        var mixed = StatusColumns.Tab(homePort with { Tabs = [.. tabs, new("Pics", "https://photos.example.com/pics", null)] }, ["photos.example.com"], []);

        Assert.Equal(TabState.Disabled, off.State);
        Assert.Equal("Photos (Media): turned off in HomePort", off.Text);
        Assert.Equal(TabState.Found, mixed.State);
    }

    [Fact]
    public void A_tab_linked_to_the_apps_gate_route_matches_whatever_its_url_says()
    {
        GateApp[] routes = [Gate("photos.example.com", "http://immich:2283") with { Id = 7 }];
        Tab linked = new("Photos", "https://pics.example.net", "Media", Owner: HomePortOwner.Rigging, GatedAppId: 7);
        Tab linkedElsewhere = new("Other", "https://photos.example.com", null, GatedAppId: 8);
        Tab byUrl = new("By URL", "https://photos.example.com/albums", null);
        Tab gatedNoUrl = new("Gated, no URL", "", null, GatedAppId: 7);
        var homePort = new HomePortSnapshot([], [linked, linkedElsewhere, byUrl, gatedNoUrl], Now, null);

        var tab = StatusColumns.Tab(homePort, ["photos.example.com"], routes);

        Assert.Equal(TabState.Found, tab.State);
        Assert.Equal([linked, byUrl, gatedNoUrl], tab.Tabs);
        Assert.Equal("Photos (Media) (managed by Rigging); By URL; Gated, no URL", tab.Text);
    }

    [Fact]
    public void Path_mode_apps_on_one_host_are_told_apart_by_their_prefix()
    {
        GateApp jellyfin = Gate("homeport.example.com", "http://jellyfin:8096") with { Id = 1, PathPrefix = "/jellyfin" };
        GateApp sonarr = Gate("homeport.example.com", "http://sonarr:8989") with { Id = 2, PathPrefix = "/sonarr" };
        Tab sonarrTab = new("Sonarr", "https://homeport.example.com/sonarr/", null);
        Tab jellyfinTab = new("Jellyfin", "https://homeport.example.com/Jellyfin/web", null);
        Tab lookalike = new("Jellyfin 2", "https://homeport.example.com/jellyfin2", null);
        var homePort = new HomePortSnapshot([jellyfin, sonarr], [sonarrTab, jellyfinTab, lookalike], Now, null);

        var forJellyfin = StatusColumns.Tab(homePort, ["homeport.example.com"], [jellyfin]);
        var forSonarr = StatusColumns.Tab(homePort, ["homeport.example.com"], [sonarr]);

        Assert.Equal([jellyfinTab], forJellyfin.Tabs);
        Assert.Equal([sonarrTab], forSonarr.Tabs);
    }

    [Theory]
    [InlineData("https://h.example.com/sonarr", "/sonarr", true)]
    [InlineData("https://h.example.com/sonarr/", "/sonarr/", true)]
    [InlineData("https://h.example.com/SONARR/calendar", "/sonarr", true)]
    [InlineData("https://h.example.com/sonarr2", "/sonarr", false)]
    [InlineData("https://h.example.com/", "/sonarr", false)]
    [InlineData("https://other.example.com/sonarr", "/sonarr", false)]
    [InlineData("https://h.example.com/anything", null, true)]
    [InlineData("https://h.example.com/sonarr%2Fcalendar", "/sonarr", false)]
    [InlineData("https://h.example.com/sonarr%2fcalendar", "/sonarr", false)]
    [InlineData("https://h.example.com/son%61rr/calendar", "/sonarr", true)]
    [InlineData("https://h.example.com/a%2Fb/c", "/a%2Fb", true)]
    [InlineData("https://h.example.com/a/b/c", "/a%2Fb", false)]
    [InlineData("https://h.example.com/apps//x/", "/apps/x", false)]
    [InlineData("https://h.example.com/apps//x/", "/apps", true)]
    [InlineData("https://h.example.com/apps/x///", "/apps/x", true)]
    public void A_tab_url_matches_a_route_by_host_and_whole_prefix_segments(string url, string? prefix, bool matches) =>
        Assert.Equal(matches, StatusColumns.UrlMatches(url, "h.example.com", prefix));

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void An_inactive_route_never_takes_a_tab_from_a_live_one(bool enabled, bool served)
    {
        GateApp apps = Gate("homeport.example.com", "http://apps:80") with { Id = 1, PathPrefix = "/apps" };
        GateApp appsX = Gate("homeport.example.com", "http://x:80") with { Id = 2, PathPrefix = "/apps/x", Enabled = enabled, Served = served };
        Tab underX = new("X", "https://homeport.example.com/apps/x/", null);
        Tab linkedToX = new("Linked", "https://homeport.example.com/apps/", null, GatedAppId: 2);
        var homePort = new HomePortSnapshot([apps, appsX], [underX, linkedToX], Now, null);

        // The live /apps gets the URL; an explicit link still decides for the inactive /apps/x.
        Assert.Equal([underX], StatusColumns.Tab(homePort, ["homeport.example.com"], [apps]).Tabs);
        Assert.Equal([linkedToX], StatusColumns.Tab(homePort, ["homeport.example.com"], [appsX]).Tabs);
    }

    [Fact]
    public void With_no_route_served_tabs_still_resolve_among_the_inactive_ones()
    {
        // The gate proxy is off: HomePort serves none of its routes, but its tabs still lead to the right apps.
        GateApp apps = Gate("homeport.example.com", "http://apps:80") with { Id = 1, PathPrefix = "/apps", Served = false };
        GateApp appsX = Gate("homeport.example.com", "http://x:80") with { Id = 2, PathPrefix = "/apps/x", Served = false };
        Tab underX = new("X", "https://homeport.example.com/apps/x/", null);
        var homePort = new HomePortSnapshot([apps, appsX], [underX], Now, null);

        Assert.Empty(StatusColumns.Tab(homePort, ["homeport.example.com"], [apps]).Tabs);
        Assert.Equal([underX], StatusColumns.Tab(homePort, ["homeport.example.com"], [appsX]).Tabs);
    }

    [Fact]
    public void An_unlinked_tab_goes_to_the_longest_prefix_across_every_route()
    {
        GateApp apps = Gate("homeport.example.com", "http://apps:80") with { Id = 1, PathPrefix = "/apps" };
        GateApp appsX = Gate("homeport.example.com", "http://x:80") with { Id = 2, PathPrefix = "/apps/x" };
        Tab underX = new("X", "https://homeport.example.com/apps/x/", null);
        Tab underApps = new("Apps", "https://homeport.example.com/apps/y", null);
        var homePort = new HomePortSnapshot([apps, appsX], [underX, underApps], Now, null);

        // Each app's status only knows its own routes; the other app's longer prefix still wins the /apps/x tab.
        Assert.Equal([underApps], StatusColumns.Tab(homePort, ["homeport.example.com"], [apps]).Tabs);
        Assert.Equal([underX], StatusColumns.Tab(homePort, ["homeport.example.com"], [appsX]).Tabs);
    }

    [Fact]
    public void An_ipv6_path_mode_route_does_not_add_a_host_only_fallback()
    {
        // The parser stores an IPv6 host without brackets, which NormalizeHost doesn't take as a host on its own.
        GateApp wiki = Gate("fd00::10", "http://wiki:3000") with { Id = 1, PathPrefix = "/wiki" };
        Tab wikiTab = new("Wiki", "http://[fd00::10]/wiki/start", null);
        Tab other = new("Other", "http://[fd00::10]/sonarr", null);
        var homePort = new HomePortSnapshot([wiki], [wikiTab, other], Now, null);

        Assert.Equal([wikiTab], StatusColumns.Tab(homePort, ["fd00::10"], [wiki]).Tabs);
    }

    [Fact]
    public void Without_a_link_the_url_host_is_the_fallback()
    {
        var homePort = new HomePortSnapshot([], [new Tab("Photos", "https://photos.example.com", null, GatedAppId: 3)], Now, null);

        Assert.Equal(TabState.None, StatusColumns.Tab(homePort, ["photos.example.com"], []).State);
        Assert.Equal(TabState.Found, StatusColumns.Tab(homePort with { Tabs = [new Tab("Photos", "https://photos.example.com", null)] }, ["photos.example.com"], []).State);
    }

    [Theory]
    [InlineData(0, 0, false, "seen by Admins only")]
    [InlineData(1, 0, false, "seen by Admins and Co-Admins")]
    [InlineData(1, 1, false, "seen by Co-Admins only")]
    [InlineData(4, 0, false, "seen by groups at level 4 or more privileged")]
    [InlineData(998, 0, false, "seen by everyone signed in")]
    [InlineData(999, 0, false, "seen by everyone, guests included")]
    [InlineData(4, 4, false, "seen by group level 4 only")]
    [InlineData(4, 1, false, "seen by groups at levels 1 to 4")]
    [InlineData(2, 4, false, "seen by nobody")]

    // AddToAdmin shows the tab to levels 0 and 1 as well (HomePort's TabVisibility.IsVisible), so they merge into a
    // range that reaches down to level 2, and are named apart only when the range starts lower.
    [InlineData(0, 0, true, "seen by Admins and Co-Admins")]
    [InlineData(1, 1, true, "seen by Admins and Co-Admins")]
    [InlineData(4, 1, true, "seen by groups at level 4 or more privileged")]
    [InlineData(4, 2, true, "seen by groups at level 4 or more privileged")]
    [InlineData(4, 3, true, "seen by groups at levels 3 to 4, plus Admins and Co-Admins")]
    [InlineData(4, 0, true, "seen by groups at level 4 or more privileged")]
    [InlineData(2, 4, true, "seen by Admins and Co-Admins")]
    public void Who_sees_a_tab_is_said_in_fixed_words(int group, int groupMax, bool addToAdmin, string? text) =>
        Assert.Equal(text, StatusColumns.WhoSees(new Tab("T", "https://t.example.com", null, Group: group, GroupMax: groupMax, AddToAdmin: addToAdmin)));

    [Fact]
    public void The_tab_text_says_what_HomePort_says_about_it()
    {
        Tab tab = new("Plex", "https://plex.example.com", "Media", Enabled: false, Owner: HomePortOwner.External, Docked: true, Group: 1, GroupMax: 0);
        var homePort = new HomePortSnapshot([], [tab], Now, null);

        var status = StatusColumns.Tab(homePort, ["plex.example.com"], []);

        Assert.Equal(TabState.Disabled, status.State);
        Assert.Equal("Plex (Media): turned off in HomePort, docked, seen by Admins and Co-Admins (managed by another tool)", status.Text);
    }

    [Fact]
    public void Statuses_serialize_with_the_wire_settings()
    {
        var host = Host("h1", Snapshot(Container("sonarr", "linuxserver/sonarr", ports: [Port("0.0.0.0", 8989, 8989)])), ["192.168.0.10"]);
        var statuses = Compute(HomePort(Gate("sonarr.example.com", "192.168.0.10:8989")), host);

        var json = System.Text.Json.JsonSerializer.Serialize(statuses, RiggingJson.Options);

        Assert.Contains("\"signIn\":\"gate-only\"", json, StringComparison.Ordinal);
        Assert.Contains("\"state\":\"known\"", json, StringComparison.Ordinal);
        Assert.Contains("\"kind\":\"publishedPort\"", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Sign_in_shows_what_the_app_supports_and_never_claims_it_is_configured()
    {
        var index = KnownAppIndex.Default;
        var immich = StatusColumns.SignIn([index.Match("ghcr.io/immich-app/immich-server")!]);
        var mixed = StatusColumns.SignIn([index.Match("linuxserver/sonarr")!, index.Match("linuxserver/qbittorrent")!]);

        Assert.Equal(SignInSupport.Oidc, immich.Supports);
        Assert.Equal(SignInConfigured.Unknown, immich.Configured);
        Assert.DoesNotContain("SSO", immich.Text, StringComparison.Ordinal);
        Assert.Equal(SignInSupport.Unknown, mixed.Supports);
        Assert.Equal(SignInSupport.Unknown, StatusColumns.SignIn([]).Supports);
    }
}
