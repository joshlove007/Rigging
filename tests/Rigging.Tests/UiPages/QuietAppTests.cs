using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Web.Components.Parts;
using Rigging.Web.Data;
using Rigging.Web.Health;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using Rigging.Web.Wiring;
using static Rigging.Tests.Status.Inv;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.UiPages;

/// <summary>UX-011: apps stopped on purpose aren't listed as problems, and one that's down can be quieted and shown again.</summary>
public sealed class QuietAppTests
{
    private static ContainerInfo Stopped(string name, long? exitCode, string? project = null) =>
        Container(name, project: project, state: ContainerState.Exited, exitCode: exitCode) with
        {
            Runtime = new ContainerRuntime(0, false, null, null),
        };

    private static AppStatus One(HomePortSnapshot? homePort, params ContainerInfo[] containers) =>
        Assert.Single(Compute(homePort, Host("h1", Snapshot(containers), ["192.168.0.10"])));

    [Theory]
    [InlineData(0L, true)]
    [InlineData(137L, true)]
    [InlineData(143L, true)]
    [InlineData(1L, false)]
    [InlineData(139L, false)]
    [InlineData(null, false)]
    public void A_cleanly_stopped_app_with_no_route_is_not_a_problem(long? exitCode, bool onPurpose)
    {
        var app = One(null, Stopped("web", exitCode));
        var row = new AppRow(app, "nas", []);

        Assert.Equal(onPurpose, app.StoppedOnPurpose);
        Assert.Equal(("Stopped", onPurpose ? Tone.Neutral : Tone.Bad), AppFacts.State(app));
        Assert.Equal(!onPurpose, AppFacts.Issues(row).Any(i => i.App == ("h1", app.AppId)));
        Assert.Equal(!onPurpose, StatusChips.HasProblem(app));
    }

    // Agents from before the runtime facts can't tell a stop's 137 from the out-of-memory killer's.
    [Theory]
    [InlineData(0L, true)]
    [InlineData(143L, true)]
    [InlineData(137L, false)]
    public void Without_runtime_facts_137_is_not_taken_as_a_stop(long exitCode, bool onPurpose) =>
        Assert.Equal(onPurpose, One(null, Stopped("web", exitCode) with { Runtime = null }).StoppedOnPurpose);

    [Fact]
    public void An_app_with_a_route_or_one_container_still_up_is_still_a_problem()
    {
        Assert.False(One(HomePort(Gate("web.example.com", "http://192.168.0.10:8080")),
            Stopped("web", 0) with { Ports = [Port("0.0.0.0", 8080, 80)] }).StoppedOnPurpose);
        Assert.False(One(null, Container("web", project: "media"), Stopped("db", 0, "media")).StoppedOnPurpose);
        Assert.False(One(null, Stopped("web", 0, "media"), Stopped("db", 1, "media")).StoppedOnPurpose);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void Running_out_of_memory_or_failing_to_start_is_not_a_stop_on_purpose(bool outOfMemory, bool startFailed) =>
        Assert.False(One(null, Stopped("web", 137) with { Runtime = new ContainerRuntime(0, outOfMemory, null, null, startFailed) })
            .StoppedOnPurpose);

    [Fact]
    public void Nothing_is_taken_as_on_purpose_while_homeports_routes_are_unknown() =>
        Assert.False(One(new HomePortSnapshot(null, null, Now, "no answer"), Stopped("web", 0)).StoppedOnPurpose);

    [Fact]
    public async Task A_quieted_app_sends_nothing_and_stays_quiet_until_its_containers_are_up_again()
    {
        await using var harness = await StatusHarness.CreateAsync();
        var down = Container("web", state: ContainerState.Exited, exitCode: 1, restartPolicy: "always") with { Runtime = new ContainerRuntime(0, true, null, DateTimeOffset.UtcNow, false) };
        await harness.AddHostAsync("h1", "nas", Snapshot(down));
        var service = harness.CreateService();
        using var watch = new HealthWatch(harness.Scopes, TimeProvider.System);
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, DateTimeOffset.UtcNow);
        async Task<AppRow> RowAsync() => Assert.Single((await service.RefreshAsync(Ct)).Apps);
        var row = await RowAsync();
        Assert.Contains(AppFacts.Issues(row), i => i.App is not null);

        await harness.WithDbAsync((db, _) =>
            QuietApps.QuietAsync(db, "h1", row.Status.AppId, "web on nas", ["web"], "admin", null, Ct));
        await watch.ObserveAsync("h1", facts, Snapshot(down), Ct);
        var quiet = await RowAsync();

        Assert.True(quiet.Status.Quiet);
        Assert.Equal(("Stopped", Tone.Neutral), AppFacts.State(quiet.Status));
        Assert.Equal("quieted", AppFacts.StateDetail(quiet.Status));
        Assert.DoesNotContain(AppFacts.Issues(quiet), i => i.App is not null);
        await harness.WithDbAsync(async (db, _) =>
            Assert.DoesNotContain(await db.Audit.Select(a => a.Action).ToListAsync(Ct), a => a == HealthWatch.ProblemAction));

        // It comes back up, with nobody looking: listed and alerted again, so the next time it goes down is news.
        await watch.ObserveAsync("h1", facts, Snapshot(Container("web", restartPolicy: "always")), Ct);
        await harness.WithDbAsync(async (db, _) => Assert.Empty(await QuietApps.ListAsync(db, Ct)));
        await watch.ObserveAsync("h1", facts, Snapshot(down), Ct);
        await harness.WithDbAsync(async (db, _) => Assert.Equal(
            [QuietApps.QuietAction, QuietApps.ShownAction, HealthWatch.ProblemAction],
            await db.Audit.OrderBy(a => a.Id).Select(a => a.Action).ToListAsync(Ct)));
    }

    [Theory]
    [InlineData(ContainerState.Restarting, HealthState.None)]
    [InlineData(ContainerState.Running, HealthState.Unhealthy)]
    [InlineData(ContainerState.Running, HealthState.Starting)]
    public async Task A_quieted_app_that_is_not_well_stays_quiet(ContainerState state, HealthState health)
    {
        await using var harness = await StatusHarness.CreateAsync();
        using var watch = new HealthWatch(harness.Scopes, TimeProvider.System);
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, DateTimeOffset.UtcNow);
        await harness.WithDbAsync((db, _) =>
            QuietApps.QuietAsync(db, "h1", "container:web", "web on nas", ["web"], "admin", null, Ct));

        await watch.ObserveAsync("h1", facts, Snapshot(Container("web", state: state, health: health)), Ct);

        await harness.WithDbAsync(async (db, _) => Assert.Single(await QuietApps.ListAsync(db, Ct)));
    }

    [Fact]
    public async Task One_only_the_gate_called_unhealthy_is_listed_again_by_the_status_report()
    {
        await using var harness = await StatusHarness.CreateAsync();
        await harness.AddHostAsync("h1", "nas", Snapshot(Container("web")));
        using var watch = new HealthWatch(harness.Scopes, TimeProvider.System);
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, DateTimeOffset.UtcNow);
        await harness.WithDbAsync((db, _) =>
            QuietApps.QuietAsync(db, "h1", "container:web", "web on nas", [], "admin", null, Ct));

        // Its containers looked fine all along, so an inventory says nothing about the gate.
        await watch.ObserveAsync("h1", facts, Snapshot(Container("web")), Ct);
        await harness.WithDbAsync(async (db, _) => Assert.Single(await QuietApps.ListAsync(db, Ct)));

        Assert.False(Assert.Single((await harness.CreateService().RefreshAsync(Ct)).Apps).Status.Quiet);
    }

    // Quieted while only the gate complained: a crash is a new failure, which has to alert.
    [Theory]
    [InlineData(ContainerState.Exited, false)]
    [InlineData(ContainerState.Restarting, false)]
    [InlineData(ContainerState.Running, true)]
    public async Task A_container_that_breaks_after_the_gates_quiet_ends_it_and_alerts(ContainerState state, bool outOfMemory)
    {
        await using var harness = await StatusHarness.CreateAsync();
        using var watch = new HealthWatch(harness.Scopes, TimeProvider.System);
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, DateTimeOffset.UtcNow);
        var broken = Container("web", state: state, exitCode: state == ContainerState.Exited ? 1 : null, restartPolicy: "on-failure") with
        {
            Runtime = new ContainerRuntime(0, outOfMemory, null, outOfMemory ? DateTimeOffset.UtcNow : null),
        };
        await watch.ObserveAsync("h1", facts, Snapshot(Container("web")), Ct);
        await harness.WithDbAsync((db, _) => QuietApps.QuietAsync(db, "h1", "container:web", "web on nas", [], "admin", null, Ct));

        await watch.ObserveAsync("h1", facts, Snapshot(broken), Ct);
        await watch.ObserveAsync("h1", facts, Snapshot(broken), Ct);

        await harness.WithDbAsync(async (db, _) =>
        {
            Assert.Empty(await QuietApps.ListAsync(db, Ct));
            Assert.Contains(HealthWatch.ProblemAction, await db.Audit.Select(a => a.Action).ToListAsync(Ct));
        });
    }

    [Fact]
    public async Task Another_container_breaking_ends_a_quiet_and_an_older_out_of_memory_stop_doesnt()
    {
        await using var harness = await StatusHarness.CreateAsync();
        using var watch = new HealthWatch(harness.Scopes, TimeProvider.System);
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, DateTimeOffset.UtcNow);
        var web = Container("web", project: "media") with { Runtime = new ContainerRuntime(1, true, null, DateTimeOffset.UtcNow) };
        var optional = Container("extra", project: "media", state: ContainerState.Exited, exitCode: 1);
        await watch.ObserveAsync("h1", facts, Snapshot(web, optional), Ct);
        await harness.WithDbAsync((db, _) => QuietApps.QuietAsync(db, "h1", "compose:media", "media on nas", ["extra"], "admin", null, Ct));

        await watch.ObserveAsync("h1", facts, Snapshot(web, optional), Ct);
        await harness.WithDbAsync(async (db, _) => Assert.Single(await QuietApps.ListAsync(db, Ct)));

        await watch.ObserveAsync("h1", facts, Snapshot(web with { State = ContainerState.Restarting }, optional), Ct);
        await harness.WithDbAsync(async (db, _) => Assert.Empty(await QuietApps.ListAsync(db, Ct)));
    }

    [Fact]
    public async Task A_container_that_came_back_and_fails_again_ends_the_quiet_while_another_is_still_down()
    {
        await using var harness = await StatusHarness.CreateAsync();
        using var watch = new HealthWatch(harness.Scopes, TimeProvider.System);
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, DateTimeOffset.UtcNow);
        var web = Container("web", project: "media");
        var webDown = Container("web", project: "media", state: ContainerState.Exited, exitCode: 1);
        var extra = Container("extra", project: "media", state: ContainerState.Exited, exitCode: 1);
        await watch.ObserveAsync("h1", facts, Snapshot(webDown, extra), Ct);
        await harness.WithDbAsync((db, _) =>
            QuietApps.QuietAsync(db, "h1", "compose:media", "media on nas", ["web", "extra"], "admin", null, Ct));

        await watch.ObserveAsync("h1", facts, Snapshot(web, extra), Ct);
        await harness.WithDbAsync(async (db, _) => Assert.Equal(["extra"], Assert.Single(await QuietApps.ListAsync(db, Ct)).Value));

        await watch.ObserveAsync("h1", facts, Snapshot(webDown, extra), Ct);
        await harness.WithDbAsync(async (db, _) => Assert.Empty(await QuietApps.ListAsync(db, Ct)));
    }

    // Docker restarted it since the last look: running right now says nothing.
    [Fact]
    public async Task A_crash_loops_running_moment_is_not_struck_off()
    {
        await using var harness = await StatusHarness.CreateAsync();
        using var watch = new HealthWatch(harness.Scopes, TimeProvider.System);
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, DateTimeOffset.UtcNow);
        var looping = Container("web", state: ContainerState.Restarting) with { Runtime = new ContainerRuntime(1, false, null, null) };
        var between = Container("web") with { Runtime = new ContainerRuntime(2, false, null, null) };
        await watch.ObserveAsync("h1", facts, Snapshot(looping), Ct);
        await harness.WithDbAsync((db, _) => QuietApps.QuietAsync(db, "h1", "container:web", "web on nas", ["web"], "admin", null, Ct));

        await watch.ObserveAsync("h1", facts, Snapshot(between), Ct);

        await harness.WithDbAsync(async (db, _) => Assert.Equal(["web"], Assert.Single(await QuietApps.ListAsync(db, Ct)).Value));
    }

    [Fact]
    public async Task Show_again_undoes_it_and_it_can_be_quieted_again()
    {
        await using var harness = await StatusHarness.CreateAsync();
        await harness.WithDbAsync(async (db, _) =>
        {
            await QuietApps.QuietAsync(db, "h1", "compose:media", "media on nas", ["sonarr"], "admin", null, Ct);
            Assert.Equal([("h1", "compose:media")], (await QuietApps.ListAsync(db, Ct)).Keys);
            await QuietApps.ShowAsync(db, "h1", "compose:media", "media on nas", "admin", null, Ct);
            Assert.Empty(await QuietApps.ListAsync(db, Ct));
            await QuietApps.QuietAsync(db, "h1", "compose:media", "media on nas", ["sonarr"], "admin", null, Ct);
            Assert.Single(await QuietApps.ListAsync(db, Ct));
        });
    }

    [Fact]
    public async Task A_rigged_app_that_stopped_cleanly_is_still_listed()
    {
        await using var harness = await StatusHarness.CreateAsync();
        await harness.AddHostAsync("h1", "nas", Snapshot(Stopped("web", 0)));
        var service = harness.CreateService();
        var id = Assert.Single((await service.RefreshAsync(Ct)).Apps).Status.AppId;
        await harness.WithDbAsync(async (db, _) =>
        {
            db.Settings.Add(new Setting { Key = WiringStore.Key("h1", id), Value = "{}" });
            await db.SaveChangesAsync(Ct);
        });

        var app = Assert.Single((await service.RefreshAsync(Ct)).Apps).Status;

        Assert.False(app.StoppedOnPurpose);
        Assert.Equal(("Stopped", Tone.Bad), AppFacts.State(app));
    }

    [Fact]
    public async Task The_overview_quiets_in_one_click_and_lists_what_was_quieted_with_its_undo()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "quiet");
        var token = await AddSessionAsync(factory, admin.Id);
        async Task DbAsync(Func<RiggingDb, Task> action)
        {
            await using var scope = factory.Services.CreateAsyncScope();
            await action(scope.ServiceProvider.GetRequiredService<RiggingDb>());
        }

        await DbAsync(async db =>
        {
            db.Hosts.Add(new AgentHost
            {
                Id = "h1",
                Name = "nas",
                AgentSigningKey = "key",
                Fingerprint = "otter maple comet lunar pilot ember",
                PairedAt = DateTimeOffset.UtcNow,
            });
            db.Inventories.Add(new InventoryRecord
            {
                HostId = "h1",
                TakenAt = DateTimeOffset.UtcNow,
                SnapshotJson = JsonSerializer.Serialize(Snapshot(Stopped("web", 1)), RiggingJson.Options),
            });
            await db.SaveChangesAsync(Ct);
        });
        using var client = Client(factory, cookies: false);
        async Task<string> OverviewAsync()
        {
            // The page shows the last report while it works out a new one, so have the new one ready.
            await factory.Services.GetRequiredService<StatusService>().RefreshAsync(Ct);
            using var page = await GetWithSessionAsync(client, "/", token);
            return await page.Content.ReadAsStringAsync(Ct);
        }

        var before = await OverviewAsync();
        Assert.Contains("web is stopped", before, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Quiet: web is stopped\"", before, StringComparison.Ordinal);

        await DbAsync(db => QuietApps.QuietAsync(db, "h1", "container:web", "web on nas", ["web"], "admin", null, Ct));
        var after = await OverviewAsync();
        Assert.DoesNotContain("web is stopped", after, StringComparison.Ordinal);
        Assert.Contains("1 quieted app", after, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Show web again\"", after, StringComparison.Ordinal);
    }
}
