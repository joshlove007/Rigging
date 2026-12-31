using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Alerts;
using Rigging.Web.Components.Parts;
using Rigging.Web.Data;
using Rigging.Web.Health;
using Rigging.Web.Status;
using Inv = Rigging.Tests.Status.Inv;

namespace Rigging.Tests.Health;

public sealed class HealthWatchTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 31, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void The_agent_reports_restarts_the_out_of_memory_killer_and_when_it_last_ran()
    {
        var container = JsonSerializer.Deserialize("""
            {
              "Id": "abc", "Name": "/web", "RestartCount": 4,
              "State": { "Status": "running", "OOMKilled": true, "Error": "bind source path does not exist: /path/to/", "StartedAt": "2026-12-31T11:59:00.5Z", "FinishedAt": "0001-01-01T00:00:00Z" }
            }
            """, DockerJson.Default.DockerContainer)!;

        var runtime = ContainerMapper.Map(container, new Dictionary<string, DockerVolume>(), null).Runtime!;

        Assert.Equal((4, true), (runtime.RestartCount, runtime.OomKilled));
        Assert.Equal(new DateTimeOffset(2026, 12, 31, 11, 59, 0, 500, TimeSpan.Zero), runtime.StartedAt);
        Assert.Null(runtime.FinishedAt);
        Assert.True(runtime.StartFailed);
    }

    [Fact]
    public void Three_restarts_in_15_minutes_is_a_crash_loop_and_older_ones_dont_count()
    {
        var (track, problems) = HealthWatch.Step(null, Container(restarts: 10), T0);
        Assert.Empty(problems);
        (track, problems) = HealthWatch.Step(track, Container(restarts: 12), T0.AddMinutes(5));
        Assert.Empty(problems);
        (track, problems) = HealthWatch.Step(track, Container(restarts: 13), T0.AddMinutes(10));
        Assert.Equal(HealthProblemKind.CrashLoop, Assert.Single(problems).Kind);

        // Twenty minutes on, with no more restarts, the window holds none.
        (_, problems) = HealthWatch.Step(track, Container(restarts: 13), T0.AddMinutes(30));
        Assert.Empty(problems);
    }

    [Fact]
    public void A_recreated_container_starts_its_restart_history_again()
    {
        var (track, _) = HealthWatch.Step(null, Container(restarts: 10), T0);
        var (_, problems) = HealthWatch.Step(track, Container(restarts: 0), T0.AddMinutes(5));
        Assert.Empty(problems);
    }

    [Fact]
    public void Restarting_on_two_checks_in_a_row_is_a_crash_loop()
    {
        var (track, problems) = HealthWatch.Step(null, Container(ContainerState.Restarting), T0);
        Assert.Empty(problems);
        (_, problems) = HealthWatch.Step(track, Container(ContainerState.Restarting), T0.AddMinutes(1));
        Assert.Equal(HealthProblemKind.CrashLoop, Assert.Single(problems).Kind);
    }

    [Fact]
    public void A_recent_out_of_memory_stop_is_a_problem_and_an_old_one_isnt()
    {
        var (_, problems) = HealthWatch.Step(null, Container(oom: true, finished: T0.AddMinutes(-3)), T0);
        Assert.Equal(HealthProblemKind.OutOfMemory, Assert.Single(problems).Kind);
        (_, problems) = HealthWatch.Step(null, Container(oom: true, finished: T0.AddDays(-2)), T0);
        Assert.Empty(problems);
    }

    [Fact]
    public void Unhealthy_counts_after_10_minutes()
    {
        var (track, problems) = HealthWatch.Step(null, Container(health: HealthState.Unhealthy), T0);
        Assert.Empty(problems);
        (track, problems) = HealthWatch.Step(track, Container(health: HealthState.Unhealthy), T0.AddMinutes(9));
        Assert.Empty(problems);
        (track, problems) = HealthWatch.Step(track, Container(health: HealthState.Unhealthy), T0.AddMinutes(10));
        Assert.Equal(HealthProblemKind.Unhealthy, Assert.Single(problems).Kind);
        (_, problems) = HealthWatch.Step(track, Container(health: HealthState.Healthy), T0.AddMinutes(11));
        Assert.Empty(problems);
    }

    [Fact]
    public void A_stopped_or_paused_container_marked_unhealthy_by_docker_isnt_a_problem()
    {
        foreach (var state in new[] { ContainerState.Exited, ContainerState.Paused })
        {
            var down = Container(state, health: HealthState.Unhealthy, exit: 0);
            var (track, _) = HealthWatch.Step(null, down, T0);
            var (_, problems) = HealthWatch.Step(track, down, T0.AddHours(1));
            Assert.Empty(problems);
        }
    }

    [Fact]
    public void A_container_that_couldnt_be_inspected_keeps_its_problems()
    {
        var (track, _) = HealthWatch.Step(null, Container(health: HealthState.Unhealthy), T0);
        (track, var problems) = HealthWatch.Step(track, Container(health: HealthState.Unknown, policy: "unknown", inspected: false), T0.AddMinutes(10));
        Assert.Equal(HealthProblemKind.Unhealthy, Assert.Single(problems).Kind);

        var failed = Container(ContainerState.Exited, policy: "on-failure", exit: 1);
        (track, _) = HealthWatch.Step(null, failed, T0);
        (track, _) = HealthWatch.Step(track, failed, T0.AddMinutes(1));
        (_, problems) = HealthWatch.Step(track, Container(ContainerState.Exited, health: HealthState.Unknown, policy: "unknown", inspected: false), T0.AddMinutes(2));
        Assert.Equal(HealthProblemKind.Stopped, Assert.Single(problems).Kind);
    }

    [Theory]
    [InlineData("always", true)]
    [InlineData("unless-stopped", true)]
    [InlineData("no", false)]
    public void A_container_docker_couldnt_start_has_stopped(string policy, bool problem)
    {
        var container = Container(ContainerState.Exited, policy: policy, exit: 128) with { Runtime = new ContainerRuntime(0, false, null, null, true) };
        var (track, _) = HealthWatch.Step(null, container, T0);
        var (_, problems) = HealthWatch.Step(track, container, T0.AddMinutes(1));
        Assert.Equal(problem, problems.Any(p => p.Kind == HealthProblemKind.Stopped));
    }

    [Fact]
    public async Task A_problem_back_within_the_hour_is_alerted_when_the_hour_is_up_if_its_still_there()
    {
        await using var factory = new RiggingFactory();
        var time = new Fixed(T0);
        using var watch = new HealthWatch(factory.Services.GetRequiredService<IServiceScopeFactory>(), time);
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, T0);
        async Task Read(ContainerState state, int minutes)
        {
            time.Now = T0.AddMinutes(minutes);
            await watch.ObserveAsync("h1", facts, Snapshot(Container(state)), Ct);
        }

        await Read(ContainerState.Restarting, 0);
        await Read(ContainerState.Restarting, 1);
        await Read(ContainerState.Running, 2);
        for (var minute = 20; minute < 140; minute++)
        {
            await Read(ContainerState.Restarting, minute);
        }

        var audit = await AgentTestHost.WithDbAsync(factory, db => db.Audit.AsNoTracking().OrderBy(a => a.Id).ToListAsync(Ct));
        Assert.Equal(2, audit.Count(a => a.Action == HealthWatch.ProblemAction));
        Assert.Single(audit, a => a.Action == HealthWatch.ClearedAction);
        Assert.Equal(T0.AddMinutes(61), audit.Last(a => a.Action == HealthWatch.ProblemAction).At);
    }

    [Fact]
    public async Task Only_what_docker_allows_in_a_name_reaches_an_alert()
    {
        await using var factory = new RiggingFactory();
        using var watch = new HealthWatch(factory.Services.GetRequiredService<IServiceScopeFactory>(), new Fixed(T0));
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, T0);
        var odd = Snapshot(Container(ContainerState.Restarting, name: "web\n<a href=//x>" + new string('a', 500)));

        await watch.ObserveAsync("h1", facts, odd, Ct);
        await watch.ObserveAsync("h1", facts, odd, Ct);

        var entry = await AgentTestHost.WithDbAsync(factory, db => db.Audit.AsNoTracking().SingleAsync(a => a.Action == HealthWatch.ProblemAction, Ct));
        Assert.StartsWith("h1: webahrefx" + new string('a', 51) + " keeps restarting.", entry.Details, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("always", 0L, false)]
    [InlineData("always", 1L, false)]
    [InlineData("on-failure", 1L, true)]
    [InlineData("on-failure", 137L, false)]
    [InlineData("on-failure:3", 143L, false)]
    [InlineData("on-failure:3", 0L, false)]
    [InlineData("unless-stopped", 1L, false)]
    [InlineData("no", 1L, false)]
    public void Stopped_though_its_policy_says_run_counts_on_the_second_check(string policy, long exit, bool problem)
    {
        var (track, problems) = HealthWatch.Step(null, Container(ContainerState.Exited, policy: policy, exit: exit), T0);
        Assert.Empty(problems);
        (_, problems) = HealthWatch.Step(track, Container(ContainerState.Exited, policy: policy, exit: exit), T0.AddMinutes(1));
        Assert.Equal(problem, problems.Any(p => p.Kind == HealthProblemKind.Stopped));
    }

    [Fact]
    public async Task A_problem_starting_is_audited_and_alerted_once_and_its_end_is_audited_without_an_alert()
    {
        await using var factory = new RiggingFactory();
        var time = new Fixed(T0);
        using var watch = new HealthWatch(factory.Services.GetRequiredService<IServiceScopeFactory>(), time);
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, T0);

        await watch.ObserveAsync("h1", facts, Snapshot(Container(ContainerState.Restarting)), Ct);
        await watch.ObserveAsync("h1", facts, Snapshot(Container(ContainerState.Restarting)), Ct);
        await watch.ObserveAsync("h1", facts, Snapshot(Container(ContainerState.Restarting)), Ct);

        var problem = Assert.Single(watch.Problems("h1"));
        Assert.Equal(("web", HealthProblemKind.CrashLoop), (problem.Container, problem.Kind));
        Assert.Contains(watch.Issues("h1", "nas"), i => i.Title == "nas: web keeps restarting" && i.Href == "/hosts/h1");
        // With the app known, the item opens it; another host's app of the same name doesn't count.
        var web = Inv.Container("web");
        var rows = Inv.Compute(null, Inv.Host("h1", Inv.Snapshot(web))).Select(s => new AppRow(s, "nas", [web])).ToList();
        Assert.Contains(watch.Issues("h1", "nas", apps: rows), i => i.Href == "/apps/h1/container%3Aweb" && i.Action == "Open app");
        var elsewhere = rows.Select(r => r with { Status = r.Status with { HostId = "h2" } }).ToList();
        Assert.Contains(watch.Issues("h1", "nas", apps: elsewhere), i => i.Href == "/hosts/h1");
        // Listed once: the app's own item takes what's known about its container, and keeps its Quiet and its link.
        var (hostId, appId) = (rows[0].Status.HostId, rows[0].Status.AppId);
        var down = new Issue(Tone.Bad, "web is only partly running", "web: Restarting", "/apps/h1/web", "See containers")
        {
            App = (hostId, appId), Down = ["web"],
        };
        var one = Assert.Single(Attention.Fold([down], watch.Issues("h1", "nas", apps: rows)));
        Assert.Equal((down.Title, down.App, down.Href), (one.Title, one.App, one.Href));
        Assert.StartsWith("web keeps restarting. ", one.Detail, StringComparison.Ordinal);
        // With another container down too, what the item said stays, and an app without such an item keeps both.
        var two = Assert.Single(Attention.Fold([down with { Down = ["web", "db"], Detail = "web, db: Restarting" }], watch.Issues("h1", "nas", apps: rows)));
        Assert.StartsWith("web, db: Restarting. web keeps restarting. ", two.Detail, StringComparison.Ordinal);
        Assert.Equal(2, Attention.Fold([down with { App = (hostId, "other") }], watch.Issues("h1", "nas", apps: rows)).Count);
        var audit = await AgentTestHost.WithDbAsync(factory, db => db.Audit.AsNoTracking().OrderBy(a => a.Id).ToListAsync(Ct));
        var entry = Assert.Single(audit, a => a.Action == HealthWatch.ProblemAction);
        var alert = AlertWatcher.Classify(entry)!;
        Assert.Equal(AlertEvent.ContainerProblem, alert.Event);
        Assert.False(alert.Tier0);
        Assert.StartsWith("h1: web keeps restarting.", alert.Text, StringComparison.Ordinal);
        Assert.False(new AlertSettings { ContainerProblem = false }.IsOn(AlertEvent.ContainerProblem));

        // A new watch (Rigging restarted) remembers it, so the problem isn't audited again.
        using var again = new HealthWatch(factory.Services.GetRequiredService<IServiceScopeFactory>(), time);
        await again.ObserveAsync("h1", facts, Snapshot(Container(ContainerState.Restarting)), Ct);
        await again.ObserveAsync("h1", facts, Snapshot(Container()), Ct);
        Assert.Empty(again.Problems("h1"));
        audit = await AgentTestHost.WithDbAsync(factory, db => db.Audit.AsNoTracking().ToListAsync(Ct));
        Assert.Single(audit, a => a.Action == HealthWatch.ProblemAction);
        var cleared = Assert.Single(audit, a => a.Action == HealthWatch.ClearedAction);
        Assert.Null(AlertWatcher.Classify(cleared));

        // Back within the hour, it shows again but isn't alerted again.
        await again.ObserveAsync("h1", facts, Snapshot(Container(ContainerState.Restarting)), Ct);
        await again.ObserveAsync("h1", facts, Snapshot(Container(ContainerState.Restarting)), Ct);
        Assert.Single(again.Problems("h1"));
        audit = await AgentTestHost.WithDbAsync(factory, db => db.Audit.AsNoTracking().ToListAsync(Ct));
        Assert.Single(audit, a => a.Action == HealthWatch.ProblemAction);
    }

    [Fact]
    public void A_new_container_under_the_same_name_starts_again_even_with_a_higher_restart_count()
    {
        var (track, _) = HealthWatch.Step(null, Container(restarts: 0), T0);
        (track, var problems) = HealthWatch.Step(track, Container(restarts: 5, id: "new"), T0.AddMinutes(5));
        Assert.Empty(problems);
        Assert.Single(track.Restarts);
    }

    [Fact]
    public void Restart_samples_stay_bounded_however_often_it_is_refreshed()
    {
        HealthWatch.Track? track = null;
        for (var i = 0; i < 100; i++)
        {
            (track, _) = HealthWatch.Step(track, Container(restarts: 1), T0.AddSeconds(i));
        }

        Assert.Single(track!.Restarts);
        for (var i = 0; i < 100; i++)
        {
            (track, _) = HealthWatch.Step(track, Container(restarts: 2 + i), T0.AddSeconds(100 + i));
        }

        Assert.Equal(HealthWatch.MaxSamples, track.Restarts.Count);
    }

    [Fact]
    public async Task Fifty_containers_failing_at_once_are_one_alert_and_removing_the_host_drops_its_history()
    {
        await using var factory = new RiggingFactory();
        using var watch = new HealthWatch(factory.Services.GetRequiredService<IServiceScopeFactory>(), new Fixed(T0));
        var facts = new HostFacts("1.0", "linux", "x64", "27.0", null, null, T0);
        var down = Snapshot([.. Enumerable.Range(1, 50).Select(i => Container(ContainerState.Restarting, id: $"id{i}", name: $"app{i:00}"))]);

        await watch.ObserveAsync("h1", facts, down, Ct);
        await watch.ObserveAsync("h1", facts, down, Ct);

        var entry = await AgentTestHost.WithDbAsync(factory, db => db.Audit.AsNoTracking().SingleAsync(a => a.Action == HealthWatch.ProblemAction, Ct));
        var alert = AlertWatcher.Classify(entry)!;
        Assert.StartsWith("h1: 50 containers need attention: app01 keeps restarting, app02 keeps restarting", alert.Text, StringComparison.Ordinal);
        Assert.Contains("app50 keeps restarting", entry.Details, StringComparison.Ordinal);

        await AgentTestHost.WithDbAsync(factory, async db =>
        {
            db.Hosts.Add(new AgentHost { Id = "h1", Name = "nas", AgentSigningKey = "k", Fingerprint = "f", PairedAt = T0 });
            return await db.SaveChangesAsync(Ct);
        });
        Assert.True(await AgentTestHost.WithDbAsync(factory, db => factory.Services.GetRequiredService<Hosts>().RemoveAsync(db, 1, "h1", null, Ct)));

        // A refresh that was already under way doesn't write it back.
        await watch.ObserveAsync("h1", facts, down, Ct);
        Assert.False(await AgentTestHost.WithDbAsync(factory, db => db.Settings.AnyAsync(s => s.Key == HealthWatch.KeyPrefix + "h1", Ct)));
    }

    [Fact]
    public async Task Low_memory_only_counts_after_two_low_readings_in_a_row()
    {
        await using var factory = new RiggingFactory();
        using var watch = new HealthWatch(factory.Services.GetRequiredService<IServiceScopeFactory>(), new Fixed(T0));
        var low = new HostFacts("1.0", "linux", "x64", "27.0", null, null, T0) with { Health = new HostHealth([], 1000, 20, null, null) };
        var fine = low with { Health = new HostHealth([], 1000, 500, null, null) };

        await watch.ObserveAsync("h1", low, Snapshot(), Ct);
        Assert.False(watch.MemoryConfirmed("h1"));
        Assert.DoesNotContain(HostHealthCheck.Problems(low, null, true, watch.MemoryConfirmed("h1")), i => i.Key == "memory");
        await watch.ObserveAsync("h1", low, Snapshot(), Ct);
        Assert.True(watch.MemoryConfirmed("h1"));
        Assert.Contains(HostHealthCheck.Problems(low, null, true, watch.MemoryConfirmed("h1")), i => i.Key == "memory");
        await watch.ObserveAsync("h1", fine, Snapshot(), Ct);
        Assert.False(watch.MemoryConfirmed("h1"));
    }

    private sealed class Fixed(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static InventorySnapshot Snapshot(params ContainerInfo[] containers) => new(T0, containers);

    private static ContainerInfo Container(
        ContainerState state = ContainerState.Running, HealthState health = HealthState.None, string policy = "unless-stopped",
        long? exit = null, int restarts = 0, bool oom = false, DateTimeOffset? finished = null, string id = "id", string name = "web", bool inspected = true) =>
        new(id, name, state, health, policy, T0.AddDays(-1), new ImageInfo("x", null), null, [], [], [], [],
            new Dictionary<string, string>(), new RiskFlags(false, false, false, false, false, []), exit,
            Runtime: inspected ? new ContainerRuntime(restarts, oom, null, finished) : null, Inspected: inspected);
}
