using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Alerts;
using Rigging.Web.Health;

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
              "State": { "Status": "running", "OOMKilled": true, "StartedAt": "2026-12-31T11:59:00.5Z", "FinishedAt": "0001-01-01T00:00:00Z" }
            }
            """, DockerJson.Default.DockerContainer)!;

        var runtime = ContainerMapper.Map(container, new Dictionary<string, DockerVolume>(), null).Runtime!;

        Assert.Equal((4, true), (runtime.RestartCount, runtime.OomKilled));
        Assert.Equal(new DateTimeOffset(2026, 12, 31, 11, 59, 0, 500, TimeSpan.Zero), runtime.StartedAt);
        Assert.Null(runtime.FinishedAt);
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

    [Theory]
    [InlineData("always", 0L, true)]
    [InlineData("on-failure", 1L, true)]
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
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static InventorySnapshot Snapshot(params ContainerInfo[] containers) => new(T0, containers);

    private static ContainerInfo Container(
        ContainerState state = ContainerState.Running, HealthState health = HealthState.None, string policy = "unless-stopped",
        long? exit = null, int restarts = 0, bool oom = false, DateTimeOffset? finished = null) =>
        new("id", "web", state, health, policy, T0.AddDays(-1), new ImageInfo("x", null), null, [], [], [], [],
            new Dictionary<string, string>(), new RiskFlags(false, false, false, false, false, []), exit,
            Runtime: new ContainerRuntime(restarts, oom, null, finished));
}
