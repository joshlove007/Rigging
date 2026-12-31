using Rigging.Agent.Docker;
using Rigging.Agent.Jobs;
using Rigging.Agent.Stacks;
using Rigging.Contracts;

namespace Rigging.Tests.Stacks;

/// <summary>Start, stop and restart: the harness is <see cref="StackOperationsTests"/>'s.</summary>
public sealed partial class StackOperationsTests
{
    private readonly FakeWrites _writes = new();
    private AgentJobs? _jobs;

    private StackOperations Writer() => new(new FakeOperations(() => _containers), _ => Task.FromResult(_arcane),
        new ProjectRegistry(_state, _store), _settings, _store, _alerts, _ => Task.FromResult(_probe), _time)
    {
        ReadFile = path => _files.TryGetValue(path, out var text) ? System.Text.Encoding.UTF8.GetBytes(text) : null,
        FileExists = path => _files.ContainsKey(path),
        FolderExists = _ => true,
        Writes = _writes,
        Jobs = _jobs ??= new AgentJobs(TextWriter.Null, _time),
        DependencyPoll = TimeSpan.FromMilliseconds(5),
    };

    // Writes on, immich adopted, the server depending on the database being healthy.
    private async Task<StackOperations> ReadyAsync(string dependsOn = "db:service_healthy:false")
    {
        _containers[0] = With(_containers[0], labels: new() { ["com.docker.compose.depends_on"] = dependsOn });
        await AllowFolder();
        await WidenAsync(StackSettingKinds.WritesOn, "");
        var ops = Writer();
        Assert.True((await AdoptAsync(ops)).Ok);
        await _alerts.Sending;
        _mail.Sent.Clear();
        return ops;
    }

    // A record whose checked properties can't be set afterwards, so a new one.
    private static ContainerInfo With(
        ContainerInfo c, ContainerState? state = null, HealthState? health = null, long? exit = null, Dictionary<string, string>? labels = null) =>
        new(c.Id, c.Name, state ?? c.State, health ?? c.Health, c.RestartPolicy, c.Created, c.Image, c.Compose, c.Ports, c.Networks,
            c.Mounts, c.LabelKeys, labels ?? c.AllowedLabels, c.Risk, exit ?? c.ExitCode);

    private static Task<StackReply> DoAsync(StackOperations ops, string op, string? plan = null, string? service = null) =>
        ops.LifecycleAsync(op, new StackArgs("immich", plan, service, "admin"), TestContext.Current.CancellationToken);

    private static async Task<StackReply> ApproveAsync(StackOperations ops, string op, string? service = null)
    {
        var plan = await DoAsync(ops, op, service: service);
        Assert.True(plan.Plan is not null, plan.Message);
        return await DoAsync(ops, op, plan.Plan!.Hash, service);
    }

    private void SetState(ContainerState state)
    {
        for (var i = 0; i < _containers.Count; i++)
        {
            _containers[i] = With(_containers[i], state);
        }
    }

    [Fact]
    public async Task Stopping_goes_from_the_dependents_down_and_is_journalled_and_alerted()
    {
        var ops = await ReadyAsync();
        var plan = await DoAsync(ops, AgentOps.StackStop);
        Assert.Equal(["Stops immich-server, then immich-db. Containers and volumes stay."], plan.Plan!.Steps);
        Assert.Equal(_time.GetUtcNow() + StackOperations.PlanLifetime, plan.Plan.ExpiresAt);
        Assert.Empty(_writes.Made);

        var done = await DoAsync(ops, AgentOps.StackStop, plan.Plan.Hash);
        Assert.True(done.Ok, done.Message);
        Assert.Equal("Stopped immich-server, immich-db.", done.Message);
        Assert.Equal([(ContainerWrite.Stop, ServerId), (ContainerWrite.Stop, DbId)], _writes.Made);
        var lines = new StackJournal(_state).Recent();
        Assert.Equal(["start", "step-start", "step-end", "step-start", "step-end", "end"], lines.Select(l => l.Kind));
        Assert.All(lines, l => Assert.Equal((plan.Plan.Hash, AgentOps.StackStop, "immich"), (l.Plan, l.Op, l.Project)));
        await _alerts.Sending;
        var alert = Assert.Single(_mail.Sent);
        Assert.Contains($"stopped immich on this host (2 of 2 containers), plan {plan.Plan.Hash[..8]}, asked by admin", alert.Text, StringComparison.Ordinal);

        // Approved once.
        Assert.Equal(StackCodes.Expired, (await DoAsync(ops, AgentOps.StackStop, plan.Plan.Hash)).Code);
        Assert.Equal(2, _writes.Made.Count);
    }

    [Fact]
    public async Task Starting_takes_dependencies_first_and_waits_for_their_health()
    {
        var ops = await ReadyAsync();
        SetState(ContainerState.Exited);
        var plan = await DoAsync(ops, AgentOps.StackStart);
        Assert.Equal(["Starts immich-db, then immich-server.", "immich-server waits for db to be healthy first."], plan.Plan!.Steps);
        // The database runs once started, but isn't healthy for a little while.
        _writes.After = (write, id) =>
        {
            if (id == DbId)
            {
                _containers[1] = With(_containers[1], ContainerState.Running, HealthState.Starting);
                _ = Task.Delay(100).ContinueWith(_ => _containers[1] = With(_containers[1], health: HealthState.Healthy), TaskScheduler.Default);
            }
            else
            {
                Assert.Equal(HealthState.Healthy, _containers[1].Health);
            }
        };
        var done = await DoAsync(ops, AgentOps.StackStart, plan.Plan.Hash);
        Assert.True(done.Ok, done.Message);
        Assert.Equal([(ContainerWrite.Start, DbId), (ContainerWrite.Start, ServerId)], _writes.Made);

        // Nothing left to start.
        SetState(ContainerState.Running);
        var again = await DoAsync(ops, AgentOps.StackStart);
        Assert.True(again.Ok);
        Assert.Null(again.Plan);
    }

    [Theory]
    [InlineData("writes off")]
    [InlineData("released")]
    [InlineData("protected")]
    public async Task Withdrawing_during_a_health_wait_stops_the_plan_before_the_next_start(string how)
    {
        var ops = await ReadyAsync();
        SetState(ContainerState.Exited);
        _writes.After = (_, _) =>
        {
            _containers[1] = With(_containers[1], ContainerState.Running, HealthState.Starting);
            _ = Task.Run(async () =>
            {
                await Task.Delay(100);
                if (how == "writes off")
                {
                    Assert.True(_settings.Apply(new(StackSettingKinds.WritesOff, "")).Ok);
                }
                else if (how == "protected")
                {
                    Assert.True(_settings.Apply(new(StackSettingKinds.AddProtected, "postgres")).Ok);
                }
                else
                {
                    var release = await ops.ReleaseAsync(new("immich"));
                    Assert.True((await ops.ReleaseAsync(new("immich", release.Plan!.Hash))).Ok);
                }

                _containers[1] = With(_containers[1], health: HealthState.Healthy);
            });
        };
        var done = await ApproveAsync(ops, AgentOps.StackStart);
        Assert.False(done.Ok);
        Assert.Equal("Stopped before immich-server: Rigging may no longer change immich.", done.Message);
        Assert.Equal([(ContainerWrite.Start, DbId)], _writes.Made);
    }

    [Fact]
    public async Task A_failed_one_shot_step_stops_the_plan_before_what_needs_it()
    {
        var ops = await ReadyAsync("db:service_completed_successfully:false");
        SetState(ContainerState.Exited);
        _writes.After = (_, _) => _containers[1] = With(_containers[1], ContainerState.Exited, exit: 1);
        var done = await ApproveAsync(ops, AgentOps.StackStart);
        Assert.False(done.Ok);
        Assert.Equal("Stopped before immich-server: db failed.", done.Message);
        Assert.Equal([(ContainerWrite.Start, DbId)], _writes.Made);
    }

    [Fact]
    public async Task Nothing_is_changed_while_writes_are_off_and_turning_them_off_stops_a_running_plan()
    {
        var ops = await ReadyAsync();
        Assert.True(_settings.Apply(new(StackSettingKinds.WritesOff, "")).Ok);
        Assert.Equal(StackCodes.WritesOff, (await DoAsync(ops, AgentOps.StackStop)).Code);
        Assert.False((await ops.StatusAsync(TestContext.Current.CancellationToken)).WritesOn);

        // On again only after its warning and 15 minutes.
        var asked = _settings.Apply(new(StackSettingKinds.WritesOn, ""));
        Assert.True(asked.Ok, asked.Message);
        await _alerts.Sending;
        Assert.Equal(StackCodes.WritesOff, (await DoAsync(ops, AgentOps.StackStop)).Code);
        _time.Advance(HostControlSettings.CoolDown);
        _writes.After = (_, _) => _settings.Apply(new(StackSettingKinds.WritesOff, ""));
        var done = await ApproveAsync(ops, AgentOps.StackStop);
        Assert.False(done.Ok);
        Assert.Contains("Stopped before immich-db", done.Message, StringComparison.Ordinal);
        Assert.Single(_writes.Made);
    }

    [Fact]
    public async Task A_plan_expires_and_one_made_for_something_else_is_refused()
    {
        var ops = await ReadyAsync();
        var stop = (await DoAsync(ops, AgentOps.StackStop)).Plan!;
        Assert.Equal(StackCodes.Expired, (await DoAsync(ops, AgentOps.StackRestart, stop.Hash)).Code);
        Assert.Equal(StackCodes.Expired, (await DoAsync(ops, AgentOps.StackStop, new string('0', 64))).Code);
        _time.Advance(StackOperations.PlanLifetime);
        Assert.Equal(StackCodes.Expired, (await DoAsync(ops, AgentOps.StackStop, stop.Hash)).Code);

        // What it was made from moved: one container has stopped by itself since.
        var fresh = (await DoAsync(ops, AgentOps.StackStop)).Plan!;
        _containers[1] = With(_containers[1], ContainerState.Exited);
        var moved = await DoAsync(ops, AgentOps.StackStop, fresh.Hash);
        Assert.Equal(StackCodes.BasisMoved, moved.Code);
        Assert.Equal(["Stops immich-server. Containers and volumes stay."], moved.Plan!.Steps);
        Assert.Empty(_writes.Made);
    }

    [Fact]
    public async Task Changed_files_or_recreated_containers_are_refused_until_accepted()
    {
        var ops = await ReadyAsync();
        var plan = (await DoAsync(ops, AgentOps.StackStop)).Plan!;
        _files[ComposePath] += "# changed\n";
        _files[Folder + "/immich/compose.override.yaml"] = "services: {}\n";
        var refused = await DoAsync(ops, AgentOps.StackStop, plan.Hash);
        Assert.Equal(StackCodes.BasisMoved, refused.Code);
        Assert.Contains("compose.override.yaml was added", refused.Message, StringComparison.Ordinal);
        Assert.Contains("compose.yaml changed", refused.Message, StringComparison.Ordinal);

        _containers[1] = Container(new string('c', 64), "immich-db", "db", "postgres:16");
        var status = await ops.StatusAsync(TestContext.Current.CancellationToken);
        var changes = Assert.Single(status.Projects).Changes!;
        Assert.Contains("service db's containers were recreated", changes);
        Assert.Empty(_writes.Made);

        var accept = await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.Contains("Changed: service db's containers were recreated.", accept.Plan!.Steps);
        Assert.True((await ops.AdoptAsync(new("immich", accept.Plan.Hash), TestContext.Current.CancellationToken)).Ok);
        Assert.Empty(Assert.Single((await ops.StatusAsync(TestContext.Current.CancellationToken)).Projects).Changes!);
        Assert.True((await ApproveAsync(ops, AgentOps.StackStop)).Ok);
    }

    [Fact]
    public async Task Arcane_listing_the_project_refuses_and_it_needs_a_look_even_after()
    {
        var ops = await ReadyAsync();
        _arcane = new(true, [new ArcaneProject("1", "immich", "running", 2, 2)]);
        Assert.Equal(StackCodes.ExecutorIsArcane, (await DoAsync(ops, AgentOps.StackStop)).Code);
        Assert.Equal(StackExecutors.NeedsALook, new ProjectRegistry(_state, _store).Find("immich")!.Executor);

        _arcane = new(false, []);
        Assert.Equal(StackCodes.BasisMoved, (await DoAsync(ops, AgentOps.StackStop)).Code);
        var accept = (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Plan!;
        Assert.True((await ops.AdoptAsync(new("immich", accept.Hash), TestContext.Current.CancellationToken)).Ok);
        Assert.True((await ApproveAsync(ops, AgentOps.StackStop)).Ok);
    }

    [Fact]
    public async Task A_protected_or_unadopted_project_is_refused_journalled_and_alerted_once_in_ten_minutes()
    {
        var ops = await ReadyAsync();
        var plan = (await DoAsync(ops, AgentOps.StackStop)).Plan!;
        Assert.True(_settings.Apply(new(StackSettingKinds.AddProtected, "postgres")).Ok);
        await _alerts.Sending;
        _mail.Sent.Clear();
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(StackCodes.Protected, (await DoAsync(ops, AgentOps.StackStop, plan.Hash)).Code);
        }

        await _alerts.Sending;
        Assert.Contains("refused to stop immich", Assert.Single(_mail.Sent).Text, StringComparison.Ordinal);
        Assert.Single(new StackJournal(_state).Recent(), l => l is { Kind: "refused", Result: StackCodes.Protected });

        // Made-up names count as one, however many are tried.
        _mail.Sent.Clear();
        foreach (var name in new[] { "vaultwarden", "made-up", "another" })
        {
            var other = await ops.LifecycleAsync(AgentOps.StackStop, new StackArgs(name, new string('1', 64)), TestContext.Current.CancellationToken);
            Assert.Equal(StackCodes.NotAdopted, other.Code);
        }

        await _alerts.Sending;
        Assert.Single(_mail.Sent);
        Assert.Empty(_writes.Made);
    }

    [Fact]
    public async Task Thirty_writes_in_ten_minutes_and_a_restarted_agent_remembers_them()
    {
        var ops = await ReadyAsync();
        for (var i = 0; i < WriteBudget.Limit / 2; i++)
        {
            var done = await ApproveAsync(ops, AgentOps.StackRestart);
            Assert.True(done.Ok, done.Message);
        }

        Assert.Equal(StackCodes.RateLimited, (await ApproveAsync(ops, AgentOps.StackRestart)).Code);
        Assert.Equal(StackCodes.RateLimited, (await ApproveAsync(Writer(), AgentOps.StackRestart)).Code);
        Assert.Equal(WriteBudget.Limit, _writes.Made.Count);
        _time.Advance(WriteBudget.Window);
        Assert.True((await ApproveAsync(ops, AgentOps.StackRestart)).Ok);
    }

    [Fact]
    public void The_allowance_counts_a_write_from_when_it_is_sent()
    {
        var budget = new WriteBudget(new StackJournal(_state), _time);
        Assert.True(budget.TryTake(WriteBudget.Limit));
        // A plan that waits keeps what it took, however long.
        _time.Advance(WriteBudget.Window * 2);
        Assert.False(budget.TryTake(1));
        for (var i = 0; i < WriteBudget.Limit; i++)
        {
            budget.Sent();
        }

        _time.Advance(WriteBudget.Window - TimeSpan.FromSeconds(1));
        Assert.False(budget.TryTake(1));
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.True(budget.TryTake(1));
        budget.Return(1);
        Assert.True(budget.TryTake(WriteBudget.Limit));
    }

    [Fact]
    public async Task A_refused_write_fails_the_job_and_says_why()
    {
        var ops = await ReadyAsync();
        _writes.Answer = new(WriteOutcome.Blocked);
        var done = await ApproveAsync(ops, AgentOps.StackRestart);
        Assert.False(done.Ok);
        Assert.Contains("socket proxy", done.Message, StringComparison.Ordinal);
        Assert.Single(_writes.Made);
        await _alerts.Sending;
        Assert.Contains("stopped after 0 of 2", Assert.Single(_mail.Sent).Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task One_service_alone_and_one_off_containers_are_left_be()
    {
        var ops = await ReadyAsync();
        _containers.Add(With(Container(new string('d', 64), "immich-server-run-1", "server", "ghcr.io/immich-app/immich-server:v1.120"),
            labels: new() { ["com.docker.compose.oneoff"] = "True" }));
        var plan = await DoAsync(ops, AgentOps.StackStop, service: "server");
        Assert.Equal(["Stops immich-server. Containers and volumes stay."], plan.Plan!.Steps);
        Assert.True((await DoAsync(ops, AgentOps.StackStop, plan.Plan.Hash, "server")).Ok);
        Assert.Equal([(ContainerWrite.Stop, ServerId)], _writes.Made);
        Assert.Equal(StackCodes.NotAllowed, (await DoAsync(ops, AgentOps.StackStop, service: "nope")).Code);
    }

    private sealed class FakeWrites : IContainerWrites
    {
        public List<(ContainerWrite Write, string Id)> Made { get; } = [];
        public WriteAnswer Answer { get; set; } = new(WriteOutcome.Done);
        public Action<ContainerWrite, string>? After { get; set; }

        public Task<WriteAnswer> WriteAsync(ContainerWrite write, string id, CancellationToken ct)
        {
            Made.Add((write, id));
            After?.Invoke(write, id);
            return Task.FromResult(Answer);
        }
    }
}
