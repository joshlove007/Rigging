using System.Net;
using System.Text.Json.Nodes;
using Rigging.Agent.Channel;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Agent.Jobs;
using Rigging.Agent.Stacks;
using Rigging.Contracts;
using Rigging.Web.Images;

namespace Rigging.Tests.Stacks;

/// <summary>Apply and roll back: the harness is <see cref="StackOperationsTests"/>'s.</summary>
public sealed partial class StackOperationsTests
{
    private static readonly string OldDigest = "sha256:" + new string('1', 64);
    private static readonly string NewDigest = "sha256:" + new string('2', 64);
    private static readonly string DbDigest = "sha256:" + new string('3', 64);
    private const string ServerRepo = "ghcr.io/immich-app/immich-server";
    private const string DbRepo = "docker.io/library/postgres";
    private const string DataFolder = Folder + "/immich/data";

    private readonly FakeDocker _docker = new();
    private readonly Registry _registry = new();
    private FakeCompose? _compose;
    private HealthState _newHealth = HealthState.None;
    private string _bad = "server-new";
    private bool _stepEnds = true;
    private Action? _looking;
    private int _stepExit;
    private TimeSpan _updateLimit = TimeSpan.FromMinutes(90);
    private HealthState _stepHealth = HealthState.None;
    private Func<string, bool>? _read;

    private static string Rendered() => $$$"""
        {
          "name": "immich",
          "services": {
            "db": {
              "command": null, "entrypoint": null, "image": "postgres:16", "networks": { "default": null },
              "volumes": [ { "type": "bind", "source": "{{{DataFolder}}}", "target": "/data", "bind": { "create_host_path": true } } ]
            },
            "server": {
              "command": null, "entrypoint": null, "image": "ghcr.io/immich-app/immich-server:v1.120",
              "depends_on": { "db": { "condition": "service_healthy", "required": true } },
              "environment": { "DB_PASSWORD": "CanarySecret$$1" },
              "networks": { "default": null },
              "volumes": [ { "type": "bind", "source": "{{{DataFolder}}}", "target": "/data", "bind": { "create_host_path": true } } ]
            }
          },
          "networks": { "default": { "name": "immich_default", "ipam": {} } }
        }
        """;

    private StackOperations Updater()
    {
        _compose ??= new FakeCompose(this);
        _docker.Reading = key => _read?.Invoke(key);
        return new(new FakeOperations(() => _containers)
            {
                Networks = [new(DefaultNetwork, "immich_default")],
                HostNetworks = [new("immich_default", []), new("bridge", [])],
                // Each look at a container is ten seconds on the agent's clock.
                Asked = () =>
                {
                    _time.Advance(TimeSpan.FromSeconds(10));
                    _looking?.Invoke();
                },
                Read = key => _read?.Invoke(key) == true,
            }, _ => Task.FromResult(_arcane),
            new ProjectRegistry(_state, _store), _settings, _store, _alerts, _ => Task.FromResult(_probe), _time)
        {
            ReadFile = path => _files.TryGetValue(path, out var text) ? System.Text.Encoding.UTF8.GetBytes(text) : null,
            FileExists = path => _files.ContainsKey(path),
            FolderExists = _ => true,
            Writes = _writes,
            Jobs = _jobs ??= new AgentJobs(TextWriter.Null, _time),
            DependencyPoll = TimeSpan.FromMilliseconds(2),
            UpdateJobLimit = _updateLimit,
            Compose = _compose,
            Docker = _docker,
            Registries = new RegistryChecker(_registry, _time),
            HostId = "host-1",
        };
    }

    // Writes and updates on, immich adopted with both services running; the server's tag has moved on.
    private async Task<StackOperations> UpdatableAsync(Action? arrange = null)
    {
        _containers =
        [
            Container(ServerId, "immich-server", "server", "ghcr.io/immich-app/immich-server:v1.120"),
            Container(DbId, "immich-db", "db", "postgres:16"),
        ];
        _docker.Has("server-old", ServerRepo, OldDigest);
        _docker.Has("db", DbRepo, DbDigest);
        _docker.Runs(ServerId, "server-old");
        _docker.Runs(DbId, "db");
        _docker.Registry(ServerRepo, NewDigest, "server-new");
        _registry.Tags["/v2/immich-app/immich-server/manifests/v1.120"] = NewDigest;
        _registry.Tags["/v2/library/postgres/manifests/16"] = DbDigest;
        _writes.After = (write, id) =>
        {
            if (write == ContainerWrite.Start && _containers.FindIndex(c => c.Id == id) is var at and >= 0)
            {
                var c = _containers[at];
                var bad = _docker.ImageOf(id) == _bad;
                var ends = c.RestartPolicy == "no" && _stepEnds;
                _containers[at] = new(c.Id, c.Name, ends ? ContainerState.Exited : ContainerState.Running,
                    ends ? _stepHealth : bad ? _newHealth : HealthState.None, c.RestartPolicy, c.Created, c.Image, c.Compose, c.Ports, c.Networks, c.Mounts,
                    c.LabelKeys, c.AllowedLabels, c.Risk, ends ? _stepExit : null,
                    Runtime: new ContainerRuntime(0, false, null, null));
            }
        };
        arrange?.Invoke();
        await AllowFolder();
        await WidenAsync(StackSettingKinds.WritesOn, "");
        await WidenAsync(StackSettingKinds.UpdatesOn, "");
        var ops = Updater();
        Assert.True((await AdoptAsync(ops)).Ok);
        await _alerts.Sending;
        _mail.Sent.Clear();
        return ops;
    }

    private static Task<StackReply> UpdateAsync(
        StackOperations ops, string? plan = null, string op = AgentOps.StackApply, string? service = null, bool anyway = false, bool keep = false) =>
        ops.UpdateAsync(op, new StackArgs("immich", plan, service, "admin", anyway, keep), TestContext.Current.CancellationToken);

    private async Task<StackReply> FinishedAsync(StackReply reply)
    {
        if (reply.Job is not { } job)
        {
            return reply;
        }

        var result = await _jobs!.WaitAsync(job, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        await _alerts.Sending;
        return new StackReply(result.State == JobStates.Succeeded, result.Message!, Plan: reply.Plan, Job: job);
    }

    private RegistryEntry Immich() => new ProjectRegistry(_state, _store).Find("immich")!;

    [Fact]
    public async Task Updating_pulls_the_tags_new_digest_and_recreates_only_what_changed_from_what_was_checked()
    {
        var ops = await UpdatableAsync();
        var plan = await UpdateAsync(ops);
        Assert.True(plan.Plan is not null, plan.Message);
        Assert.False(plan.Plan.NeedsAnyway);
        Assert.Contains($"Updates server from {OldDigest[..19]} to {NewDigest[..19]} of ghcr.io/immich-app/immich-server:v1.120.", plan.Plan.Steps);
        Assert.Contains(plan.Plan.Steps, s => s.Contains("docker compose pull", StringComparison.Ordinal));
        Assert.Empty(_docker.Pulled);
        Assert.DoesNotContain("Canary", string.Join(" ", plan.Plan.Steps), StringComparison.Ordinal);

        var done = await FinishedAsync(await UpdateAsync(ops, plan.Plan.Hash));
        Assert.True(done.Ok, done.Message);
        Assert.Equal("Updated server.", done.Message);
        Assert.Equal([(ServerRepo, NewDigest)], _docker.Pulled);

        var doc = JsonNode.Parse(_compose!.Applied.Single())!;
        var server = doc["services"]!["server"]!;
        Assert.Equal($"ghcr.io/immich-app/immich-server:v1.120@{NewDigest}", server["image"]!.GetValue<string>());
        Assert.Equal("CanarySecret$$1", server["environment"]!["DB_PASSWORD"]!.GetValue<string>());
        Assert.Equal("true", server["labels"]!["io.rigging.managed"]!.GetValue<string>());
        Assert.Equal(DataFolder, server["volumes"]![0]!["source"]!.GetValue<string>());
        Assert.False(Directory.Exists(_compose.Copy), "the copy Compose read is removed");
        Assert.Equal("sha256:" + plan.Plan.Hash, server["labels"]!["io.rigging.plan"]!.GetValue<string>());
        Assert.Equal(ComposePath, server["labels"]!["io.rigging.files"]!.GetValue<string>());
        // The database isn't recreated: it's only there for what names it.
        Assert.Equal("none", doc["services"]!["db"]!["network_mode"]!.GetValue<string>());
        Assert.True(doc["networks"]!["default"]!["external"]!.GetValue<bool>());
        Assert.Equal(["server"], _compose.Recreated.Single());
        Assert.Contains(DbId, _containers.Select(c => c.Id));

        var entry = Immich().Services.Single(s => s.Name == "server");
        Assert.Equal((NewDigest, OldDigest), (entry.Digest, entry.PreviousDigest));
        Assert.Equal([_containers.Single(c => c.Compose!.Service == "server").Id], entry.ContainerIds);
        var alert = Assert.Single(_mail.Sent);
        Assert.Contains("updated immich on this host", alert.Text, StringComparison.Ordinal);
        Assert.Equal("end", new StackJournal(_state).Recent()[^1].Kind);
        // Neither the journal nor anything else in the state folder holds the project's settings.
        foreach (var file in Directory.EnumerateFiles(_state, "*", SearchOption.AllDirectories))
        {
            Assert.DoesNotContain("CanarySecret", File.ReadAllText(file), StringComparison.Ordinal);
        }

        // Still adopted and unchanged, so the next change isn't refused; and there's now something to go back to.
        var back = await UpdateAsync(ops, op: AgentOps.StackRollback);
        Assert.True(back.Plan is not null, back.Message);
        var returned = await FinishedAsync(await UpdateAsync(ops, back.Plan.Hash, AgentOps.StackRollback));
        Assert.True(returned.Ok, returned.Message);
        Assert.Equal(OldDigest, Immich().Services.Single(s => s.Name == "server").Digest);
    }

    [Fact]
    public async Task A_new_version_that_isnt_healthy_goes_back_by_itself()
    {
        var ops = await UpdatableAsync();
        _newHealth = HealthState.Unhealthy;
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("is unhealthy", done.Message, StringComparison.Ordinal);
        Assert.Contains("went back to the version before", done.Message, StringComparison.Ordinal);
        Assert.Equal(2, _compose!.Applied.Count);
        var server = _containers.Single(c => c.Compose!.Service == "server");
        Assert.Equal((ContainerState.Running, "server-old"), (server.State, _docker.ImageOf(server.Id)));
        var entry = Immich().Services.Single(s => s.Name == "server");
        Assert.Equal((OldDigest, (string?)null), (entry.Digest, entry.PreviousDigest));
        Assert.Contains("went back", Assert.Single(_mail.Sent).Text, StringComparison.Ordinal);
        Assert.Contains("no earlier version", (await UpdateAsync(ops, op: AgentOps.StackRollback)).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_version_that_changes_data_is_left_in_place_when_it_fails()
    {
        var ops = await UpdatableAsync();
        _newHealth = HealthState.Unhealthy;
        var plan = (await UpdateAsync(ops, keep: true)).Plan!;
        Assert.Contains(plan.Steps, s => s.Contains("changes its data", StringComparison.Ordinal));
        // The choice is part of what was approved.
        Assert.Equal(StackCodes.Expired, (await UpdateAsync(ops, plan.Hash)).Code);

        plan = (await UpdateAsync(ops, keep: true)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, keep: true));
        Assert.False(done.Ok);
        Assert.Contains("left as they are", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose!.Applied);
        var entry = Immich().Services.Single(s => s.Name == "server");
        Assert.Equal((NewDigest, OldDigest), (entry.Digest, entry.PreviousDigest));
    }

    [Fact]
    public async Task One_still_starting_when_the_time_is_up_is_left_rather_than_rolled_back()
    {
        var ops = await UpdatableAsync();
        _newHealth = HealthState.Starting;
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("still starting after 3 minutes", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose!.Applied);
        Assert.Equal(NewDigest, Immich().Services.Single(s => s.Name == "server").Digest);
    }

    [Fact]
    public async Task A_container_keeping_files_outside_its_volumes_needs_update_anyway()
    {
        var ops = await UpdatableAsync();
        _registry.Tags["/v2/library/postgres/manifests/16"] = NewDigest;
        _docker.Registry(DbRepo, NewDigest, "db-new");
        var plan = (await UpdateAsync(ops, service: "db")).Plan!;
        Assert.True(plan.NeedsAnyway);
        Assert.Contains(plan.Steps, s => s.Contains("/var/lib/extra.db", StringComparison.Ordinal));

        var refused = await UpdateAsync(ops, plan.Hash, service: "db");
        Assert.False(refused.Ok);
        Assert.Contains("Update anyway", refused.Message, StringComparison.Ordinal);
        Assert.Empty(_docker.Pulled);

        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, service: "db", anyway: true));
        Assert.True(done.Ok, done.Message);
        Assert.Equal(["db"], _compose!.Recreated.Single());
    }

    [Fact]
    public async Task Updates_have_a_switch_of_their_own_that_writes_off_clears()
    {
        var ops = await UpdatableAsync();
        Assert.True(_settings.Apply(new(StackSettingKinds.UpdatesOff)).Ok);
        var off = await UpdateAsync(ops);
        Assert.Equal(StackCodes.WritesOff, off.Code);

        await WidenAsync(StackSettingKinds.UpdatesOn, "");
        Assert.True(_settings.Current().UpdatesOn);
        Assert.True(_settings.Apply(new(StackSettingKinds.WritesOff)).Ok);
        Assert.False(_settings.Current().UpdatesOn);
        var refused = _settings.Apply(new(StackSettingKinds.UpdatesOn));
        Assert.False(refused.Ok);
        await WidenAsync(StackSettingKinds.WritesOn, "");
        Assert.False(_settings.Current().UpdatesOn);
        Assert.Empty(_docker.Pulled);
    }

    [Theory]
    [InlineData("\"image\": \"ghcr.io/immich-app/immich-server:v1.120\",", "\"image\": \"ghcr.io/other/immich-server:v1\",", "only updates within the same image")]
    [InlineData("\"DB_PASSWORD\": \"CanarySecret$$1\"", "\"DB_PASSWORD\": null", "with no value")]
    public async Task A_change_in_what_the_files_give_is_refused(string was, string becomes, string why)
    {
        var ops = await UpdatableAsync();
        _compose!.Rendered = Rendered().Replace(was, becomes, StringComparison.Ordinal);
        var reply = await UpdateAsync(ops);
        Assert.False(reply.Ok);
        Assert.Contains(why, reply.Message, StringComparison.Ordinal);
        Assert.Null(reply.Plan);
        Assert.DoesNotContain("Canary", reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_variable_compose_couldnt_fill_stops_the_update()
    {
        var ops = await UpdatableAsync();
        _compose!.Errors = "time=\"2027-01-02T00:00:00Z\" level=warning msg=\"The \\\"PUID\\\" variable is not set. Defaulting to a blank string.\"";
        var reply = await UpdateAsync(ops);
        Assert.False(reply.Ok);
        Assert.Contains("PUID, not set in .env", reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Nothing_to_update_and_a_file_changed_since_adoption_are_said_without_a_plan()
    {
        var ops = await UpdatableAsync();
        _registry.Tags["/v2/immich-app/immich-server/manifests/v1.120"] = OldDigest;
        var reply = await UpdateAsync(ops);
        Assert.True(reply.Ok, reply.Message);
        Assert.Contains("up to date", reply.Message, StringComparison.Ordinal);

        _files[ComposePath] += "# changed\n";
        Assert.Equal(StackCodes.BasisMoved, (await UpdateAsync(ops)).Code);
        Assert.Empty(_docker.Pulled);
    }

    [Fact]
    public async Task A_registry_that_moves_on_after_the_plan_changes_nothing_in_it()
    {
        var ops = await UpdatableAsync();
        var plan = (await UpdateAsync(ops)).Plan!;
        _registry.Tags["/v2/immich-app/immich-server/manifests/v1.120"] = DbDigest;
        _time.Advance(TimeSpan.FromMinutes(20));
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));
        Assert.True(done.Ok, done.Message);
        Assert.Equal([(ServerRepo, NewDigest)], _docker.Pulled);
    }

    [Fact]
    public async Task A_compose_failure_that_touched_nothing_isnt_rolled_back()
    {
        var ops = await UpdatableAsync();
        _compose!.Fails = true;
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));
        Assert.False(done.Ok);
        Assert.Contains("Nothing was changed", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose.Applied);
        Assert.Empty(_writes.Made);
        Assert.Equal(OldDigest, Immich().Services.Single(s => s.Name == "server").Digest ?? OldDigest);
    }

    [Fact]
    public async Task A_refused_pull_changes_nothing()
    {
        var ops = await UpdatableAsync();
        _docker.PullAnswer = new(WriteOutcome.Blocked);
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));
        Assert.False(done.Ok);
        Assert.Contains("doesn't let Rigging pull", done.Message, StringComparison.Ordinal);
        Assert.Empty(_compose!.Applied);
    }

    [Theory]
    [InlineData(Folder + "/immich/extra.env")]
    [InlineData("../../../../../../../.." + Folder + "/immich/extra.env")]
    public async Task An_env_file_that_would_be_read_past_the_copy_stops_the_update(string path)
    {
        var ops = await UpdatableAsync();
        _files[Folder + "/immich/extra.env"] = "A=b\n";
        _files[ComposePath] = "services:\n  server:\n    image: ghcr.io/immich-app/immich-server:v1.120\n    env_file: " + path + "\n";
        var accept = (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Plan!;
        Assert.True((await ops.AdoptAsync(new("immich", accept.Hash), TestContext.Current.CancellationToken)).Ok);

        var reply = await UpdateAsync(ops);
        Assert.False(reply.Ok);
        Assert.Contains("env_file", reply.Message, StringComparison.Ordinal);
        Assert.Equal("", _compose!.Copy);
    }

    // A one-off step, made from the server's image, which has run and stopped. Only the rendered config says the server
    // waits for it: the containers were made before it did.
    private void WithStep()
    {
        var server = _containers[0];
        var id = new string('9', 64);
        _containers.Add(new(id, "immich-migrate", ContainerState.Exited, HealthState.None, "no", server.Created, server.Image,
            new ComposeInfo("immich", "migrate", server.Compose!.WorkingDir, server.Compose.ConfigFiles, null), [], [], server.Mounts, [],
            new Dictionary<string, string>(), server.Risk, 0));
        _docker.Runs(id, "server-old");
    }

    private static string RenderedWithStep(Action<JsonNode>? change = null)
    {
        var doc = JsonNode.Parse(Rendered())!;
        var step = doc["services"]!["server"]!.DeepClone();
        doc["services"]!["server"]!["depends_on"]!["migrate"] = JsonNode.Parse("{\"condition\":\"service_completed_successfully\",\"required\":true}");
        doc["services"]!["migrate"] = step;
        change?.Invoke(step);
        return doc.ToJsonString();
    }

    private string IdOf(string service) => _containers.Single(c => c.Compose!.Service == service).Id;

    [Fact]
    public async Task A_one_off_step_runs_and_finishes_before_what_waits_for_it_starts()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        var plan = (await UpdateAsync(ops)).Plan!;
        Assert.Contains(plan.Steps, s => s.StartsWith("Runs immich-migrate again first", StringComparison.Ordinal));

        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));
        Assert.True(done.Ok, done.Message);
        Assert.Equal([(ContainerWrite.Start, IdOf("migrate")), (ContainerWrite.Start, IdOf("server"))], _writes.Made);
    }

    [Fact]
    public async Task A_step_still_running_when_the_wait_ends_is_left_to_finish()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        _stepEnds = false;
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("migrate was still running", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose.Applied);
        Assert.Equal([(ContainerWrite.Start, IdOf("migrate"))], _writes.Made);
    }

    [Fact]
    public async Task What_a_recreated_service_depends_on_is_remembered_though_compose_forgets_it()
    {
        var ops = await UpdatableAsync(() =>
        {
            _containers[0] = With(_containers[0], labels: new() { ["com.docker.compose.depends_on"] = "db:service_healthy:false" });
        });
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));
        Assert.True(done.Ok, done.Message);

        // The database wasn't recreated, so Compose's own label for the new server is empty.
        Assert.Equal(["server"], _compose!.Recreated.Single());
        var server = _containers.Single(c => c.Compose!.Service == "server");
        Assert.Equal("db:service_healthy:false", server.AllowedLabels["com.docker.compose.depends_on"]);
        var stop = await ops.LifecycleAsync(AgentOps.StackStop, new StackArgs("immich", null, null, "admin"), TestContext.Current.CancellationToken);
        Assert.Contains("Stops immich-server, then immich-db.", string.Join(" ", stop.Plan!.Steps), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_step_thats_still_working_isnt_recreated_under_itself()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        _containers[^1] = With(_containers[^1], ContainerState.Running);
        var reply = await UpdateAsync(ops);
        Assert.False(reply.Ok);
        Assert.Contains("migrate is still running", reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_dependency_still_starting_when_the_wait_ends_isnt_rolled_back_from()
    {
        var ops = await UpdatableAsync(() =>
        {
            _containers[0] = With(_containers[0], labels: new() { ["com.docker.compose.depends_on"] = "db:service_healthy:false" });
        });
        var newDb = "sha256:" + new string('4', 64);
        _registry.Tags["/v2/library/postgres/manifests/16"] = newDb;
        _docker.Registry(DbRepo, newDb, "db-new");
        (_bad, _newHealth) = ("db-new", HealthState.Starting);
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, anyway: true));

        Assert.False(done.Ok);
        Assert.Contains("db was still starting", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose!.Applied);
    }

    [Fact]
    public async Task A_dependency_failing_before_anything_new_ran_is_undone_even_when_told_to_keep()
    {
        // db isn't updated, and turns unhealthy once the images are here: nothing new has run.
        var ops = await UpdatableAsync(() =>
        {
            _containers[0] = With(_containers[0], labels: new() { ["com.docker.compose.depends_on"] = "db:service_healthy:false" });
        });
        var plan = (await UpdateAsync(ops, keep: true)).Plan!;
        _compose!.Applying = () => _containers[1] = With(_containers[1], health: HealthState.Unhealthy);
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, keep: true));

        Assert.False(done.Ok);
        Assert.Contains("db failed", done.Message, StringComparison.Ordinal);
        Assert.Contains("went back to the version before", done.Message, StringComparison.Ordinal);
        Assert.Equal(2, _compose.Applied.Count);
        // The version before is started again, unhealthy database or not, as it was running before.
        var server = _containers.Single(c => c.Compose!.Service == "server");
        Assert.Equal((ContainerState.Running, "server-old"), (server.State, _docker.ImageOf(server.Id)));
        Assert.Equal([(ContainerWrite.Start, server.Id)], _writes.Made);
    }

    [Fact]
    public async Task A_crash_loop_behind_a_health_check_goes_back()
    {
        var ops = await UpdatableAsync();
        _newHealth = HealthState.Starting;
        var plan = (await UpdateAsync(ops)).Plan!;
        KeepsRestarting("server-new");
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("went back to the version before", done.Message, StringComparison.Ordinal);
        Assert.Equal(2, _compose!.Applied.Count);
    }

    [Fact]
    public async Task A_roll_back_that_fails_and_is_undone_keeps_the_earlier_version_to_go_back_to()
    {
        var ops = await UpdatableAsync();
        var up = (await UpdateAsync(ops)).Plan!;
        Assert.True((await FinishedAsync(await UpdateAsync(ops, up.Hash))).Ok);

        (_bad, _newHealth) = ("server-old", HealthState.Unhealthy);
        var back = (await UpdateAsync(ops, op: AgentOps.StackRollback)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, back.Hash, AgentOps.StackRollback));

        Assert.False(done.Ok);
        var entry = Immich().Services.Single(s => s.Name == "server");
        Assert.Equal((NewDigest, OldDigest), (entry.Digest, entry.PreviousDigest));
    }

    [Fact]
    public async Task A_dependency_that_stays_and_isnt_healthy_stops_the_plan()
    {
        var ops = await UpdatableAsync(() =>
        {
            _containers[0] = With(_containers[0], labels: new() { ["com.docker.compose.depends_on"] = "db:service_healthy:false" });
        });
        _containers[1] = With(_containers[1], health: HealthState.Unhealthy);
        var reply = await UpdateAsync(ops);
        Assert.False(reply.Ok);
        Assert.Contains("db isn't healthy", reply.Message, StringComparison.Ordinal);
        Assert.Empty(_docker.Pulled);
    }

    [Fact]
    public async Task A_service_with_one_replica_stopped_isnt_updated()
    {
        var ops = await UpdatableAsync(() =>
        {
            var server = _containers[0];
            var id = new string('8', 64);
            _containers.Add(new(id, "immich-server-2", ContainerState.Exited, HealthState.None, server.RestartPolicy, server.Created,
                server.Image, server.Compose, [], [], server.Mounts, [], new Dictionary<string, string>(), server.Risk));
            _docker.Runs(id, "server-old");
        });
        var doc = JsonNode.Parse(Rendered())!;
        doc["services"]!["server"]!["scale"] = 2;
        _compose!.Rendered = doc.ToJsonString();
        var reply = await UpdateAsync(ops);
        Assert.False(reply.Ok);
        Assert.Contains("containers are running and some aren't", reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_change_from_read_only_to_writable_is_refused()
    {
        var ops = await UpdatableAsync();
        var doc = JsonNode.Parse(Rendered())!;
        doc["services"]!["server"]!["volumes"]![0]!["read_only"] = true;
        _compose!.Rendered = doc.ToJsonString();
        var reply = await UpdateAsync(ops);
        Assert.False(reply.Ok);
        Assert.Contains("may write to /data", reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_untagged_image_keeps_following_latest_and_the_check_reaches_the_container()
    {
        var ops = await UpdatableAsync(() => _containers[0] = Container(ServerId, "immich-server", "server", ServerRepo));
        _compose!.Rendered = Rendered().Replace(ServerRepo + ":v1.120", ServerRepo, StringComparison.Ordinal);
        _registry.Tags["/v2/immich-app/immich-server/manifests/latest"] = NewDigest;
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));
        Assert.True(done.Ok, done.Message);

        var labels = JsonNode.Parse(_compose.Applied.Single())!["services"]!["server"]!["labels"]!;
        Assert.Equal(ServerRepo + ":latest", labels["io.rigging.follows"]!.GetValue<string>());
        var made = _containers.Single(c => c.Compose!.Service == "server");
        Assert.Equal($"{ServerRepo}:latest@{NewDigest}", made.Image.Reference);

        // The registry moves on: the answer is under the container's own reference.
        _registry.Tags["/v2/immich-app/immich-server/manifests/latest"] = DbDigest;
        var followed = With(made, labels: new() { ["io.rigging.follows"] = ServerRepo + ":latest" });
        using var checker = new RegistryChecker(_registry, _time);
        var report = await AgentChannel.ImageUpdatesAsync(checker, [followed], force: true, TestContext.Current.CancellationToken);
        var check = new HostImageChecks(report.CheckedAt, [.. report.Images.Select(u => new ImageCheck(u, null))]).For(followed.Image);
        Assert.True(check is { Available: true }, check?.Update.Message ?? "nothing for the container");
    }

    [Fact]
    public void Nested_settings_on_the_list_are_kept_and_swarms_own_left_out()
    {
        var doc = "{\"services\":{\"a\":{\"image\":\"x\",\"networks\":{\"default\":{\"aliases\":[\"db\"],\"priority\":5,\"driver_opts\":{}}},"
            + "\"volumes\":[{\"type\":\"volume\",\"source\":\"data\",\"target\":\"/s\",\"volume\":{\"nocopy\":true,\"subpath\":\"\"}},"
            + "{\"type\":\"bind\",\"source\":\"" + DataFolder + "\",\"target\":\"/b\",\"bind\":{\"create_host_path\":true,\"selinux\":\"z\"}}],"
            + "\"deploy\":{\"mode\":\"replicated\",\"replicas\":1,\"placement\":{},\"update_config\":{\"order\":\"start-first\"},"
            + "\"resources\":{\"limits\":{\"cpus\":0.5,\"memory\":\"67108864\"}},\"restart_policy\":{\"condition\":\"on-failure\"}}}},"
            + "\"volumes\":{\"data\":{\"name\":\"p_data\"}},\"networks\":{\"default\":{\"name\":\"p_default\"}}}";
        var target = UpdateDocument.Build(doc, new Dictionary<string, string> { ["a"] = "x@" + NewDigest }, [DataFolder], ["p_data"],
            new HashSet<string> { "p_default" }, new Dictionary<string, string>());

        Assert.True(target.Json is not null, string.Join(" ", target.Problems));
        var a = JsonNode.Parse(target.Json)!["services"]!["a"]!;
        Assert.Equal(["replicas", "resources", "restart_policy"], a["deploy"]!.AsObject().Select(p => p.Key).Order(StringComparer.Ordinal));
        Assert.Equal(5, a["networks"]!["default"]!["priority"]!.GetValue<int>());
    }

    [Fact]
    public async Task A_step_the_new_files_add_runs_though_no_container_says_it_is_needed()
    {
        // The server's old label names only the database; the files now have it wait for the migration too.
        var ops = await UpdatableAsync(() =>
        {
            _containers[0] = With(_containers[0], labels: new() { ["com.docker.compose.depends_on"] = "db:service_healthy:false" });
            WithStep();
        });
        _compose!.Rendered = RenderedWithStep();
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.True(done.Ok, done.Message);
        Assert.Equal([(ContainerWrite.Start, IdOf("migrate")), (ContainerWrite.Start, IdOf("server"))], _writes.Made);
        Assert.Equal("db:service_healthy:false,migrate:service_completed_successfully:false",
            _containers.Single(c => c.Compose!.Service == "server").AllowedLabels["com.docker.compose.depends_on"]);
    }

    [Fact]
    public async Task Updating_one_service_takes_the_step_on_its_image_with_it()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        var plan = (await UpdateAsync(ops, service: "server")).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, service: "server"));

        Assert.True(done.Ok, done.Message);
        Assert.Equal(["migrate", "server"], _compose.Recreated.Single());
        Assert.Equal([(ContainerWrite.Start, IdOf("migrate")), (ContainerWrite.Start, IdOf("server"))], _writes.Made);
    }

    [Fact]
    public async Task A_steps_health_check_doesnt_count_only_how_it_ends()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        _stepHealth = HealthState.Unhealthy;
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.True(done.Ok, done.Message);
        Assert.Single(_compose.Applied);
    }

    [Fact]
    public async Task A_step_isnt_run_without_what_it_needs()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        _containers[1] = With(_containers[1], ContainerState.Exited);
        var reply = await UpdateAsync(ops);

        Assert.False(reply.Ok);
        Assert.Contains("needs db, which isn't running", reply.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0, null)]
    [InlineData(1, "migrate didn't finish well")]
    public async Task A_step_that_isnt_recreated_must_have_ended_well(int exit, string? refused)
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep(step => step["image"] = "example.com/migrator:1");
        _containers[^1] = With(_containers[^1], exit: exit);
        var reply = await UpdateAsync(ops);

        if (refused is null)
        {
            var done = await FinishedAsync(await UpdateAsync(ops, reply.Plan!.Hash));
            Assert.True(done.Ok, done.Message);
            Assert.Equal(["server"], _compose.Recreated.Single());
        }
        else
        {
            Assert.False(reply.Ok);
            Assert.Contains(refused, reply.Message, StringComparison.Ordinal);
            Assert.Empty(_docker.Pulled);
        }
    }

    [Fact]
    public async Task A_step_that_fails_just_before_the_start_is_seen_though_it_wasnt_recreated()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep(step => step["image"] = "example.com/migrator:1");
        var plan = (await UpdateAsync(ops)).Plan!;
        _compose.Applying = () =>
        {
            _compose.Applying = null;
            _containers[^1] = With(_containers[^1], exit: 1);
        };
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("migrate failed, so immich-server wasn't started", done.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_service_asked_for_that_cant_be_updated_is_refused_though_its_step_could()
    {
        var ops = await UpdatableAsync(WithStep);
        var doc = JsonNode.Parse(RenderedWithStep())!;
        doc["services"]!["server"]!["deploy"] = JsonNode.Parse("{\"replicas\":2}");
        _compose!.Rendered = doc.ToJsonString();
        var reply = await UpdateAsync(ops, service: "server");

        Assert.False(reply.Ok);
        Assert.Null(reply.Plan);
        Assert.Contains("ask for 2 of server", reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_step_doesnt_run_the_new_version_under_a_service_that_stays()
    {
        var ops = await UpdatableAsync(WithStep);
        var doc = JsonNode.Parse(RenderedWithStep())!;
        doc["services"]!["server"]!["deploy"] = JsonNode.Parse("{\"replicas\":2}");
        _compose!.Rendered = doc.ToJsonString();
        var reply = await UpdateAsync(ops);

        Assert.False(reply.Ok);
        Assert.Contains("migrate would run the new version while server", reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_step_asked_for_alone_doesnt_run_under_the_old_app()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        var reply = await UpdateAsync(ops, service: "migrate");

        Assert.False(reply.Ok);
        Assert.Contains("migrate would run the new version while server", reply.Message, StringComparison.Ordinal);
        Assert.Empty(_docker.Pulled);
    }

    [Fact]
    public async Task One_service_isnt_updated_with_a_step_another_on_its_image_also_uses()
    {
        var ops = await UpdatableAsync(() =>
        {
            WithStep();
            var server = _containers[0];
            var id = new string('7', 64);
            _containers.Add(new(id, "immich-worker", ContainerState.Running, HealthState.None, server.RestartPolicy, server.Created, server.Image,
                new ComposeInfo("immich", "worker", server.Compose!.WorkingDir, server.Compose.ConfigFiles, null), [], [], server.Mounts, [],
                new Dictionary<string, string>(), server.Risk));
            _docker.Runs(id, "server-old");
        });
        var doc = JsonNode.Parse(RenderedWithStep())!;
        doc["services"]!["worker"] = doc["services"]!["server"]!.DeepClone();
        _compose!.Rendered = doc.ToJsonString();
        var one = await UpdateAsync(ops, service: "server");

        Assert.False(one.Ok);
        Assert.Contains("while worker, on the same image", one.Message, StringComparison.Ordinal);
        // Both move together.
        Assert.NotNull((await UpdateAsync(ops)).Plan);
    }

    [Fact]
    public async Task A_step_and_its_app_dont_go_to_different_versions_of_one_image()
    {
        var ops = await UpdatableAsync(WithStep);
        _registry.Tags["/v2/immich-app/immich-server/manifests/v1.120-cli"] = "sha256:" + new string('5', 64);
        _compose!.Rendered = RenderedWithStep(step => step["image"] = ServerRepo + ":v1.120-cli");
        var reply = await UpdateAsync(ops);

        Assert.False(reply.Ok);
        Assert.Contains("would end up on different versions", reply.Message, StringComparison.Ordinal);
        Assert.Empty(_docker.Pulled);
    }

    [Fact]
    public async Task A_step_isnt_rolled_back_under_an_app_with_no_earlier_version()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        var up = (await UpdateAsync(ops)).Plan!;
        Assert.True((await FinishedAsync(await UpdateAsync(ops, up.Hash))).Ok);
        new ProjectRegistry(_state, _store).Change(entries => [.. entries.Select(e => e with
        {
            Services = [.. e.Services.Select(s => s.Name == "server" ? s with { PreviousDigest = null } : s)],
        })]);
        var reply = await UpdateAsync(ops, op: AgentOps.StackRollback);

        Assert.False(reply.Ok);
        Assert.Contains("migrate would run the version before while server", reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task One_that_fails_during_a_later_wait_goes_back()
    {
        var ops = await UpdatableAsync(WithStep);
        var newDb = "sha256:" + new string('4', 64);
        _registry.Tags["/v2/library/postgres/manifests/16"] = newDb;
        _docker.Registry(DbRepo, newDb, "db-new");
        _compose!.Rendered = RenderedWithStep();
        _stepEnds = false;
        var plan = (await UpdateAsync(ops)).Plan!;
        var looks = 0;
        _looking = () =>
        {
            // While the app waits for the migration, which is still at work when the wait runs out.
            if (_containers[^1].State == ContainerState.Running && ++looks == 3)
            {
                _containers[1] = With(_containers[1], health: HealthState.Unhealthy);
            }
        };
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, anyway: true));

        Assert.False(done.Ok);
        Assert.Contains("immich-db is unhealthy", done.Message, StringComparison.Ordinal);
        Assert.Contains("went back to the version before", done.Message, StringComparison.Ordinal);
        Assert.Equal(2, _compose.Applied.Count);
    }

    [Fact]
    public async Task The_jobs_time_limit_doesnt_cut_off_the_recreate_or_the_way_back()
    {
        _updateLimit = TimeSpan.FromSeconds(3);
        var ops = await UpdatableAsync();
        (_bad, _newHealth) = ("server-new", HealthState.Unhealthy);
        var plan = (await UpdateAsync(ops)).Plan!;
        var slept = false;
        _compose!.Applying = () =>
        {
            if (!slept)
            {
                // Past the limit with the containers half done.
                slept = true;
                Thread.Sleep(_updateLimit + TimeSpan.FromSeconds(1));
            }
        };
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("went back to the version before, which is up again", done.Message, StringComparison.Ordinal);
        var server = _containers.Single(c => c.Compose!.Service == "server");
        Assert.Equal((ContainerState.Running, "server-old"), (server.State, _docker.ImageOf(server.Id)));
    }

    // From the first recreate on, every other answer to each question is a failure, or a container not read in full.
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task A_read_that_fails_once_is_asked_again(bool partial, bool unhealthy)
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        _newHealth = unhealthy ? HealthState.Unhealthy : HealthState.None;
        var plan = (await UpdateAsync(ops)).Plan!;
        var asked = new Dictionary<string, int>(StringComparer.Ordinal);
        var missed = new List<string>();
        _compose.Applying = () => _read = key =>
        {
            asked[key] = asked.GetValueOrDefault(key) + 1;
            if (asked[key] % 2 == 0)
            {
                return false;
            }

            missed.Add(key.Split(':')[0]);
            // Only a container's read can come back in part; the others fail either way.
            return partial && (key == "list" || key.StartsWith("get:", StringComparison.Ordinal))
                ? true
                : throw new TimeoutException("slow");
        };
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        // Only the way back asks about images once the containers are being changed.
        Assert.Equal(unhealthy ? ["get", "id", "image", "list"] : ["get", "id", "list"], missed.Distinct().Order(StringComparer.Ordinal));
        Assert.Equal(!unhealthy, done.Ok);
        Assert.Equal(unhealthy ? 2 : 1, _compose.Applied.Count);
        Assert.Contains(unhealthy ? "went back to the version before, which is up again" : "Updated ", done.Message, StringComparison.Ordinal);
        Assert.Equal(unhealthy ? OldDigest : NewDigest, Immich().Services.Single(s => s.Name == "server").Digest);
    }

    // Docker stops answering some question at some point and never does again: nothing more is done to the containers.
    [Theory]
    [InlineData("list", false, false, 1, 0)]
    [InlineData("id:", false, false, 1, 0)]
    [InlineData("get:", false, false, 1, 0)]
    // With the step already started, and then containers that only ever come back read in part.
    [InlineData("get:", false, true, 1, 1)]
    [InlineData("get:", true, false, 1, 0)]
    [InlineData("list", true, false, 1, 0)]
    public async Task Docker_not_answering_leaves_the_containers_as_they_are(string question, bool partial, bool afterStart, int applied, int starts)
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        _stepEnds = false;
        var plan = (await UpdateAsync(ops)).Plan!;
        _compose.Applying = () => _read = key => Silent(key, question, partial, !afterStart || _writes.Made.Count > 0);
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("left as they are", done.Message, StringComparison.Ordinal);
        Assert.Equal(applied, _compose.Applied.Count);
        Assert.Equal(starts, _writes.Made.Count);
    }

    [Fact]
    public async Task Docker_not_answering_about_what_was_started_doesnt_roll_it_back()
    {
        var ops = await UpdatableAsync();
        _newHealth = HealthState.Unhealthy;
        var plan = (await UpdateAsync(ops)).Plan!;
        // The database is asked about before the start; the server only once it has started.
        _compose!.Applying = () => _read = key => Silent(key, "get:", false, _writes.Made.Count > 0);
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("Docker still didn't say how immich-server is", done.Message, StringComparison.Ordinal);
        Assert.Contains("left as they are", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose.Applied);
        Assert.Equal(NewDigest, Immich().Services.Single(s => s.Name == "server").Digest);
    }

    // The way back reads too: its image before anything, then what it recreated and started.
    [Theory]
    [InlineData("image:", 1)]
    [InlineData("list", 1)]
    [InlineData("list", 2)]
    [InlineData("get:", 2)]
    public async Task Docker_not_answering_on_the_way_back_leaves_the_containers_as_they_are(string question, int applied)
    {
        var ops = await UpdatableAsync();
        _newHealth = HealthState.Unhealthy;
        var plan = (await UpdateAsync(ops)).Plan!;
        var ups = 0;
        var looked = false;
        _compose!.Applying = () => ups++;
        _read = key =>
        {
            // Once the new server has been seen unhealthy, or only once the way back has recreated.
            looked |= ups == 1 && _writes.Made.Count > 0 && key == "get:" + IdOf("server");
            return Silent(key, question, false, applied == 2 ? ups == 2 : looked && !key.StartsWith("get:", StringComparison.Ordinal));
        };
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("is unhealthy. Rigging couldn't finish going back", done.Message, StringComparison.Ordinal);
        Assert.Contains("left as they are", done.Message, StringComparison.Ordinal);
        Assert.Equal(applied, _compose.Applied.Count);
    }

    // Fails every read that starts with the question, or answers it in part. The clock moves, so waits run out.
    private bool Silent(string key, string question, bool partial, bool now)
    {
        if (!now || !key.StartsWith(question, StringComparison.Ordinal))
        {
            return false;
        }

        _time.Advance(TimeSpan.FromSeconds(10));
        return partial ? true : throw new HttpRequestException("gone");
    }

    [Fact]
    public void A_step_something_needs_started_isnt_optional()
    {
        static RenderedService Service(string name, params Dependency[] needs) => new(name, "x", [], 1, needs);
        var optional = Service("app", new Dependency("migrate", Dependency.Completed, Required: false));

        Assert.True(new ProjectModel([Service("migrate"), optional]).IsOptional("migrate"));
        foreach (var condition in new[] { Dependency.Started, Dependency.Healthy })
        {
            Assert.False(new ProjectModel([Service("migrate"), optional, Service("proxy", new Dependency("migrate", condition))])
                .IsOptional("migrate"));
        }
    }

    // A worker on the same image as the step and the server. It says it needs the server, or nothing at all.
    private void WithWorker()
    {
        WithStep();
        var server = _containers[0];
        var id = new string('7', 64);
        _containers.Add(new(id, "immich-worker", ContainerState.Running, HealthState.None, server.RestartPolicy, server.Created, server.Image,
            new ComposeInfo("immich", "worker", server.Compose!.WorkingDir, server.Compose.ConfigFiles, null), [], [], server.Mounts, [],
            new Dictionary<string, string>(), server.Risk));
        _docker.Runs(id, "server-old");
    }

    private static string RenderedWithWorker(bool needsServer, Action<JsonNode>? step = null)
    {
        var doc = JsonNode.Parse(RenderedWithStep(step))!;
        var worker = doc["services"]!["server"]!.DeepClone();
        worker["depends_on"] = JsonNode.Parse(needsServer ? "{\"server\":{\"condition\":\"service_started\",\"required\":true}}" : "{}");
        doc["services"]!["worker"] = worker;
        return doc.ToJsonString();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_worker_isnt_updated_or_rolled_back_alone_past_the_step_on_its_image(bool needsServer)
    {
        var ops = await UpdatableAsync(WithWorker);
        _compose!.Rendered = RenderedWithWorker(needsServer);

        var alone = await UpdateAsync(ops, service: "worker");
        Assert.False(alone.Ok);
        Assert.Contains("migrate would run the new version while server", alone.Message, StringComparison.Ordinal);
        Assert.Empty(_docker.Pulled);

        var all = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, all.Hash));
        Assert.True(done.Ok, done.Message);

        var back = await UpdateAsync(ops, op: AgentOps.StackRollback, service: "worker");
        Assert.False(back.Ok);
        Assert.Contains("migrate would run the version before while server", back.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("two replicas", "can't be updated with it. The compose files ask for 2")]
    [InlineData("no container", "migrate is a step on the same image as worker")]
    public async Task A_worker_isnt_updated_without_a_step_that_cant_come_with_it(string trouble, string why)
    {
        var ops = await UpdatableAsync(() =>
        {
            WithWorker();
            if (trouble == "no container")
            {
                _containers.RemoveAll(c => c.Compose!.Service == "migrate");
            }
        });
        _compose!.Rendered = RenderedWithWorker(false, step =>
        {
            if (trouble == "two replicas")
            {
                step["deploy"] = JsonNode.Parse("{\"replicas\":2}");
            }
        });

        var reply = await UpdateAsync(ops, service: "worker");

        Assert.False(reply.Ok);
        Assert.Null(reply.Plan);
        Assert.Contains(why, reply.Message, StringComparison.OrdinalIgnoreCase);
    }

    // With the server stopped nothing running waits for the step, unless the worker needs the server. The same for the
    // worker alone and for the whole app.
    [Theory]
    [InlineData(true, "worker")]
    [InlineData(false, "worker")]
    [InlineData(true, null)]
    [InlineData(false, null)]
    public async Task A_worker_beside_a_stopped_server_is_updated_only_if_the_step_still_runs(bool needsServer, string? service)
    {
        var ops = await UpdatableAsync(() =>
        {
            WithWorker();
            _containers[0] = With(_containers[0], ContainerState.Exited);
        });
        _compose!.Rendered = RenderedWithWorker(needsServer);
        var reply = await UpdateAsync(ops, service: service);

        if (!needsServer)
        {
            Assert.False(reply.Ok);
            Assert.Null(reply.Plan);
            Assert.Contains("migrate is a step on the same image as", reply.Message, StringComparison.Ordinal);
            Assert.Contains("so it wouldn't run", reply.Message, StringComparison.Ordinal);
            Assert.Empty(_docker.Pulled);
            return;
        }

        var done = await FinishedAsync(await UpdateAsync(ops, reply.Plan!.Hash, service: service));
        Assert.True(done.Ok, done.Message);
        Assert.Equal([(ContainerWrite.Start, IdOf("migrate")), (ContainerWrite.Start, IdOf("worker"))], _writes.Made);
    }

    [Fact]
    public async Task The_whole_app_isnt_rolled_back_past_a_step_nothing_would_run()
    {
        var ops = await UpdatableAsync(WithWorker);
        _compose!.Rendered = RenderedWithWorker(false);
        var up = (await UpdateAsync(ops)).Plan!;
        Assert.True((await FinishedAsync(await UpdateAsync(ops, up.Hash))).Ok);
        var server = _containers.FindIndex(c => c.Compose!.Service == "server");
        _containers[server] = With(_containers[server], ContainerState.Exited);
        _writes.Made.Clear();

        var reply = await UpdateAsync(ops, op: AgentOps.StackRollback);

        Assert.False(reply.Ok);
        Assert.Null(reply.Plan);
        Assert.Contains("migrate is a step on the same image as worker", reply.Message, StringComparison.Ordinal);
        Assert.Empty(_writes.Made);
    }

    // The step's image is the server's repository written another way: another tag of it.
    [Fact]
    public async Task One_service_takes_a_step_on_its_repository_though_its_image_is_written_differently()
    {
        var ops = await UpdatableAsync(WithStep);
        _registry.Tags["/v2/immich-app/immich-server/manifests/v1.120-cli"] = "sha256:" + new string('5', 64);
        _compose!.Rendered = RenderedWithStep(step => step["image"] = ServerRepo + ":v1.120-cli");
        var reply = await UpdateAsync(ops, service: "server");

        Assert.False(reply.Ok);
        Assert.Contains("would end up on different versions", reply.Message, StringComparison.Ordinal);
    }

    // The server needs the database, and only the database waits for the migration.
    private static string RenderedChain()
    {
        var doc = JsonNode.Parse(RenderedWithStep())!;
        doc["services"]!["server"]!["depends_on"]!.AsObject().Remove("migrate");
        doc["services"]!["db"]!["depends_on"] = JsonNode.Parse("{\"migrate\":{\"condition\":\"service_completed_successfully\",\"required\":true}}");
        doc["services"]!["migrate"]!.AsObject().Remove("depends_on");
        return doc.ToJsonString();
    }

    [Fact]
    public async Task A_step_further_back_runs_and_finishes_first_both_ways()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedChain();
        var plan = (await UpdateAsync(ops, service: "server")).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, service: "server"));

        Assert.True(done.Ok, done.Message);
        Assert.Equal(["migrate", "server"], _compose.Recreated.Single());
        Assert.Equal([(ContainerWrite.Start, IdOf("migrate")), (ContainerWrite.Start, IdOf("server"))], _writes.Made);

        _writes.Made.Clear();
        var back = (await UpdateAsync(ops, op: AgentOps.StackRollback, service: "server")).Plan!;
        var returned = await FinishedAsync(await UpdateAsync(ops, back.Hash, AgentOps.StackRollback, service: "server"));

        Assert.True(returned.Ok, returned.Message);
        Assert.Equal([(ContainerWrite.Start, IdOf("migrate")), (ContainerWrite.Start, IdOf("server"))], _writes.Made);
    }

    [Fact]
    public async Task A_service_isnt_started_while_a_step_further_back_still_works()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedChain();
        _stepEnds = false;
        var plan = (await UpdateAsync(ops, service: "server")).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, service: "server"));

        Assert.False(done.Ok);
        Assert.Contains("migrate was still running", done.Message, StringComparison.Ordinal);
        Assert.Equal([(ContainerWrite.Start, IdOf("migrate"))], _writes.Made);
    }

    // The server on this image restarts again between any two looks.
    private void KeepsRestarting(string image)
    {
        var restarts = 0;
        _looking = () =>
        {
            if (_containers[0].State == ContainerState.Running && _docker.ImageOf(_containers[0].Id) == image)
            {
                _containers[0] = _containers[0] with { Runtime = new ContainerRuntime(++restarts, false, null, null) };
            }
        };
    }

    [Fact]
    public async Task A_step_that_restarted_once_and_then_works_is_left_to_finish()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep();
        _stepEnds = false;
        var plan = (await UpdateAsync(ops)).Plan!;
        _looking = () =>
        {
            if (_containers[^1].State == ContainerState.Running)
            {
                _containers[^1] = _containers[^1] with { Runtime = new ContainerRuntime(1, false, null, null) };
            }
        };
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("migrate was still running", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose.Applied);
    }

    [Fact]
    public async Task A_required_step_whose_container_went_away_isnt_passed_over()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep(step => step["image"] = "example.com/migrator:1");
        var plan = (await UpdateAsync(ops)).Plan!;
        _compose.Applying = () =>
        {
            _compose.Applying = null;
            _containers.RemoveAt(_containers.Count - 1);
        };
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("migrate has no container, so immich-server wasn't started", done.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_optional_step_that_is_refused_or_goes_away_doesnt_undo_the_update(bool goes)
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep().Replace(
            "service_completed_successfully\",\"required\":true", "service_completed_successfully\",\"required\":false", StringComparison.Ordinal);
        _stepEnds = false;
        var plan = (await UpdateAsync(ops)).Plan!;
        if (goes)
        {
            // Gone once the app beside it is up.
            _looking = () =>
            {
                if (_containers[0].State == ContainerState.Running && _containers[^1].Name == "immich-migrate" && _docker.ImageOf(_containers[0].Id) == "server-new")
                {
                    _containers.RemoveAt(_containers.Count - 1);
                }
            };
        }
        else
        {
            var starts = 0;
            _writes.Answers = _ => ++starts == 1 ? new(WriteOutcome.Blocked) : new(WriteOutcome.Done);
        }

        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.True(done.Ok, done.Message);
        Assert.Contains("the compose files say the rest can do without it", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose.Applied);
    }

    [Fact]
    public async Task Cancelling_updates_whose_wait_is_over_doesnt_turn_them_on()
    {
        await AlertsWorkAsync();
        await WidenAsync(StackSettingKinds.WritesOn, "");
        Assert.True(_settings.Apply(new(StackSettingKinds.UpdatesOn, "")).Ok);
        await _alerts.Sending;
        _time.Advance(HostControlSettings.CoolDown);
        var cancelled = _settings.Apply(new(StackSettingKinds.UpdatesOn, "", Cancel: true));

        Assert.Equal("Cancelled.", cancelled.Message);
        Assert.False(_settings.Current().UpdatesOn);
    }

    [Fact]
    public void A_followed_tag_may_be_as_long_as_the_registry_check_reads()
    {
        var long_ = "registry.example.com/" + new string('a', 200) + ":" + new string('b', 120);
        Assert.True(LabelPolicy.Allows("io.rigging.follows", long_));
        Assert.False(LabelPolicy.Allows("io.rigging.follows", new string('a', 513)));
    }

    [Fact]
    public async Task A_first_start_the_proxy_refuses_is_undone_even_when_told_to_keep()
    {
        var ops = await UpdatableAsync();
        var plan = (await UpdateAsync(ops, keep: true)).Plan!;
        var starts = 0;
        _writes.Answers = _ => ++starts == 1 ? new(WriteOutcome.Blocked) : new(WriteOutcome.Done);
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, keep: true));

        Assert.False(done.Ok);
        Assert.Contains("went back to the version before", done.Message, StringComparison.Ordinal);
        Assert.Equal(2, _compose!.Applied.Count);
    }

    [Fact]
    public async Task One_thats_healthy_between_crashes_goes_back()
    {
        var ops = await UpdatableAsync();
        (_bad, _newHealth) = ("server-new", HealthState.Healthy);
        var plan = (await UpdateAsync(ops)).Plan!;
        KeepsRestarting("server-new");
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("didn't come up healthy", done.Message, StringComparison.Ordinal);
        Assert.Equal(2, _compose!.Applied.Count);
    }

    [Theory]
    [InlineData(2 * 1024 * 1024, "", "too much")]
    [InlineData(0, "{\"status\":\"Pulling\"}\n{\"error\":\"no such digest\"}", "no such digest")]
    public async Task A_pulls_progress_is_read_in_pieces_and_its_error_found(int endless, string progress, string why)
    {
        var body = endless > 0 ? new string('x', endless) : progress;
        using var client = new DockerUpdateClient(DockerClient.FromEnvironment(), new Answers(body));
        var answer = await client.PullAsync(ServerRepo, NewDigest, null, TestContext.Current.CancellationToken);

        Assert.Equal(WriteOutcome.Failed, answer.Outcome);
        Assert.Contains(why, answer.Detail, StringComparison.Ordinal);
    }

    private sealed class Answers(string body) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
    }

    [Fact]
    public async Task What_a_service_says_it_can_do_without_doesnt_stop_it()
    {
        var ops = await UpdatableAsync();
        _compose!.Rendered = Rendered().Replace(
            "\"condition\": \"service_healthy\", \"required\": true", "\"condition\": \"service_healthy\", \"required\": false", StringComparison.Ordinal);
        _containers[1] = With(_containers[1], health: HealthState.Unhealthy);
        var plan = (await UpdateAsync(ops)).Plan!;
        Assert.Contains(plan.Steps, s => s.StartsWith("db isn't healthy. server says it can do without it", StringComparison.Ordinal));
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.True(done.Ok, done.Message);
        Assert.Contains("db failed; immich-server was started without it", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose.Applied);
    }

    [Fact]
    public async Task An_optional_step_that_fails_doesnt_undo_the_update()
    {
        var ops = await UpdatableAsync(WithStep);
        _compose!.Rendered = RenderedWithStep().Replace(
            "service_completed_successfully\",\"required\":true", "service_completed_successfully\",\"required\":false", StringComparison.Ordinal);
        _stepExit = 1;
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.True(done.Ok, done.Message);
        Assert.Contains("the compose files say the rest can do without it", done.Message, StringComparison.Ordinal);
        Assert.Single(_compose.Applied);
    }

    [Fact]
    public async Task One_that_passed_and_turns_unhealthy_while_another_starts_goes_back()
    {
        var ops = await UpdatableAsync();
        var newDb = "sha256:" + new string('4', 64);
        _registry.Tags["/v2/library/postgres/manifests/16"] = newDb;
        _docker.Registry(DbRepo, newDb, "db-new");
        (_bad, _newHealth) = ("server-new", HealthState.Starting);
        var plan = (await UpdateAsync(ops)).Plan!;
        var looks = 0;
        _looking = () =>
        {
            // Well after the database passed, and before the three minutes are over.
            if (_containers[0].State == ContainerState.Running && _docker.ImageOf(_containers[0].Id) == "server-new" && ++looks == 14)
            {
                _containers[1] = With(_containers[1], health: HealthState.Unhealthy);
            }
        };
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash, anyway: true));

        Assert.False(done.Ok);
        Assert.Contains("immich-db is unhealthy", done.Message, StringComparison.Ordinal);
        Assert.Contains("went back to the version before", done.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Paths_with_a_dollar_are_compared_as_docker_has_them()
    {
        var target = UpdateDocument.Build(
            "{\"services\":{\"a\":{\"image\":\"x\",\"volumes\":[{\"type\":\"bind\",\"source\":\"/path/to/da$$ta\",\"target\":\"/srv/$$x\"}]}}}",
            new Dictionary<string, string> { ["a"] = "x@" + NewDigest }, ["/path/to/da$ta"], [], new HashSet<string>(), new Dictionary<string, string>());

        Assert.Empty(target.Problems);
        var mounted = Assert.Single(target.Mounts["a"]);
        Assert.Equal(("/path/to/da$ta", "/srv/$x"), (mounted.Folder, mounted.Target));
        Assert.Equal("/path/to/da$$ta", JsonNode.Parse(target.Json!)!["services"]!["a"]!["volumes"]![0]!["source"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("")]
    [InlineData(" >&2")]
    public async Task More_than_compose_ever_says_on_either_stream_is_a_failed_run(string to)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Needs /bin/sh.");
        var result = await new ComposeRunner("/bin/sh", "unix:///nowhere").RunAsync(
            ["-c", "/usr/bin/head -c 5000000 /dev/zero" + to], null, envFiles: false, TestContext.Current.CancellationToken);

        Assert.False(result.Ok);
    }

    [Fact]
    public async Task A_step_with_no_container_stops_the_update()
    {
        var ops = await UpdatableAsync();
        _compose!.Rendered = RenderedWithStep();
        var reply = await UpdateAsync(ops);
        Assert.False(reply.Ok);
        Assert.Contains("migrate, which has no container", reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_a_step_may_end_well_an_app_that_stops_goes_back()
    {
        var ops = await UpdatableAsync(() => _containers[0] = new(ServerId, "immich-server", ContainerState.Running, HealthState.None, "no",
            _containers[0].Created, _containers[0].Image, _containers[0].Compose, [], [], _containers[0].Mounts, [],
            new Dictionary<string, string>(), _containers[0].Risk));
        var plan = (await UpdateAsync(ops)).Plan!;
        // The new one exits with code 0 at once; the one it goes back to exits too, as the fake's "no" policy does.
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains("immich-server stopped", done.Message, StringComparison.Ordinal);
        Assert.Equal(2, _compose!.Applied.Count);
    }

    [Theory]
    [InlineData(false, "changed while its images were pulled")]
    [InlineData(true, "db isn't healthy")]
    public async Task What_changes_during_a_long_pull_is_seen_before_anything_is_touched(bool dependency, string why)
    {
        var ops = await UpdatableAsync();
        var plan = (await UpdateAsync(ops)).Plan!;
        _docker.Pulling = () =>
        {
            if (dependency)
            {
                _containers[1] = With(_containers[1], health: HealthState.Unhealthy);
            }
            else
            {
                // Stopped by hand: it mustn't be started again by the update.
                _containers[0] = With(_containers[0], ContainerState.Exited);
            }
        };
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.False(done.Ok);
        Assert.Contains(why, done.Message, StringComparison.Ordinal);
        Assert.Contains("Nothing was changed", done.Message, StringComparison.Ordinal);
        Assert.Empty(_compose!.Applied);
        Assert.Empty(_writes.Made);
    }

    [Fact]
    public async Task A_new_digest_of_the_very_image_that_runs_is_still_applied()
    {
        // The registry's index was pushed again and this platform's image is the same: once pulled, the running
        // image is known by both digests.
        var ops = await UpdatableAsync(() => _docker.Registry(ServerRepo, NewDigest, "server-old"));
        var plan = (await UpdateAsync(ops)).Plan!;
        var done = await FinishedAsync(await UpdateAsync(ops, plan.Hash));

        Assert.True(done.Ok, done.Message);
        Assert.Single(_compose!.Applied);
        var entry = Immich().Services.Single(s => s.Name == "server");
        Assert.Equal((NewDigest, OldDigest), (entry.Digest, entry.PreviousDigest));

        var back = await UpdateAsync(ops, op: AgentOps.StackRollback);
        Assert.Null(back.Plan);
        Assert.Contains("the same image as the one it runs", back.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task What_compose_would_restart_with_a_dependency_is_said_in_the_plan()
    {
        var ops = await UpdatableAsync();
        var newDb = "sha256:" + new string('4', 64);
        _registry.Tags["/v2/library/postgres/manifests/16"] = newDb;
        _docker.Registry(DbRepo, newDb, "db-new");
        var doc = JsonNode.Parse(Rendered())!;
        doc["services"]!["server"]!["depends_on"]!["db"]!["restart"] = true;
        _compose!.Rendered = doc.ToJsonString();
        var plan = (await UpdateAsync(ops, service: "db")).Plan!;

        Assert.Contains(plan.Steps, s => s.StartsWith("Doesn't restart server", StringComparison.Ordinal));
    }

    private static UpdateTarget Checked(string key, params string[] volumes) => UpdateDocument.Build(
        "{\"services\":{\"a\":{\"image\":\"x\"" + (key.Length == 0 ? "" : ",") + key + "}},\"volumes\":{\"data\":{\"name\":\"p_data\"}}}",
        new Dictionary<string, string> { ["a"] = "x@" + NewDigest }, [DataFolder], volumes, new HashSet<string>(),
        new Dictionary<string, string>());

    [Theory]
    [InlineData("\"privileged\": true", "privileged")]
    [InlineData("\"cap_add\": [\"SYS_ADMIN\"]", "cap_add")]
    [InlineData("\"devices\": [\"/dev/sda\"]", "devices")]
    [InlineData("\"pid\": \"host\"", "pid")]
    [InlineData("\"sysctls\": {\"net.ipv4.ip_forward\": \"1\"}", "sysctls")]
    [InlineData("\"network_mode\": \"host\"", "network_mode host")]
    [InlineData("\"network_mode\": \"container:other\"", "network_mode container:other")]
    [InlineData("\"ipc\": \"host\"", "ipc")]
    [InlineData("\"security_opt\": [\"seccomp:unconfined\"]", "security_opt")]
    [InlineData("\"deploy\": {\"resources\": {\"reservations\": {\"devices\": [{\"capabilities\": [\"gpu\"]}]}}}", "host devices")]
    [InlineData("\"volumes\": [{\"type\": \"bind\", \"source\": \"/var/run/docker.sock\", \"target\": \"/s\"}]", "didn't mount when adopted")]
    [InlineData("\"volumes\": [{\"type\": \"bind\", \"source\": \"/path/to\", \"target\": \"/s\"}]", "didn't mount when adopted")]
    [InlineData("\"volumes\": [{\"type\": \"volume\", \"source\": \"data\", \"target\": \"/s\"}]", "didn't mount when adopted")]
    [InlineData("\"volumes\": [{\"type\": \"npipe\", \"source\": \"x\", \"target\": \"/s\"}]", "kind of mount")]
    [InlineData("\"networks\": {\"lan\": null}", "which this host doesn't have")]
    [InlineData("\"annotations\": {\"a\": \"b\"}", "annotations")]
    [InlineData("\"platform\": \"linux/arm64\"", "platform")]
    [InlineData("\"volumes\": [{\"type\": \"volume\", \"source\": \"data\", \"target\": \"/s\", \"volume\": {\"subpath\": \"other\"}}]", "volumes.volume.subpath")]
    [InlineData("\"volumes\": [{\"type\": \"volume\", \"source\": \"data\", \"target\": \"/s\", \"driver_config\": {\"name\": \"x\"}}]", "volumes.driver_config")]
    [InlineData("\"volumes\": [{\"type\": \"bind\", \"source\": \"/path/to/docker/immich/data\", \"target\": \"/s\", \"bind\": {\"recursive\": \"writable\"}}]", "volumes.bind.recursive")]
    [InlineData("\"volumes\": [{\"type\": \"bind\", \"source\": \"/path/to/docker/immich/data\", \"target\": \"/s\", \"bind\": {\"idmap\": \"x\"}}]", "volumes.bind.idmap")]
    [InlineData("\"networks\": {\"default\": {\"driver_opts\": {\"a\": \"b\"}}}", "driver options")]
    [InlineData("\"networks\": {\"default\": {\"isolated\": true}}", "networks.isolated")]
    [InlineData("\"deploy\": {\"devices\": [{\"path\": \"/dev/sda\"}]}", "deploy.devices")]
    [InlineData("\"deploy\": {\"resources\": {\"limits\": {\"gpus\": 1}}}", "deploy.resources.limits.gpus")]
    [InlineData("\"deploy\": {\"resources\": {\"reservations\": {\"generic_resources\": [{\"x\": 1}]}}}", "host devices")]
    [InlineData("\"deploy\": {\"restart_policy\": {\"condition\": \"any\", \"privileged\": true}}", "deploy.restart_policy.privileged")]
    public void What_isnt_on_the_list_is_refused(string key, string why)
    {
        var target = Checked(key);
        Assert.Null(target.Json);
        Assert.Contains(why, string.Join(" ", target.Problems), StringComparison.Ordinal);
    }

    [Fact]
    public void A_volume_the_project_had_is_marked_as_one_compose_mustnt_make()
    {
        Assert.NotNull(Checked("").Json);
        var target = Checked("\"volumes\": [{\"type\": \"volume\", \"source\": \"data\", \"target\": \"/s\"}]", "p_data");
        var volume = JsonNode.Parse(target.Json!)!["volumes"]!["data"]!;
        Assert.Equal(("p_data", true), (volume["name"]!.GetValue<string>(), volume["external"]!.GetValue<bool>()));
    }

    // docker compose config gives what it's told; up makes new containers for the services it's asked for.
    private sealed class FakeCompose(StackOperationsTests test) : IComposeRunner
    {
        private int _made;

        public string? Rendered { get; set; }
        public string Copy { get; private set; } = "";
        public string Errors { get; set; } = "";
        public bool Fails { get; set; }
        public Action? Applying { get; set; }
        public List<string> Applied { get; } = [];
        public List<string[]> Recreated { get; } = [];

        public Task<ComposeResult> RunAsync(IReadOnlyList<string> arguments, string? input, bool envFiles, CancellationToken ct)
        {
            if (arguments.Contains("config"))
            {
                Assert.True(envFiles);
                // It reads a copy of what was adopted, never the folder itself, and resolves relative folders against it.
                var folder = arguments[arguments.ToList().IndexOf("--project-directory") + 1];
                Assert.EndsWith(Folder + "/immich", folder, StringComparison.Ordinal);
                Copy = folder[..^(Folder + "/immich").Length];
                Assert.Contains("rigging-render-", Copy, StringComparison.Ordinal);
                var file = arguments[arguments.ToList().IndexOf("-f") + 1];
                Assert.Equal(Copy + ComposePath, file);
                Assert.Equal(test._files[ComposePath], File.ReadAllText(file));
                var output = (Rendered ?? StackOperationsTests.Rendered()).Replace(DataFolder, Copy + DataFolder, StringComparison.Ordinal);
                return Task.FromResult(new ComposeResult(true, output, Errors));
            }

            // What's applied is piped in, never read from the files again.
            Assert.False(envFiles);
            Assert.Equal(["--no-start", "--no-deps", "--pull", "never", "--no-build", "--force-recreate"],
                arguments.SkipWhile(a => a != "--no-start").Take(6));
            // Service names come after "--", so one starting with "-" isn't read as an option.
            Assert.Equal("--", arguments.SkipWhile(a => a != "--force-recreate").ElementAt(1));
            Assert.Equal("-", arguments[arguments.ToList().IndexOf("-f") + 1]);
            Applied.Add(input!);
            Applying?.Invoke();
            if (Fails)
            {
                return Task.FromResult(new ComposeResult(false, "", "no"));
            }

            var services = arguments.SkipWhile(a => a != "--").Skip(1).ToArray();
            Recreated.Add(services);
            var doc = JsonNode.Parse(input!)!;
            foreach (var service in services)
            {
                var at = test._containers.FindIndex(c => c.Compose!.Service == service);
                var old = test._containers[at];
                var image = doc["services"]![service]!["image"]!.GetValue<string>();
                var id = (++_made).ToString("x", System.Globalization.CultureInfo.InvariantCulture).PadLeft(64, 'c');
                // As Compose labels it: "-" for the files (which the agent's allow-list leaves out), and with --no-deps only
                // the dependencies recreated along with it. The agent's mapper then puts the rest back.
                var labels = doc["services"]![service]!["labels"]!.AsObject()
                    .ToDictionary(l => l.Key, l => l.Value!.GetValue<string>().Replace("$$", "$", StringComparison.Ordinal), StringComparer.Ordinal);
                var depends = (doc["services"]![service]!["depends_on"] as JsonObject ?? [])
                    .Where(d => services.Contains(d.Key))
                    .Select(d => $"{d.Key}:{d.Value!["condition"]!.GetValue<string>()}:{(d.Value["restart"] is { } r && r.GetValue<bool>() ? "true" : "false")}");
                labels["com.docker.compose.depends_on"] = string.Join(',', depends);
                test._containers[at] = new(id, old.Name, ContainerState.Created, HealthState.None, old.RestartPolicy, old.Created,
                    new ImageInfo(image, image[(image.IndexOf('@', StringComparison.Ordinal) + 1)..]), old.Compose, [], [], old.Mounts, [],
                    ContainerMapper.Restored(labels), old.Risk);
                test._docker.Runs(id, test._docker.ByDigest(image[(image.IndexOf('@', StringComparison.Ordinal) + 1)..]));
            }

            return Task.FromResult(new ComposeResult(true, "", ""));
        }
    }

    private sealed class FakeDocker : IUpdateDocker
    {
        private readonly Dictionary<string, LocalImage> _local = new(StringComparer.Ordinal);
        private readonly Dictionary<string, (string Repository, string Id)> _registry = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _containers = new(StringComparer.Ordinal);

        public List<(string Repository, string Digest)> Pulled { get; } = [];
        public WriteAnswer PullAnswer { get; set; } = new(WriteOutcome.Done);
        public Action? Pulling { get; set; }
        public Action<string>? Reading { get; set; }

        public void Has(string id, string repository, string digest)
        {
            var image = new LocalImage(id, [.. _local.GetValueOrDefault(id)?.RepoDigests ?? [], repository + "@" + digest]);
            foreach (var name in image.RepoDigests.Append(id))
            {
                _local[name] = image;
            }
        }

        public void Registry(string repository, string digest, string id) => _registry[digest] = (repository, id);

        public void Runs(string container, string image) => _containers[container] = image;

        public string ImageOf(string container) => _containers[container];

        public string ByDigest(string digest) => _local.Single(i => i.Key.EndsWith("@" + digest, StringComparison.Ordinal)).Value.Id;

        public Task<Version?> ApiVersionAsync(CancellationToken ct) => Task.FromResult<Version?>(new Version(1, 47));

        public Task<string?> ContainerImageIdAsync(string containerId, CancellationToken ct)
        {
            Reading?.Invoke("id:" + containerId);
            return Task.FromResult(_containers.GetValueOrDefault(containerId));
        }

        public Task<LocalImage?> ImageAsync(string idOrReference, CancellationToken ct)
        {
            Reading?.Invoke("image:" + idOrReference);
            return Task.FromResult(_local.GetValueOrDefault(idOrReference));
        }

        public Task<WriteAnswer> PullAsync(string repository, string digest, RegistryLogin? login, CancellationToken ct)
        {
            if (PullAnswer.Outcome == WriteOutcome.Done)
            {
                Pulled.Add((repository, digest));
                Has(_registry[digest].Id, repository, digest);
                Pulling?.Invoke();
            }

            return Task.FromResult(PullAnswer);
        }
    }

    private sealed class Registry : HttpMessageHandler
    {
        public Dictionary<string, string> Tags { get; } = new(StringComparer.Ordinal);

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (!Tags.TryGetValue(request.RequestUri!.AbsolutePath, out var digest))
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            }

            var response = new HttpResponseMessage(HttpStatusCode.OK);
            response.Headers.Add("Docker-Content-Digest", digest);
            return Task.FromResult(response);
        }
    }
}
