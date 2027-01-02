using System.Net;
using System.Text.Json.Nodes;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Agent.Jobs;
using Rigging.Agent.Stacks;
using Rigging.Contracts;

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
        return new(new FakeOperations(() => _containers)
            {
                Networks = [new(DefaultNetwork, "immich_default")],
                HostNetworks = [new("immich_default", []), new("bridge", [])],
                // Each look at a container is ten seconds on the agent's clock.
                Asked = () => _time.Advance(TimeSpan.FromSeconds(10)),
            }, _ => Task.FromResult(_arcane),
            new ProjectRegistry(_state, _store), _settings, _store, _alerts, _ => Task.FromResult(_probe), _time)
        {
            ReadFile = path => _files.TryGetValue(path, out var text) ? System.Text.Encoding.UTF8.GetBytes(text) : null,
            FileExists = path => _files.ContainsKey(path),
            FolderExists = _ => true,
            Writes = _writes,
            Jobs = _jobs ??= new AgentJobs(TextWriter.Null, _time),
            DependencyPoll = TimeSpan.FromMilliseconds(2),
            Compose = _compose,
            Docker = _docker,
            Registries = new RegistryChecker(_registry, _time),
            HostId = "host-1",
        };
    }

    // Writes and updates on, immich adopted with both services running; the server's tag has moved on.
    private async Task<StackOperations> UpdatableAsync()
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
                var health = _docker.ImageOf(id) == "server-new" ? _newHealth : HealthState.None;
                _containers[at] = With(_containers[at], ContainerState.Running, health);
            }
        };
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
            Assert.Equal("-", arguments[arguments.ToList().IndexOf("-f") + 1]);
            Applied.Add(input!);
            if (Fails)
            {
                return Task.FromResult(new ComposeResult(false, "", "no"));
            }

            var services = arguments.SkipWhile(a => a != "--force-recreate").Skip(1).ToArray();
            Recreated.Add(services);
            var doc = JsonNode.Parse(input!)!;
            foreach (var service in services)
            {
                var at = test._containers.FindIndex(c => c.Compose!.Service == service);
                var old = test._containers[at];
                var image = doc["services"]![service]!["image"]!.GetValue<string>();
                var id = (++_made).ToString("x", System.Globalization.CultureInfo.InvariantCulture).PadLeft(64, 'c');
                test._containers[at] = new(id, old.Name, ContainerState.Created, HealthState.None, old.RestartPolicy, old.Created,
                    new ImageInfo(image, image[(image.IndexOf('@', StringComparison.Ordinal) + 1)..]), old.Compose, [], [], old.Mounts, [],
                    new Dictionary<string, string>(old.AllowedLabels) { ["io.rigging.managed"] = "true" }, old.Risk);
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

        public void Has(string id, string repository, string digest)
        {
            var image = new LocalImage(id, [repository + "@" + digest]);
            _local[id] = image;
            _local[repository + "@" + digest] = image;
        }

        public void Registry(string repository, string digest, string id) => _registry[digest] = (repository, id);

        public void Runs(string container, string image) => _containers[container] = image;

        public string ImageOf(string container) => _containers[container];

        public string ByDigest(string digest) => _local.Single(i => i.Key.EndsWith("@" + digest, StringComparison.Ordinal)).Value.Id;

        public Task<Version?> ApiVersionAsync(CancellationToken ct) => Task.FromResult<Version?>(new Version(1, 47));

        public Task<string?> ContainerImageIdAsync(string containerId, CancellationToken ct) =>
            Task.FromResult(_containers.GetValueOrDefault(containerId));

        public Task<LocalImage?> ImageAsync(string idOrReference, CancellationToken ct) =>
            Task.FromResult(_local.GetValueOrDefault(idOrReference));

        public Task<WriteAnswer> PullAsync(string repository, string digest, RegistryLogin? login, CancellationToken ct)
        {
            if (PullAnswer.Outcome == WriteOutcome.Done)
            {
                Pulled.Add((repository, digest));
                Has(_registry[digest].Id, repository, digest);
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
