using System.Text;
using Rigging.Agent;
using Rigging.Agent.Alerts;
using Rigging.Agent.Secrets;
using Rigging.Agent.Stacks;
using Rigging.Contracts;
using Rigging.Tests.Channel;

namespace Rigging.Tests.Stacks;

public sealed class StackOperationsTests : IDisposable
{
    private const string Folder = "/path/to/docker";
    private const string ComposePath = Folder + "/immich/compose.yaml";
    private const string ServerId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string DbId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    private readonly string _state = Path.Combine(AppContext.BaseDirectory, $"stacks-{Guid.NewGuid():N}");
    private readonly ManualTime _time = new();
    private readonly SecretStore _store;
    private readonly AgentAlerts _alerts;
    private readonly HostControlSettings _settings;
    private readonly Dictionary<string, string> _files = new(StringComparer.Ordinal) { [ComposePath] = "services:\n  server:\n    image: ghcr.io/immich-app/immich-server\n" };
    private List<ContainerInfo> _containers;
    private ArcaneProjects _arcane = new(false, []);
    private IReadOnlyList<WriteCall> _probe = [new("POST /containers/{id}/start", ProbeStates.Blocked)];

    public StackOperationsTests()
    {
        Directory.CreateDirectory(_state);
        _store = new SecretStore(_state, _time);
        _alerts = new AgentAlerts(_store, new NoTransport(), "host-1", Path.Combine(_state, "none"), _time, TextWriter.Null);
        _settings = new HostControlSettings(_store, _alerts, _time);
        _containers = [Container(ServerId, "immich-server", "server", "ghcr.io/immich-app/immich-server:v1.120"), Container(DbId, "immich-db", "db", "postgres:16")];
    }

    public void Dispose()
    {
        _alerts.Dispose();
        if (Directory.Exists(_state))
        {
            Directory.Delete(_state, recursive: true);
        }
    }

    private static ContainerInfo Container(string id, string name, string service, string image, RiskFlags? risk = null, string project = "immich") =>
        new(id, name, ContainerState.Running, HealthState.None, "unless-stopped", DateTimeOffset.UnixEpoch,
            new ImageInfo(image, "sha256:" + new string('1', 64)),
            new ComposeInfo(project, service, Folder + "/" + project, [Folder + "/" + project + "/compose.yaml"], null),
            [], [], [new MountInfo(MountKind.Bind, "/data", Folder + "/" + project + "/data", null, null, null, false)], [],
            new Dictionary<string, string>(), risk ?? new RiskFlags(false, false, false, false, false, []));

    private StackOperations Ops() => new(new FakeOperations(() => _containers), _ => Task.FromResult(_arcane),
        new ProjectRegistry(_state, _store), _settings, _store, _alerts, _ => Task.FromResult(_probe), _time)
    {
        ReadFile = path => _files.TryGetValue(path, out var text) ? Encoding.UTF8.GetBytes(text) : null,
    };

    private void AllowFolder()
    {
        Assert.True(_settings.Apply(new(StackSettingKinds.AddFolder, Folder)).Ok);
        _time.Advance(HostControlSettings.CoolDown);
    }

    private static async Task<StackReply> AdoptAsync(StackOperations ops)
    {
        var plan = await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.True(plan.Ok, plan.Message);
        return await ops.AdoptAsync(new("immich", plan.Plan!.Hash), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Adopting_records_the_project_and_an_encrypted_snapshot_and_releasing_forgets_both()
    {
        AllowFolder();
        var ops = Ops();
        var adopted = await AdoptAsync(ops);
        Assert.True(adopted.Ok, adopted.Message);

        var entry = new ProjectRegistry(_state, _store).Find("immich")!;
        Assert.Equal((StackSources.Adopted, StackExecutors.Agent), (entry.Source, entry.Executor));
        Assert.Equal(["db", "server"], entry.Services.Select(s => s.Name));
        Assert.Equal("ghcr.io/immich-app/immich-server", entry.Services.Single(s => s.Name == "server").Repository);
        Assert.Equal([ServerId], entry.Services.Single(s => s.Name == "server").ContainerIds);
        Assert.Equal([Folder + "/immich/data"], entry.Folders);
        Assert.Equal(SecretKinds.ComposeSnapshot, _store.Get(StackOperations.SnapshotPrefix + "immich")!.Kind);
        // The compose file itself is never in the registry in plain text, nor anywhere in the state folder.
        foreach (var file in Directory.EnumerateFiles(_state, "*", SearchOption.AllDirectories))
        {
            Assert.DoesNotContain("image: ghcr.io", File.ReadAllText(file), StringComparison.Ordinal);
        }

        var release = await ops.ReleaseAsync(new("immich"));
        var released = await ops.ReleaseAsync(new("immich", release.Plan!.Hash));
        Assert.True(released.Ok, released.Message);
        Assert.Null(new ProjectRegistry(_state, _store).Find("immich"));
        Assert.Null(_store.Get(StackOperations.SnapshotPrefix + "immich"));
    }

    [Fact]
    public async Task A_plan_whose_basis_moved_is_refused()
    {
        AllowFolder();
        var ops = Ops();
        var plan = await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        _containers[0] = Container(new string('c', 64), "immich-server", "server", "ghcr.io/immich-app/immich-server:v1.121");
        var reply = await ops.AdoptAsync(new("immich", plan.Plan!.Hash), TestContext.Current.CancellationToken);
        Assert.Equal(StackCodes.BasisMoved, reply.Code);
        Assert.Null(new ProjectRegistry(_state, _store).Find("immich"));

        _files[ComposePath] += "# changed\n";
        var again = await ops.AdoptAsync(new("immich", reply.Plan!.Hash), TestContext.Current.CancellationToken);
        Assert.Equal(StackCodes.BasisMoved, again.Code);
    }

    [Fact]
    public async Task Projects_that_fail_the_checks_stay_read_only_with_the_reason()
    {
        var ops = Ops();
        Assert.Contains("No folders are allowed", (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Message, StringComparison.Ordinal);

        // Folders wait 15 minutes.
        _settings.Apply(new(StackSettingKinds.AddFolder, Folder));
        Assert.False((await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Ok);
        _time.Advance(HostControlSettings.CoolDown);
        Assert.True((await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Ok);

        _containers.Add(Container(new string('d', 64), "immich-ml", "ml", "ghcr.io/immich-app/immich-machine-learning",
            new RiskFlags(true, false, false, false, false, [])));
        var risky = await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.False(risky.Ok);
        Assert.Contains("privileged", risky.Message, StringComparison.Ordinal);

        _containers = [Container(ServerId, "vaultwarden", "vaultwarden", "vaultwarden/server:latest", project: "vault")];
        _files[Folder + "/vault/compose.yaml"] = "services: {}";
        Assert.Equal(StackCodes.Protected, (await ops.AdoptAsync(new("vault"), TestContext.Current.CancellationToken)).Code);

        _containers = [Container(ServerId, "immich-server", "server", "ghcr.io/immich-app/immich-server")];
        _arcane = new(true, [new ArcaneProject("1", "immich", "running", 1, 1, ComposeName: "immich")]);
        Assert.Equal(StackCodes.ExecutorIsArcane, (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Code);
        _arcane = new(true, [], "The agent couldn't reach Arcane.");
        Assert.False((await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Ok);
    }

    [Fact]
    public async Task A_compose_file_outside_the_allowed_folders_is_refused()
    {
        _settings.Apply(new(StackSettingKinds.AddFolder, "/path/to/other"));
        _time.Advance(HostControlSettings.CoolDown);
        var reply = await Ops().AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.Contains("isn't inside an allowed folder", reply.Message, StringComparison.Ordinal);
        Assert.False(StackOperations.Inside("/path/to/other/../docker/x.yaml", ["/path/to/other"]));
        Assert.False(StackOperations.Inside("/path/to/otherness/x.yaml", ["/path/to/other"]));
    }

    [Fact]
    public async Task An_edited_registry_is_damaged_and_never_written_over()
    {
        AllowFolder();
        var ops = Ops();
        await AdoptAsync(ops);
        var path = Path.Combine(_state, ProjectRegistry.FileName);
        File.WriteAllText(path, File.ReadAllText(path).Replace("adopted", "created", StringComparison.Ordinal));

        var (_, problem) = new ProjectRegistry(_state, _store).Read();
        Assert.NotNull(problem);
        Assert.Equal(StackCodes.RegistryDamaged, (await ops.ReleaseAsync(new("immich"))).Code);
        Assert.Equal(StackCodes.RegistryDamaged, (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Code);
    }

    [Fact]
    public void The_registry_key_is_reserved()
    {
        Assert.Throws<AgentRefusal>(() => _store.Put(ProjectRegistry.KeyName, new(SecretKinds.Other, "chosen-by-the-control-plane", [])));
        Assert.Equal("rigging/registry-hmac", ProjectRegistry.KeyName);
    }

    [Fact]
    public async Task Status_reports_the_probe_and_the_proxy_lines()
    {
        var status = await Ops().StatusAsync(TestContext.Current.CancellationToken);
        Assert.False(status.WritesAvailable);
        Assert.Contains(status.ProxyLines, l => l.Contains("-allowPOST=", StringComparison.Ordinal));
        Assert.Contains(status.Projects, p => p is { Project: "immich", Adopted: false } && p.Problems.Count > 0);
        Assert.Contains("vaultwarden/server", status.DefaultProtected);
    }

    [Fact]
    public void Settings_widen_only_after_the_cool_down_and_narrow_at_once()
    {
        Assert.True(_settings.Apply(new(StackSettingKinds.AddProtected, "ghcr.io/example/app")).Ok);
        Assert.Contains("ghcr.io/example/app", _settings.Current().Protected);

        _settings.Apply(new(StackSettingKinds.RemoveProtected, "ghcr.io/example/app"));
        _time.Advance(HostControlSettings.CoolDown - TimeSpan.FromSeconds(1));
        Assert.Contains("ghcr.io/example/app", _settings.Current().Protected);
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.DoesNotContain("ghcr.io/example/app", _settings.Current().Protected);

        Assert.False(_settings.Apply(new(StackSettingKinds.RemoveProtected, "vaultwarden/server")).Ok);

        _settings.Apply(new(StackSettingKinds.AddFolder, "/path/to/apps"));
        Assert.True(_settings.Apply(new(StackSettingKinds.AddFolder, "/path/to/apps", Cancel: true)).Ok);
        _time.Advance(HostControlSettings.CoolDown);
        Assert.Empty(_settings.Current().Folders);

        Assert.False(_settings.Apply(new(StackSettingKinds.AddFolder, "relative/path")).Ok);
        Assert.False(_settings.Apply(new(StackSettingKinds.AddFolder, "/path/../etc")).Ok);
        Assert.Equal("/path/to/x", HostControlSettings.Normalize(StackSettingKinds.AddFolder, "/path//to/x/"));
    }

    private sealed class NoTransport : IAlertTransport
    {
        public Task<AlertResult> SendAsync(AlertTarget target, AgentAlert alert, CancellationToken ct) =>
            Task.FromResult(new AlertResult(true, "ok", false));
    }

    private sealed class FakeOperations(Func<List<ContainerInfo>> containers) : IAgentOperations
    {
        public Task<HostFacts> HostFactsAsync(CancellationToken ct) => throw new NotSupportedException();

        public Task<InventorySnapshot> InventoryListAsync(CancellationToken ct) =>
            Task.FromResult(new InventorySnapshot(DateTimeOffset.UnixEpoch, [.. containers()]));

        public Task<ContainerInfo?> InventoryGetAsync(string idOrName, CancellationToken ct) => throw new NotSupportedException();

        public Task<WritableLayer?> WritableLayerAsync(string idOrName, CancellationToken ct) => throw new NotSupportedException();

        public Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct) => throw new NotSupportedException();
    }
}
