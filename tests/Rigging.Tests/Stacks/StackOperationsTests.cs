using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent;
using Rigging.Agent.Alerts;
using Rigging.Agent.Secrets;
using Rigging.Agent.Stacks;
using Rigging.Contracts;
using Rigging.Tests.Channel;

namespace Rigging.Tests.Stacks;

public sealed partial class StackOperationsTests : IDisposable
{
    private const string Folder = "/path/to/docker";
    private const string ComposePath = Folder + "/immich/compose.yaml";
    private const string ServerId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string DbId = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    private readonly string _state = Path.Combine(AppContext.BaseDirectory, $"stacks-{Guid.NewGuid():N}");
    private readonly ManualTime _time = new();
    private readonly SecretStore _store;
    private readonly Mailbox _mail = new();
    private readonly AgentAlerts _alerts;
    private readonly HostControlSettings _settings;
    private readonly Dictionary<string, string> _files = new(StringComparer.Ordinal) { [ComposePath] = "services:\n  server:\n    image: ghcr.io/immich-app/immich-server\n" };
    private readonly HashSet<string> _unreadable = new(StringComparer.Ordinal);
    private List<ContainerInfo> _containers;
    private ArcaneProjects _arcane = new(false, []);
    private IReadOnlyList<WriteCall> _probe = [new("POST /containers/{id}/start", ProbeStates.Blocked)];

    public StackOperationsTests()
    {
        Directory.CreateDirectory(_state);
        _store = new SecretStore(_state, _time);
        _alerts = new AgentAlerts(_store, _mail, "host-1", Path.Combine(_state, "none"), _time, TextWriter.Null) { RetryDelays = [] };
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

    private static ContainerInfo Container(string id, string name, string service, string image, RiskFlags? risk = null, string project = "immich",
        string? composeFile = null) =>
        new(id, name, ContainerState.Running, HealthState.None, "unless-stopped", DateTimeOffset.UnixEpoch,
            new ImageInfo(image, "sha256:" + new string('1', 64)),
            new ComposeInfo(project, service, Folder + "/" + project, [composeFile ?? Folder + "/" + project + "/compose.yaml"], null),
            [], [], [new MountInfo(MountKind.Bind, "/data", Folder + "/" + project + "/data", null, null, null, false)], [],
            new Dictionary<string, string>(), risk ?? new RiskFlags(false, false, false, false, false, []));

    private StackOperations Ops() => new(new FakeOperations(() => _containers), _ => Task.FromResult(_arcane),
        new ProjectRegistry(_state, _store), _settings, _store, _alerts, _ => Task.FromResult(_probe), _time)
    {
        ReadFile = path => _files.TryGetValue(path, out var text) ? Encoding.UTF8.GetBytes(text) : null,
        FileExists = path => _files.ContainsKey(path) || _unreadable.Contains(path),
        FolderExists = _ => true,
    };

    // A mailbox without a password needs no sealed secret, so a test can confirm it as a working alert target.
    private async Task AlertsWorkAsync()
    {
        var saved = _alerts.Save(new AgentAlertSaveArgs(AgentAlertChannels.Email, new Dictionary<string, string>
        {
            ["host"] = "mail.example.com",
            ["from"] = "rigging@example.com",
            ["to"] = "admin@example.com",
        }));
        Assert.True(saved.Ok, saved.Message);
        Assert.True((await _alerts.TestAsync(TestContext.Current.CancellationToken)).Ok);
        var code = Regex.Match(_mail.Sent[^1].Text, "type this code in Rigging: ([A-Z0-9]+)").Groups[1].Value;
        Assert.True(_alerts.Confirm(code).Ok);
        await _alerts.Sending;
    }

    private async Task WidenAsync(string kind, string value, HostControlSettings? settings = null)
    {
        var reply = (settings ?? _settings).Apply(new(kind, value));
        Assert.True(reply.Ok, reply.Message);
        await _alerts.Sending;
        _time.Advance(HostControlSettings.CoolDown);
    }

    private async Task AllowFolder()
    {
        await AlertsWorkAsync();
        await WidenAsync(StackSettingKinds.AddFolder, Folder);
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
        await AllowFolder();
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
    public async Task The_export_of_an_adopted_project_blanks_values_and_gives_only_env_names()
    {
        await AllowFolder();
        _files[ComposePath] = """
            services:
              server:
                image: ghcr.io/immich-app/immich-server
                environment:
                  DB_PASSWORD: ${DB_PASSWORD}
                  UPLOAD: CanaryLiteral
                command: ["start", "--key", "CanaryFromEnv"]
            """;
        _files[Folder + "/immich/.env"] = "DB_PASSWORD=CanaryFromEnv\nTZ=CanaryZone\n";
        var ops = Ops();
        Assert.True((await AdoptAsync(ops)).Ok);

        var export = await ops.ExportAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.Equal((StackSources.Adopted, (string?)null), (export.Source, export.Problem));
        Assert.Equal(["DB_PASSWORD", "TZ"], export.EnvNames);
        var file = Assert.Single(export.Files);
        Assert.Equal((ComposePath, (string?)null), (file.Name, file.Note));
        Assert.Contains("${DB_PASSWORD}", file.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("Canary", file.Text, StringComparison.Ordinal);

        // Gone from the disk: the copy kept at adoption, still blanked.
        _files.Clear();
        var kept = Assert.Single((await ops.ExportAsync(new("immich"), TestContext.Current.CancellationToken)).Files);
        Assert.Contains("copy kept", kept.Note, StringComparison.Ordinal);
        Assert.DoesNotContain("Canary", kept.Text, StringComparison.Ordinal);

        // Neither adopted nor Arcane's: nothing is read.
        var other = await ops.ExportAsync(new("elsewhere"), TestContext.Current.CancellationToken);
        Assert.Empty(other.Files);
        Assert.Contains("isn't adopted", other.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Accepting_changes_shows_what_changed_with_the_values_blanked()
    {
        await AllowFolder();
        var env = Folder + "/immich/.env";
        _files[ComposePath] = """
            services:
              server:
                image: ghcr.io/immich-app/immich-server
                environment:
                  TOKEN: CanaryOldToken
                  DB_PASSWORD: ${DB_PASSWORD}
            """;
        _files[env] = "DB_PASSWORD=CanaryOldPassword1\nTZ=CanaryZone\n";
        var ops = Ops();
        Assert.True((await AdoptAsync(ops)).Ok);

        _files[ComposePath] = """
            services:
              server:
                image: ghcr.io/immich-app/immich-server
                environment:
                  TOKEN: CanaryNewToken
                  DB_PASSWORD: ${DB_PASSWORD}
                ports:
                  - "9999:2283"
                command: ["--password", "CanaryOldPassword1"]
            """;
        _files[env] = "DB_PASSWORD=CanaryNewPassword2\nADDED=CanaryAdded\n";

        var plan = (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Plan!;

        var compose = plan.Diffs!.Single(d => d.Path == ComposePath);
        Assert.Contains(compose.Lines, l => l.StartsWith("+ ", StringComparison.Ordinal) && l.Contains("9999:2283", StringComparison.Ordinal));
        var variables = plan.Diffs!.Single(d => d.Path == env);
        Assert.Equal(["+ ADDED", "- TZ", "~ DB_PASSWORD has a new value"], variables.Lines);
        // The old file's secrets too, and one that's now written out somewhere else.
        Assert.DoesNotContain("Canary", JsonSerializer.Serialize(plan), StringComparison.Ordinal);

        // The first adoption has nothing to compare with.
        var release = await ops.ReleaseAsync(new("immich"));
        Assert.True((await ops.ReleaseAsync(new("immich", release.Plan!.Hash))).Ok);
        Assert.Null((await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Plan!.Diffs);
    }

    [Fact]
    public void A_change_only_to_a_blanked_value_says_so_and_shows_no_line()
    {
        var diff = Assert.Single(ComposeDiff.Of(
            new Dictionary<string, string> { ["/a/compose.yaml"] = "services:\n  a:\n    environment:\n      KEY: one\n" },
            new Dictionary<string, string> { ["/a/compose.yaml"] = "services:\n  a:\n    environment:\n      KEY: two\n" }, ComposeAt));

        Assert.Empty(diff.Lines);
        Assert.Contains("blanked values", diff.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void Only_the_lines_around_a_change_are_shown_and_a_file_that_cant_be_read_safely_shows_none()
    {
        static string Services(int ports) =>
            "services:\n  a:\n    image: nginx\n    ports:\n" + string.Concat(Enumerable.Range(0, ports).Select(i => $"      - \"{8000 + i}:80\"\n"));
        var diff = Assert.Single(ComposeDiff.Of(
            new Dictionary<string, string> { ["/a/compose.yaml"] = Services(20) },
            new Dictionary<string, string> { ["/a/compose.yaml"] = Services(21) }, ComposeAt));

        Assert.Equal("…", diff.Lines[0]);
        Assert.Equal(3, diff.Lines.Count(l => l != "…"));
        Assert.Contains("8020:80", diff.Lines[^1], StringComparison.Ordinal);

        var unreadable = Assert.Single(ComposeDiff.Of(
            new Dictionary<string, string> { ["/a/compose.yaml"] = "services: {}\n" },
            new Dictionary<string, string> { ["/a/compose.yaml"] = "- CanaryNotACompose\n" }, ComposeAt));
        Assert.Empty(unreadable.Lines);
        Assert.Contains("compare it yourself", unreadable.Note, StringComparison.Ordinal);
    }

    private static readonly HashSet<string> ComposeAt = ["/a/compose.yaml", "/a/compose.conf"];

    private static IReadOnlyList<StackFileDiff> Diff(string path, string before, string after) => ComposeDiff.Of(
        new Dictionary<string, string> { [path] = before }, new Dictionary<string, string> { [path] = after }, ComposeAt);

    // The same literal is secret on one side by its name, and sits in a command with nothing to mark it on the other.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void What_either_side_shows_to_be_secret_is_blanked_in_both(bool secretFirst)
    {
        const string AsPassword = "services:\n  a:\n    environment:\n      DB_PASSWORD: CanaryWord77x\n";
        const string InCommand = "services:\n  a:\n    command: [\"serve\", \"CanaryWord77x\"]\n";

        var diff = secretFirst ? Diff("/a/compose.yaml", AsPassword, InCommand) : Diff("/a/compose.yaml", InCommand, AsPassword);

        Assert.NotEmpty(Assert.Single(diff).Lines);
        Assert.DoesNotContain("CanaryWord77x", JsonSerializer.Serialize(diff), StringComparison.Ordinal);
    }

    // A credential blanked by its name somewhere, and the same literal with nothing to mark it in the other version.
    [Theory]
    [InlineData("labels:\n      homepage.widget.password: 90817263", true)]
    [InlineData("labels:\n      homepage.widget.password: 90817263", false)]
    [InlineData("labels:\n      - homepage.widget.password=90817263", true)]
    [InlineData("x_settings:\n      api_token: 90817263", false)]
    [InlineData("command: [\"serve\", \"--password\", \"90817263\"]", true)]
    [InlineData("command: serve --db-password=90817263", false)]
    [InlineData("environment:\n      DATABASE_URL: postgres://app:90817263@db/app", true)]
    [InlineData("environment:\n      DB_PASSWORD: ${DB_PASSWORD:-90817263}", true)]
    [InlineData("labels:\n      app.token: ${APP_TOKEN:-90817263}", false)]
    [InlineData("command: [\"serve\", \"--password=${P:-90817263}\"]", false)]
    [InlineData("image: x\nsecrets:\n  db_pw:\n    content: \"90817263\"", true)]
    public void A_credential_blanked_anywhere_is_blanked_wherever_else_it_turns_up(string marked, bool markedFirst)
    {
        var withMark = $"services:\n  a:\n    {marked}\n";
        const string Bare = "services:\n  a:\n    command: [\"serve\", \"90817263\"]\n";

        var diff = markedFirst ? Diff("/a/compose.yaml", withMark, Bare) : Diff("/a/compose.yaml", Bare, withMark);

        Assert.NotEmpty(Assert.Single(diff).Lines);
        Assert.DoesNotContain("90817263", JsonSerializer.Serialize(diff), StringComparison.Ordinal);
        // The export, which reads one file at a time here.
        Assert.DoesNotContain("90817263",
            ComposeRedactor.Redact(withMark + "  b:\n    command: [\"serve\", \"90817263\"]\n"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("command: [\"serve\", \"--password\", \"reef walnut kite\"]", "reef walnut kite")]
    [InlineData("command: [\"serve\", \"--password=reef walnut kite\"]", "reef walnut kite")]
    [InlineData("command: [\"redis-cli\", \"-a\", \"90817263\"]", "90817263")]
    [InlineData("command: redis-cli -a 90817263 ping", "90817263")]
    [InlineData("command: mysql -uroot -p90817263x", "90817263x")]
    [InlineData("command: curl -u app:90817263x http://nas", "90817263x")]
    [InlineData("command: curl --user=app:90817263x http://nas", "90817263x")]
    [InlineData("command: curl -u 123456:90817263 http://nas", "90817263")]
    [InlineData("command: curl -u app:123.456 http://nas", "123.456")]
    [InlineData("command: redis-cli -a 001234 ping", "001234")]
    [InlineData("labels:\n      app.cookie: reefwalnutkite", "reefwalnutkite")]
    [InlineData("labels:\n      - app.cookie=reefwalnutkite", "reefwalnutkite")]
    [InlineData("x_settings:\n      session_cookie: reefwalnutkite", "reefwalnutkite")]
    [InlineData("x_settings:\n      password:\n        value: reefwalnutkite", "reefwalnutkite")]
    [InlineData("labels:\n      x.password.primary: reefwalnutkite", "reefwalnutkite")]
    public void A_commands_arguments_and_a_secret_label_are_followed(string marked, string value)
    {
        var shown = ComposeRedactor.Redact($"services:\n  a:\n    {marked}\n  b:\n    command: [\"serve\", \"{value}\"]\n");

        Assert.NotNull(shown);
        Assert.DoesNotContain(value, shown, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("redis-cli -p 16379 ping", "16379")]
    [InlineData("serve -p 18080:18080", "18080:18080")]
    [InlineData("docker run -u 100099:100099 x", "100099:100099")]
    [InlineData("curl -u appuser http://nas", "appuser")]
    [InlineData("docker run -u appuser:appgroup x", "appuser:appgroup")]
    [InlineData("sh -c \"mkdir -p /var/lib/postgresql/data && serve\"", "/var/lib/postgresql/data")]
    [InlineData("rsync -a ./photos/ /backup/", "./photos/")]
    public void A_port_a_folder_or_a_user_after_a_short_flag_isnt_blanked_everywhere(string command, string value)
    {
        var shown = ComposeRedactor.Redact($"services:\n  a:\n    command: {command}\n  b:\n    labels:\n      note: \"{value}\"\n");

        Assert.Contains(value, shown, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("traefik.http.routers.authentik.entrypoints", "websecure")]
    [InlineData("traefik.http.routers.authentik.tls.certresolver", "letsencrypt")]
    public void A_label_blanked_for_part_of_its_name_isnt_blanked_everywhere(string key, string value)
    {
        foreach (var label in new[] { $"labels:\n      {key}: {value}", $"labels:\n      - {key}={value}" })
        {
            var shown = ComposeRedactor.Redact($"services:\n  a:\n    {label}\n  b:\n    labels:\n      note: {value}\n");

            Assert.Contains($"note: {value}", shown, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task An_environment_file_named_like_a_compose_file_is_compared_by_name()
    {
        await AllowFolder();
        var project = Folder + "/immich/project.conf";
        var env = Folder + "/immich/compose.yaml";
        _containers = [Container(ServerId, "immich-server", "server", "ghcr.io/immich-app/immich-server", composeFile: project)];
        _files[project] = "services:\n  server:\n    env_file: compose.yaml\n";
        _files[env] = "APP_SETTING: CanaryOld\n";
        var ops = Ops();
        var adopted = await AdoptAsync(ops);
        Assert.True(adopted.Ok, adopted.Message);
        _files[env] = "APP_SETTING: CanaryNew\n";

        var plan = (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Plan!;

        Assert.Equal(["~ APP_SETTING has a new value"], Assert.Single(plan.Diffs!).Lines);
        Assert.DoesNotContain("Canary", JsonSerializer.Serialize(plan), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("A.B=one\nC-D=one\n", "A.B=two\nC-D=one\n", "~ A.B has a new value", "Only variable names")]
    [InlineData("FROM_SHELL\n", "OTHER_SHELL\n", null, "can't name")]
    [InlineData("A=1\n", "A=2\nFROM_SHELL\n", "~ A has a new value", "can't name")]
    [InlineData("A=\"x\" one\n", "A=\"x\" two\n", null, "can't name")]
    [InlineData("A=1\n", "# now with a comment\n\nA=1\n", null, "Only comments or layout changed")]
    [InlineData("\uFEFF# one\nA=1\n", "\uFEFF# two\nA=1\n", null, "Only comments or layout changed")]
    [InlineData("A=1 # before\n", "A=1 # after\n", null, "Only comments or layout changed")]
    [InlineData("A=\"x # y\" one\n", "A=\"x # y\" two\n", null, "can't name")]
    public void An_environment_file_says_only_comments_changed_only_when_they_did(string before, string after, string? line, string note)
    {
        var diff = Assert.Single(Diff("/a/.env", before, after));

        Assert.Equal(line is null ? [] : [line], diff.Lines);
        Assert.Contains(note, diff.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void Every_variable_is_compared_however_many_there_are()
    {
        var before = string.Concat(Enumerable.Range(0, 600).Select(i => $"V{i}=1\n"));

        var diff = Assert.Single(Diff("/a/.env", before, before.Replace("V599=1", "V599=2", StringComparison.Ordinal)));

        Assert.Equal(["~ V599 has a new value"], diff.Lines);
    }

    // A file's role decides, not its name: a compose file can be called anything, and so can an environment file.
    [Fact]
    public void Compose_files_are_compared_by_line_and_every_other_file_by_name()
    {
        var compose = Assert.Single(Diff("/a/compose.conf", "services:\n  a:\n    image: nginx\n", "services:\n  a:\n    image: caddy\n"));
        Assert.Contains(compose.Lines, l => l.Contains("caddy", StringComparison.Ordinal));

        var env = Assert.Single(Diff("/a/settings.yaml", "APP_SETTING: CanaryOld\n", "APP_SETTING: CanaryNew\n"));
        Assert.Equal(["~ APP_SETTING has a new value"], env.Lines);
    }

    [Fact]
    public void A_service_or_volume_named_x_is_still_shown()
    {
        const string Before = "services:\n  x-worker:\n    image: nginx\nvolumes:\n  x-data:\n";

        var diff = Assert.Single(Diff("/a/compose.yaml", Before, Before.Replace("nginx", "caddy", StringComparison.Ordinal) + "  x-note: CanaryBare\n"));

        Assert.Contains(diff.Lines, l => l.Contains("caddy", StringComparison.Ordinal));
        Assert.Contains(diff.Lines, l => l.Contains("x-note", StringComparison.Ordinal));
        Assert.DoesNotContain("CanaryBare", JsonSerializer.Serialize(diff), StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_the_kept_copy_gone_the_plan_says_why_it_shows_nothing()
    {
        await AllowFolder();
        var ops = Ops();
        Assert.True((await AdoptAsync(ops)).Ok);
        _store.ChangeReserved(new Dictionary<string, SecretPut?> { [StackOperations.SnapshotPrefix + "immich"] = null });
        _files[ComposePath] += "# changed\n";

        var plan = (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Plan!;

        Assert.Contains("couldn't read it", Assert.Single(plan.Diffs!).Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_export_reads_a_projects_files_together()
    {
        await AllowFolder();
        _files[ComposePath] = """
            services:
              server:
                image: ghcr.io/immich-app/immich-server
                env_file: settings.yaml
                environment:
                  DB_PASSWORD: CanaryWord77x
              db:
                command: ["serve", "CanaryWord88y"]
            """;
        _files[Folder + "/immich/compose.override.yaml"] = "services:\n  db:\n    entrypoint: [\"run\", \"CanaryWord77x\"]\n";
        _files[Folder + "/immich/settings.yaml"] = "API_PASSWORD: CanaryWord88y\n";
        var ops = Ops();
        Assert.True((await AdoptAsync(ops)).Ok);

        var export = await ops.ExportAsync(new("immich"), TestContext.Current.CancellationToken);

        Assert.Equal(2, export.Files.Count);
        Assert.All(export.Files, f => Assert.DoesNotContain("CanaryWord", f.Text, StringComparison.Ordinal));
        Assert.Empty(export.EnvNames);
    }

    [Fact]
    public async Task The_export_of_a_project_with_no_containers_keeps_each_files_role()
    {
        await AllowFolder();
        _files[ComposePath] = "services:\n  server:\n    env_file: settings.yaml\n    command: [\"serve\", \"CanaryWord77x\"]\n";
        _files[Folder + "/immich/settings.yaml"] = "API_PASSWORD: CanaryWord77x\n";
        var ops = Ops();
        Assert.True((await AdoptAsync(ops)).Ok);
        _containers = [];

        var export = await ops.ExportAsync(new("immich"), TestContext.Current.CancellationToken);

        Assert.Equal(ComposePath, Assert.Single(export.Files).Name);
        Assert.DoesNotContain("CanaryWord", export.Files[0].Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_plan_whose_basis_moved_is_refused()
    {
        await AllowFolder();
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
        await AlertsWorkAsync();
        _settings.Apply(new(StackSettingKinds.AddFolder, Folder));
        await _alerts.Sending;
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
        var arcanes = await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.Equal(StackCodes.ExecutorIsArcane, arcanes.Code);
        // It's never adopted, so it isn't told to sort anything out.
        Assert.DoesNotContain("folder", arcanes.Message, StringComparison.OrdinalIgnoreCase);
        _arcane = new(true, [], "The agent couldn't reach Arcane.");
        Assert.False((await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Ok);
    }

    [Fact]
    public async Task A_compose_file_outside_the_allowed_folders_is_refused()
    {
        await AlertsWorkAsync();
        await WidenAsync(StackSettingKinds.AddFolder, "/path/to/other");
        var reply = await Ops().AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.Contains("isn't inside an allowed folder", reply.Message, StringComparison.Ordinal);
        Assert.False(StackOperations.Inside("/path/to/other/../docker/x.yaml", ["/path/to/other"]));
        Assert.False(StackOperations.Inside("/path/to/otherness/x.yaml", ["/path/to/other"]));
    }

    [Fact]
    public async Task An_edited_registry_is_damaged_and_never_written_over()
    {
        await AllowFolder();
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
    public async Task Settings_widen_only_after_the_cool_down_and_narrow_at_once()
    {
        await AlertsWorkAsync();
        Assert.True(_settings.Apply(new(StackSettingKinds.AddProtected, "ghcr.io/example/app")).Ok);
        Assert.Contains("ghcr.io/example/app", _settings.Current().Protected);

        _settings.Apply(new(StackSettingKinds.RemoveProtected, "ghcr.io/example/app"));
        await _alerts.Sending;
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

    [Fact]
    public async Task A_widening_is_refused_without_a_working_alert_target_and_narrowing_is_not()
    {
        var refused = _settings.Apply(new(StackSettingKinds.AddFolder, Folder));
        Assert.False(refused.Ok);
        Assert.Contains("alert target", refused.Message, StringComparison.Ordinal);
        Assert.Empty(_settings.Current().Pending);
        Assert.True(_settings.Apply(new(StackSettingKinds.AddProtected, "example/app")).Ok);
        Assert.False(_settings.Apply(new(StackSettingKinds.RemoveProtected, "example/app")).Ok);
        Assert.Contains("example/app", _settings.Current().Protected);
        await _alerts.Sending;
    }

    [Fact]
    public async Task A_widening_whose_warning_never_arrived_does_not_happen()
    {
        await AlertsWorkAsync();
        _mail.Down = true;
        await WidenAsync(StackSettingKinds.AddFolder, Folder);
        var state = _settings.Current();
        Assert.Empty(state.Folders);
        Assert.Equal(AgentAlertWarnings.Failed, Assert.Single(HostControlSettings.PendingOf(state)).Warning);

        // Asking again warns again, and starts the 15 minutes over.
        _mail.Down = false;
        await WidenAsync(StackSettingKinds.AddFolder, Folder);
        Assert.Equal([Folder], _settings.Current().Folders);
    }

    [Fact]
    public async Task A_warning_lost_in_a_restart_is_sent_again_and_the_wait_starts_over()
    {
        await AlertsWorkAsync();
        _mail.Stuck = true;
        Assert.True(_settings.Apply(new(StackSettingKinds.AddFolder, Folder)).Ok);
        _time.Advance(HostControlSettings.CoolDown);
        Assert.Empty(_settings.Current().Folders);
        await UntilAsync(() => _mail.Held);

        _mail.Stuck = false;
        _mail.Sent.Clear();
        var restarted = new HostControlSettings(_store, _alerts, _time);
        restarted.Resume();
        await _mail.ArrivedAsync();
        Assert.Equal("container setting widening asked for", Assert.Single(_mail.Sent).Title);
        await UntilAsync(() => HostControlSettings.PendingOf(restarted.Current()).SingleOrDefault()?.Warning == AgentAlertWarnings.Delivered);
        Assert.Empty(restarted.Current().Folders);
        _time.Advance(HostControlSettings.CoolDown);
        Assert.Equal([Folder], restarted.Current().Folders);
    }

    [Theory]
    [InlineData("include:\n  - other.yaml\nservices: {}\n", "include")]
    [InlineData("services:\n  a:\n    extends:\n      file: base.yaml\n      service: a\n", "extends")]
    [InlineData("{services: {a: {\"extends\": {file: base.yaml, service: a}}}}", "extends")]
    [InlineData("x-base: &b\n  extends:\n    file: base.yaml\n    service: a\nservices:\n  a:\n    <<: *b\n", "extends")]
    [InlineData("x-all: &all\n  include: [other.yaml]\n<<: *all\nservices: {}\n", "include")]
    [InlineData("services:\n  a:\n    label_file: labels\n", "label_file")]
    [InlineData("services:\n  a:\n    env_file: ${SECRETS}/a.env\n", "variable")]
    [InlineData("services:\n  a:\n    env_file: ../../elsewhere/a.env\n", "allowed folder")]
    [InlineData("services:\n  a:\n    env_file: missing.env\n", "can't read")]
    [InlineData("services: [", "isn't YAML")]
    public async Task A_compose_file_that_reads_what_Rigging_cannot_track_is_refused(string yaml, string why)
    {
        await AllowFolder();
        _files[ComposePath] = yaml;
        var reply = await Ops().AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.False(reply.Ok);
        Assert.Contains(why, reply.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Env_files_are_hashed_into_the_plan_and_kept_in_the_snapshot()
    {
        await AllowFolder();
        var app = Folder + "/immich/";
        _files[ComposePath] = "services:\n  server:\n    env_file:\n      - ./server.env\n      - path: extra.env\n        required: false\n  db:\n    extends: server\n";
        _files[app + "server.env"] = "A=1";
        var ops = Ops();
        async Task<string> Hash() => (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Plan!.Hash;

        var bare = await Hash();
        _files[app + ".env"] = "PASSWORD=one";
        var withEnv = await Hash();
        _files[app + ".env"] = "PASSWORD=two";
        var changed = await Hash();
        _files[app + "server.env"] = "A=2";
        var envFileChanged = await Hash();
        Assert.Equal(4, new[] { bare, withEnv, changed, envFileChanged }.Distinct().Count());

        _unreadable.Add(app + "extra.env");
        Assert.Contains("can't read", (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Message, StringComparison.Ordinal);
        _unreadable.Clear();

        var adopted = await AdoptAsync(ops);
        Assert.True(adopted.Ok, adopted.Message);
        var entry = new ProjectRegistry(_state, _store).Find("immich")!;
        Assert.Equal(
            [app + ".env", ComposePath, app + "server.env"],
            entry.Files.Where(f => f.Hash.Length > 0).Select(f => f.Path).Order(StringComparer.Ordinal));
        // Absent ones are recorded as absent: the optional env file, and what Compose would pick up by itself.
        Assert.Empty(entry.Files.Single(f => f.Path == app + "extra.env").Hash);
        Assert.Empty(entry.Files.Single(f => f.Path == app + "compose.override.yaml").Hash);
        Assert.Contains("PASSWORD=two", _store.Get(StackOperations.SnapshotPrefix + "immich")!.Value, StringComparison.Ordinal);
        Assert.DoesNotContain("PASSWORD", File.ReadAllText(Path.Combine(_state, ProjectRegistry.FileName)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_override_file_is_part_of_the_plan_and_is_checked_like_a_compose_file()
    {
        await AllowFolder();
        var ops = Ops();
        var before = (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Plan!.Hash;
        var over = Folder + "/immich/compose.override.yaml";
        _files[over] = "services:\n  server:\n    restart: always\n";
        var after = await ops.AdoptAsync(new("immich", before), TestContext.Current.CancellationToken);
        Assert.Equal(StackCodes.BasisMoved, after.Code);
        _files[over] = "include: [more.yaml]\n";
        Assert.Contains("include", (await ops.AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Another_containers_network_or_ipc_is_allowed_only_inside_the_project()
    {
        await AllowFolder();
        var outside = new RiskFlags(false, false, false, false, false, [], NetworkContainer: "vaultwarden");
        _containers[0] = Container(ServerId, "immich-server", "server", "ghcr.io/immich-app/immich-server", outside);
        var reply = await Ops().AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.Contains("another container's network", reply.Message, StringComparison.Ordinal);

        var inside = new RiskFlags(false, false, false, false, false, [], NetworkContainer: DbId, IpcContainer: "immich-db");
        _containers[0] = Container(ServerId, "immich-server", "server", "ghcr.io/immich-app/immich-server", inside);
        Assert.True((await Ops().AdoptAsync(new("immich"), TestContext.Current.CancellationToken)).Ok);
    }

    [Fact]
    public void Only_a_missing_file_counts_as_absent()
    {
        var there = Path.Combine(_state, "there.env");
        File.WriteAllText(there, "A=1");
        Assert.True(StackOperations.Exists(there));
        Assert.False(StackOperations.Exists(Path.Combine(_state, "not-there.env")));
        Assert.False(StackOperations.Exists(Path.Combine(_state, "no-folder", "x.env")));
        if (!OperatingSystem.IsWindows())
        {
            // A link to nothing is something there too.
            var dangling = Path.Combine(_state, "dangling.env");
            File.CreateSymbolicLink(dangling, Path.Combine(_state, "gone"));
            Assert.True(StackOperations.Exists(dangling));
        }

        if (!OperatingSystem.IsWindows() && Environment.UserName != "root")
        {
            var closed = Directory.CreateDirectory(Path.Combine(_state, "closed")).FullName;
            File.WriteAllText(Path.Combine(closed, "x.env"), "A=1");
            File.SetUnixFileMode(closed, UnixFileMode.None);
            try
            {
                Assert.True(StackOperations.Exists(Path.Combine(closed, "x.env")));
                Assert.True(StackOperations.Exists(Path.Combine(closed, "none.env")));
            }
            finally
            {
                File.SetUnixFileMode(closed, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }
    }

    [Theory]
    [InlineData("host IPC")]
    [InlineData("host user namespace")]
    [InlineData("host cgroups")]
    [InlineData("another container's processes")]
    [InlineData("seccomp unconfined")]
    public async Task A_container_that_loosens_isolation_is_not_adopted(string what)
    {
        await AllowFolder();
        var risk = new RiskFlags(false, false, false, false, false, [],
            HostIpc: what == "host IPC", HostUserns: what == "host user namespace", HostCgroup: what == "host cgroups",
            ContainerPid: what == "another container's processes", Unconfined: what == "seccomp unconfined" ? [what] : null);
        _containers = [Container(ServerId, "immich-server", "server", "ghcr.io/immich-app/immich-server", risk)];
        var reply = await Ops().AdoptAsync(new("immich"), TestContext.Current.CancellationToken);
        Assert.False(reply.Ok);
        Assert.Contains(what, reply.Message, StringComparison.Ordinal);
    }

    private static async Task UntilAsync(Func<bool> done)
    {
        for (var i = 0; i < 500 && !done(); i++)
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        Assert.True(done());
    }

    private sealed class Mailbox : IAlertTransport
    {
        public List<AgentAlert> Sent { get; } = [];
        public bool Down { get; set; }
        public bool Stuck { get; set; }

        /// <summary>A send is being held, never to be answered.</summary>
        public bool Held { get; private set; }

        public async Task<AlertResult> SendAsync(AlertTarget target, AgentAlert alert, CancellationToken ct)
        {
            if (Stuck)
            {
                // Never answers, as when the agent is stopped mid-send.
                Held = true;
                await new TaskCompletionSource().Task;
            }

            if (Down)
            {
                return new AlertResult(false, "down", false);
            }

            lock (Sent)
            {
                Sent.Add(alert);
            }

            return new AlertResult(true, "ok", false);
        }

        public Task ArrivedAsync() => UntilAsync(() =>
        {
            lock (Sent)
            {
                return Sent.Count > 0;
            }
        });
    }

    private sealed class FakeOperations(Func<List<ContainerInfo>> containers) : IAgentOperations
    {
        public Task<HostFacts> HostFactsAsync(CancellationToken ct) => throw new NotSupportedException();

        public Task<InventorySnapshot> InventoryListAsync(CancellationToken ct)
        {
            var partial = Read?.Invoke("list") == true;
            return Task.FromResult(new InventorySnapshot(
                DateTimeOffset.UnixEpoch, [.. containers().Select(c => partial ? Partial(c) : c)], HostNetworks));
        }

        public IReadOnlyList<NetworkInfo>? HostNetworks { get; init; }

        public Action? Asked { get; init; }

        /// <summary>Told of each read of containers ("list", "get:id"): throws to fail it, true to answer without an inspect.</summary>
        public Func<string, bool>? Read { get; init; }

        public Task<ContainerInfo?> InventoryGetAsync(string idOrName, CancellationToken ct)
        {
            Asked?.Invoke();
            var partial = Read?.Invoke("get:" + idOrName) == true;
            var found = containers().FirstOrDefault(c => c.Id == idOrName);
            return Task.FromResult(partial && found is not null ? Partial(found) : found);
        }

        // As the mapper reports one whose volume couldn't be inspected: what only the inspect says is missing.
        private static ContainerInfo Partial(ContainerInfo c) => new(c.Id, c.Name, c.State, HealthState.Unknown, "unknown",
            c.Created, c.Image, c.Compose, [], [], [], c.LabelKeys, c.AllowedLabels, c.Risk, Inspected: false);

        public Task<WritableLayer?> WritableLayerAsync(string idOrName, CancellationToken ct) =>
            Task.FromResult<WritableLayer?>(containers().FirstOrDefault(c => c.Id == idOrName) is not { } c ? null
                : c.Id == DbId ? new WritableLayer(c.Name, 1, ["/var/lib/extra.db"], 0) : new WritableLayer(c.Name, 0, [], 3));

        public Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct) => throw new NotSupportedException();

        public Task<IReadOnlyList<ProjectNetwork>> ProjectNetworksAsync(string project, CancellationToken ct) =>
            Task.FromResult(Networks);

        public IReadOnlyList<ProjectNetwork> Networks { get; init; } = [];
    }
}
