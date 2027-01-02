using System.Diagnostics;
using System.Text.Json.Nodes;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Agent.Jobs;
using Rigging.Agent.Stacks;
using Rigging.Contracts;

namespace Rigging.Tests.Stacks;

/// <summary>
/// An update and a roll back with the bundled Docker Compose against a real Docker: only the registry's answer is made
/// up. CI runs it with the binary from the agent image; anywhere else it's skipped.
/// </summary>
public sealed partial class StackOperationsTests
{
    private const string RealProject = "rgreal";
    private const string OldBusybox = "busybox:1.36.1";
    private const string NewBusybox = "busybox:1.37.0";
    private const string Alpine = "alpine:3.22";

    private const string RealFile = """
        services:
          db:
            image: alpine:3.22
            command: ["sleep", "600"]
            stop_grace_period: 1s
            healthcheck:
              test: ["CMD", "true"]
              interval: 1s
              retries: 10
            volumes:
              - dbdata:/var/lib/data
          migrate:
            image: busybox:1.36.1
            command: ["sh", "-c", "echo migrated >> /data/migrations"]
            restart: "no"
            depends_on:
              db:
                condition: service_healthy
            volumes:
              - ./files:/data
          app:
            image: busybox:1.36.1
            command: ["sleep", "600"]
            restart: unless-stopped
            stop_grace_period: 1s
            env_file: app.env
            environment:
              LITERAL: "a$$b"
              PASSWORD: ${PASSWORD}
            depends_on:
              db:
                condition: service_healthy
              migrate:
                condition: service_completed_successfully
            volumes:
              - ./files:/data
              - appdata:/state
              - ./pri$$ce:/srv/$$x:ro
            deploy:
              resources:
                limits:
                  memory: 64M
          side:
            image: alpine:3.22
            command: ["sleep", "600"]
            stop_grace_period: 1s
            network_mode: service:app
          worker:
            image: busybox:1.36.1
            command: ["sleep", "600"]
            stop_grace_period: 1s
            network_mode: service:db
        volumes:
          dbdata:
          appdata:
        """;

    [Fact]
    [Trait("Needs", "Docker")]
    public async Task With_the_real_compose_an_app_is_updated_and_rolled_back()
    {
        var binary = Environment.GetEnvironmentVariable("RIGGING_COMPOSE");
        Assert.SkipUnless(Environment.GetEnvironmentVariable("RIGGING_COMPOSE_TESTS") == "1" && File.Exists(binary),
            "Run by CI with RIGGING_COMPOSE_TESTS=1 and RIGGING_COMPOSE naming the agent image's Compose (it needs Docker).");
        var ct = TestContext.Current.CancellationToken;

        var root = Directory.CreateTempSubdirectory("rg-real-").FullName;
        var folder = root + "/app";
        var file = folder + "/compose.yaml";
        Directory.CreateDirectory(folder + "/files");
        Directory.CreateDirectory(folder + "/pri$ce");
        await File.WriteAllTextAsync(file, RealFile, ct);
        await File.WriteAllTextAsync(folder + "/.env", "PASSWORD=CanaryPassword\n", ct);
        await File.WriteAllTextAsync(folder + "/app.env", "FROM_ENV_FILE=yes\n", ct);
        string[] compose = ["--project-name", RealProject, "--project-directory", folder, "-f", file];
        try
        {
            foreach (var image in new[] { OldBusybox, NewBusybox, Alpine })
            {
                await RunAsync("docker", ["pull", "-q", image], ct);
            }

            var oldDigest = await DigestAsync(OldBusybox, ct);
            var newDigest = await DigestAsync(NewBusybox, ct);
            // Gone again, so the agent's own pull fetches it.
            await RunAsync("docker", ["image", "rm", NewBusybox], ct);
            _registry.Tags["/v2/library/busybox/manifests/1.36.1"] = newDigest;
            _registry.Tags["/v2/library/alpine/manifests/3.22"] = await DigestAsync(Alpine, ct);
            await RunAsync(binary!, [.. compose, "up", "-d"], ct);
            var dbId = await IdAsync("db", ct);
            var migrateId = await IdAsync("migrate", ct);

            await AlertsWorkAsync();
            await WidenAsync(StackSettingKinds.AddFolder, root);
            await WidenAsync(StackSettingKinds.WritesOn, "");
            await WidenAsync(StackSettingKinds.UpdatesOn, "");
            _time.Follow();

            using var operations = AgentOperations.FromEnvironment();
            using var writes = DockerWriteClient.FromEnvironment();
            using var docker = DockerUpdateClient.FromEnvironment();
            using var jobs = new AgentJobs(TextWriter.Null, _time);
            var runner = new Recording(ComposeRunner.FromEnvironment()!);
            var ops = new StackOperations(operations, _ => Task.FromResult(_arcane), new ProjectRegistry(_state, _store), _settings, _store,
                _alerts, _ => Task.FromResult(_probe), _time)
            {
                Writes = writes,
                Jobs = jobs,
                Compose = runner,
                Docker = docker,
                Registries = new RegistryChecker(_registry, _time),
                HostId = "host-1",
            };
            var adopt = await ops.AdoptAsync(new(RealProject), ct);
            Assert.True(adopt.Plan is not null, adopt.Message);
            Assert.True((await ops.AdoptAsync(new(RealProject, adopt.Plan.Hash), ct)).Ok);

            async Task<StackReply> ApplyAsync(string op)
            {
                var planned = await ops.UpdateAsync(op, new StackArgs(RealProject, By: "admin"), ct);
                Assert.True(planned.Plan is not null, planned.Message + runner.Said);
                // Nothing here writes into its container, so nothing would be lost.
                Assert.False(planned.Plan.NeedsAnyway, string.Join('\n', planned.Plan.Steps));
                Assert.DoesNotContain("Canary", string.Join('\n', planned.Plan.Steps), StringComparison.Ordinal);
                var reply = await ops.UpdateAsync(op, new StackArgs(RealProject, planned.Plan.Hash, By: "admin"), ct);
                Assert.True(reply.Job is not null, reply.Message + runner.Said);
                var result = await jobs.WaitAsync(reply.Job, TimeSpan.FromMinutes(6), ct);
                Assert.True(result.State == JobStates.Succeeded, result.Message + runner.Said);
                return planned;
            }

            async Task CheckAsync(string digest, int migrations, string stepBefore)
            {
                var app = await InspectAsync("app", ct);
                Assert.Equal($"{OldBusybox}@{digest}", app["Config"]!["Image"]!.GetValue<string>());
                Assert.Equal("running", app["State"]!["Status"]!.GetValue<string>());
                var environment = app["Config"]!["Env"]!.AsArray().Select(e => e!.GetValue<string>()).ToList();
                Assert.Contains("LITERAL=a$b", environment);
                Assert.Contains("PASSWORD=CanaryPassword", environment);
                Assert.Contains("FROM_ENV_FILE=yes", environment);
                Assert.Equal(64 * 1024 * 1024, app["HostConfig"]!["Memory"]!.GetValue<long>());
                var mounts = app["Mounts"]!.AsArray().ToDictionary(m => m!["Destination"]!.GetValue<string>(), m => m!, StringComparer.Ordinal);
                Assert.Equal(RealProject + "_appdata", mounts["/state"]["Name"]!.GetValue<string>());
                Assert.Equal(folder + "/files", mounts["/data"]["Source"]!.GetValue<string>());
                Assert.Equal(folder + "/pri$ce", mounts["/srv/$x"]["Source"]!.GetValue<string>());

                // Compose records "-" for a piped config; Rigging's own label says which files.
                var labels = app["Config"]!["Labels"]!;
                Assert.Equal("-", labels["com.docker.compose.project.config_files"]!.GetValue<string>());
                Assert.Equal(file, labels["io.rigging.files"]!.GetValue<string>());
                Assert.Equal(folder, labels["com.docker.compose.project.working_dir"]!.GetValue<string>());
                var seen = await operations.InventoryGetAsync(app["Id"]!.GetValue<string>(), ct);
                Assert.Equal([file], seen!.Compose!.ConfigFiles);
                Assert.Equal("db:service_healthy:false,migrate:service_completed_successfully:false",
                    seen.AllowedLabels["com.docker.compose.depends_on"]);

                // The step ran again and ended before the app started.
                var step = await InspectAsync("migrate", ct);
                Assert.NotEqual(stepBefore, step["Id"]!.GetValue<string>());
                Assert.Equal(("exited", 0), (step["State"]!["Status"]!.GetValue<string>(), step["State"]!["ExitCode"]!.GetValue<int>()));
                Assert.Equal(migrations, (await File.ReadAllLinesAsync(folder + "/files/migrations", ct)).Length);

                var side = await InspectAsync("side", ct);
                Assert.Equal("running", side["State"]!["Status"]!.GetValue<string>());
                Assert.Equal("container:" + app["Id"]!.GetValue<string>(), side["HostConfig"]!["NetworkMode"]!.GetValue<string>());
                // It joins a container that isn't recreated.
                var worker = await InspectAsync("worker", ct);
                Assert.Equal("running", worker["State"]!["Status"]!.GetValue<string>());
                Assert.Equal("container:" + dbId, worker["HostConfig"]!["NetworkMode"]!.GetValue<string>());
                Assert.Equal(dbId, await IdAsync("db", ct));
            }

            await ApplyAsync(AgentOps.StackApply);
            await CheckAsync(newDigest, migrations: 2, migrateId);
            Assert.Equal((newDigest, oldDigest), Server("app"));

            var again = await ops.UpdateAsync(AgentOps.StackApply, new StackArgs(RealProject), ct);
            Assert.True(again is { Ok: true, Plan: null }, again.Message);

            var step = await IdAsync("migrate", ct);
            await ApplyAsync(AgentOps.StackRollback);
            await CheckAsync(oldDigest, migrations: 3, step);
            Assert.Equal(oldDigest, Server("app").Digest);
        }
        finally
        {
            await RunAsync(binary!, [.. compose, "down", "-v", "--timeout", "1"], CancellationToken.None);
            try
            {
                Directory.Delete(root, recursive: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // A container's files; the runner goes with them.
            }
        }

        (string? Digest, string? Previous) Server(string service)
        {
            var entry = new ProjectRegistry(_state, _store).Find(RealProject)!.Services.Single(s => s.Name == service);
            return (entry.Digest, entry.PreviousDigest);
        }
    }

    private static async Task<string> RunAsync(string executable, IReadOnlyList<string> arguments, CancellationToken ct)
    {
        var start = new ProcessStartInfo(executable) { RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync(ct);
        var errors = process.StandardError.ReadToEndAsync(ct);
        await process.WaitForExitAsync(ct);
        Assert.True(process.ExitCode == 0, $"{executable} {string.Join(' ', arguments)}: {await errors}");
        return (await output).Trim();
    }

    private static async Task<string> DigestAsync(string image, CancellationToken ct)
    {
        var name = await RunAsync("docker", ["image", "inspect", "--format", "{{index .RepoDigests 0}}", image], ct);
        return name[(name.IndexOf('@', StringComparison.Ordinal) + 1)..];
    }

    private static Task<string> IdAsync(string service, CancellationToken ct) => RunAsync("docker",
        ["ps", "-aq", "--no-trunc", "--filter", $"label=com.docker.compose.project={RealProject}", "--filter", $"label=com.docker.compose.service={service}"], ct);

    private static async Task<JsonNode> InspectAsync(string service, CancellationToken ct) =>
        JsonNode.Parse(await RunAsync("docker", ["inspect", await IdAsync(service, ct)], ct))![0]!;

    // The real runner, keeping what Compose said for a failed run's message (there are no real secrets here).
    private sealed class Recording(IComposeRunner inner) : IComposeRunner
    {
        public string Said { get; private set; } = "";

        public async Task<ComposeResult> RunAsync(IReadOnlyList<string> arguments, string? input, bool envFiles, CancellationToken ct)
        {
            var result = await inner.RunAsync(arguments, input, envFiles, ct);
            if (!result.Ok || result.Errors.Length > 0)
            {
                Said += "\nCompose: " + result.Errors;
            }

            return result;
        }
    }
}
