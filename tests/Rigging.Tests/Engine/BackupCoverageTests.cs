using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Web.Apps;
using Rigging.Web.Status;

namespace Rigging.Tests.Engine;

public sealed class BackupCoverageTests
{
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly string Anonymous = new('a', 64);

    [Fact]
    public async Task Each_app_shows_what_Arcane_has_really_backed_up()
    {
        await using var h = await StartAsync();
        var arcane = new Arcane(h);
        // Project "who": its volume is in a project backup with a remote copy, its folder isn't.
        arcane.ProjectRuns.Add(Run("r1", "2026-05-30T01:00:00Z", destination: "local_s3", volumes: [("data", "who_data", "named", true)]));
        // A newer run that failed, and a remote-only one whose snapshot is gone, don't count.
        arcane.ProjectRuns.Add(Run("r2", "2026-05-31T01:00:00Z", status: "failed", volumes: [("data", "who_data", "named", true)]));
        arcane.ProjectRuns.Add(Run("r3", "2026-05-31T02:00:00Z", destination: "s3", remoteGone: true,
            volumes: [("data", "who_data", "named", true)]));

        Assert.Null(await h.Get<BackupCoverage>().CheckNowAsync(h.HostId, h.Ct));

        var checks = (await h.Get<BackupCoverage>().ForAsync(h.HostId, h.Ct))!;
        var who = checks.Apps.Single(a => a.AppId == "compose:who");
        var volume = who.Data.Single(d => d.Kind == DataKind.Volume);
        Assert.Equal(("who_data", true), (volume.Name, volume.Remote));
        Assert.Equal(DateTimeOffset.Parse("2026-05-30T01:00:00Z", System.Globalization.CultureInfo.InvariantCulture), volume.LastBackup);
        Assert.NotNull(volume.LastFailure);
        var folder = who.Data.Single(d => d.Kind == DataKind.Folder);
        Assert.Equal(("/srv/who", null), (folder.Name, folder.LastBackup));

        var status = BackupStatuses.Of(checks, "compose:who", Now);
        Assert.Equal((BackupState.Partly, true), (status.State, status.Failed));
        Assert.Contains("No Arcane backup of /srv/who", status.Text, StringComparison.Ordinal);
        Assert.Equal(BackupState.None, BackupStatuses.Of(checks, "container:loose", Now).State);
        Assert.Equal(BackupState.NothingToBackUp, BackupStatuses.Of(checks, "container:arcane", Now).State);
        Assert.Equal(BackupState.Unknown, BackupStatuses.Of(checks, "container:new-since", Now).State);

        // The status report carries it.
        var app = await h.Get<AppsService>().GetAsync(h.HostId, "compose:who", h.Ct);
        Assert.Equal(BackupState.Partly, app!.Status.Backups.State);
    }

    [Fact]
    public async Task A_key_that_cant_read_backups_says_unknown_never_no_backup()
    {
        await using var h = await StartAsync();
        var arcane = new Arcane(h) { Refuse = "/volumes/" };

        await h.Get<BackupCoverage>().CheckNowAsync(h.HostId, h.Ct);

        var checks = (await h.Get<BackupCoverage>().ForAsync(h.HostId, h.Ct))!;
        var status = BackupStatuses.Of(checks, "container:loose", Now);
        Assert.Equal(BackupState.Unknown, status.State);
        Assert.Contains("volumes:read", status.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Back_up_now_stops_the_project_for_the_copy_then_copies_what_it_left_out()
    {
        await using var h = await StartAsync();
        var arcane = new Arcane(h);
        arcane.ProjectRuns.Add(Run("r1", "2026-05-30T01:00:00Z", destination: "local_s3", volumes: [("data", "who_data", "named", true)]));

        var result = await h.Get<AppsService>().BackUpAsync(h.HostId, "compose:who", EngineHarness.Admin, null, h.Ct);

        Assert.Equal(JobStates.Succeeded, result.State);
        Assert.Equal("Backed up the Arcane project who. Arcane didn't copy the folder /srv/who.", result.Message);
        var started = Assert.Single(h.Arcane.Requests, r => r.Line.StartsWith("POST ", StringComparison.Ordinal));
        Assert.EndsWith("/projects/p1/backups", started.Line, StringComparison.Ordinal);
        using var body = JsonDocument.Parse(started.Body);
        Assert.True(body.RootElement.GetProperty("stopContainers").GetBoolean());
        // The last backup had a copy off the host, so this one does too.
        Assert.Equal("local_s3", body.RootElement.GetProperty("destination").GetString());
        Assert.Equal("remote-1", body.RootElement.GetProperty("s3DestinationId").GetString());

        var history = (await h.Get<AppsService>().GetExtrasAsync(h.HostId, "compose:who", h.Ct))!.History;
        Assert.Equal(["app.backup.result", "app.backup"], history.Select(e => e.Action));
    }

    [Fact]
    public async Task Back_up_now_copies_each_volume_of_a_plain_container_and_reports_a_failure()
    {
        await using var h = await StartAsync();
        var arcane = new Arcane(h);
        var apps = h.Get<AppsService>();

        var copied = await apps.BackUpAsync(h.HostId, "container:loose", EngineHarness.Admin, null, h.Ct);

        Assert.Equal(JobStates.Succeeded, copied.State);
        Assert.StartsWith("Backed up 2 volumes.", copied.Message, StringComparison.Ordinal);

        arcane.NewRunStatus = "failed";
        var failed = await apps.BackUpAsync(h.HostId, "container:loose", EngineHarness.Admin, null, h.Ct);
        Assert.Equal(JobStates.Failed, failed.State);
        Assert.Contains("failed", failed.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_backup_whose_copy_off_the_host_failed_is_not_backed_up()
    {
        await using var h = await StartAsync();
        var arcane = new Arcane(h) { CopyError = "upload refused" };
        arcane.ProjectRuns.Add(Run("r1", "2026-05-30T01:00:00Z", destination: "local_s3", volumes: [("data", "who_data", "named", true)]));
        // As Arcane records a partial one: succeeded, kept on the host only, with the error.
        arcane.ProjectRuns.Insert(0, Run("r2", "2026-05-31T01:00:00Z", error: "upload refused", volumes: [("data", "who_data", "named", true)]));

        await h.Get<BackupCoverage>().CheckNowAsync(h.HostId, h.Ct);
        var who = (await h.Get<BackupCoverage>().ForAsync(h.HostId, h.Ct))!.Apps.Single(a => a.AppId == "compose:who");
        var volume = who.Data.Single(d => d.Kind == DataKind.Volume);
        Assert.Equal(DateTimeOffset.Parse("2026-05-30T01:00:00Z", System.Globalization.CultureInfo.InvariantCulture), volume.LastBackup);
        Assert.NotNull(volume.LastFailure);

        var result = await h.Get<AppsService>().BackUpAsync(h.HostId, "compose:who", EngineHarness.Admin, null, h.Ct);

        Assert.Equal(JobStates.Failed, result.State);
        Assert.Contains("the copy off this host failed", result.Message, StringComparison.Ordinal);
        // The partial run didn't turn the copy off the host off: it's asked for again.
        var started = Assert.Single(h.Arcane.Requests, r => r.Line.StartsWith("POST ", StringComparison.Ordinal));
        using var body = JsonDocument.Parse(started.Body);
        Assert.Equal("local_s3", body.RootElement.GetProperty("destination").GetString());
    }

    [Fact]
    public async Task A_volume_made_again_does_not_inherit_the_old_ones_backups()
    {
        await using var h = await StartAsync();
        var arcane = new Arcane(h);
        arcane.ProjectRuns.Add(Run("r1", "2026-05-30T01:00:00Z", volumes: [("data", "who_data", "named", true)]));
        h.Docker.Containers = () =>
        [
            FakeDocker.Container("who", "traefik/whoami", "who") with
            {
                Mounts = [Volume("who_data", "/data", new DateTimeOffset(2026, 5, 31, 0, 0, 0, TimeSpan.Zero))],
            },
        ];
        await h.Get<Rigging.Web.Agents.InventoryRefresh>().RefreshNowAsync(h.HostId, h.Ct);

        await h.Get<BackupCoverage>().CheckNowAsync(h.HostId, h.Ct);

        var checks = (await h.Get<BackupCoverage>().ForAsync(h.HostId, h.Ct))!;
        Assert.Null(Assert.Single(checks.Apps.Single().Data).LastBackup);
        Assert.Equal(BackupState.None, BackupStatuses.Of(checks, "compose:who", Now).State);
    }

    [Fact]
    public async Task An_Arcane_without_project_backups_still_counts_and_copies_volumes()
    {
        await using var h = await StartAsync();
        var arcane = new Arcane(h) { NoProjectBackups = true };

        await h.Get<BackupCoverage>().CheckNowAsync(h.HostId, h.Ct);
        var who = (await h.Get<BackupCoverage>().ForAsync(h.HostId, h.Ct))!.Apps.Single(a => a.AppId == "compose:who");
        Assert.True(who.CanBackUp);
        Assert.Contains("no project backups", who.Problem, StringComparison.Ordinal);
        Assert.DoesNotContain(who.Data, d => d.Unchecked);

        var result = await h.Get<AppsService>().BackUpAsync(h.HostId, "compose:who", EngineHarness.Admin, null, h.Ct);

        Assert.Equal(JobStates.Succeeded, result.State);
        Assert.StartsWith("Backed up volume who_data. This Arcane has no project backups", result.Message, StringComparison.Ordinal);
        Assert.Contains("/srv/who", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Sockets_read_only_folders_and_system_paths_are_not_an_apps_data()
    {
        var container = FakeDocker.Container("x", "x:1") with
        {
            Mounts =
            [
                Bind("/var/run/docker.sock", "/var/run/docker.sock"), Bind("/etc/localtime", "/etc/localtime"),
                Bind("/srv/media", "/media", readOnly: true), Bind("/srv/config", "/config"), Volume("x_data", "/data"),
            ],
        };

        Assert.Equal(["x_data", "/srv/config"], AppBackupOperations.DataOf([container]).Select(d => d.Name));
    }

    private static MountInfo Bind(string source, string at, bool readOnly = false) =>
        new(MountKind.Bind, at, source, null, null, null, readOnly);

    private static readonly DateTimeOffset Made = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static MountInfo Volume(string name, string at, DateTimeOffset? made = null) =>
        new(MountKind.Volume, at, null, name, "local", null, false, made ?? Made);

    private static object Run(
        string id, string createdAt, string status = "succeeded", string destination = "local", bool remoteGone = false,
        (string Key, string Name, string Kind, bool Included)[]? volumes = null, string? error = null) => new
        {
            id,
            createdAt,
            status,
            destination,
            s3DestinationId = destination == "local" ? null : "remote-1",
            localSnapshotId = destination == "s3" ? null : "local-" + id,
            remoteSnapshotId = destination == "local" ? null : "remote-" + id,
            remoteAvailable = destination == "local" ? (bool?)null : !remoteGone,
            files = true,
            error,
            volumes = (volumes ?? []).Select(v => new { key = v.Key, name = v.Name, kind = v.Kind, included = v.Included }),
        };

    /// <summary>Arcane's backup records: project "who" (p1) and volumes. A started backup is running until asked after.</summary>
    private sealed class Arcane
    {
        private int _next;
        private readonly Dictionary<string, List<object>> _volumes = new(StringComparer.Ordinal);

        public Arcane(EngineHarness h) => h.Arcane.Backups = Answer;

        public List<object> ProjectRuns { get; } = [];

        /// <summary>Paths containing this answer 403.</summary>
        public string? Refuse { get; init; }

        public string NewRunStatus { get; set; } = "succeeded";

        /// <summary>Set, a new run succeeds on the host and fails to copy off it.</summary>
        public string? CopyError { get; set; }

        /// <summary>No project backup routes, as on Arcane 3.0 and 3.1.</summary>
        public bool NoProjectBackups { get; init; }

        private (HttpStatusCode, string)? Answer(string method, string path, string body)
        {
            if (!path.Contains("/backup", StringComparison.Ordinal))
            {
                return null;
            }

            if (Refuse is { } refused && path.Contains(refused, StringComparison.Ordinal))
            {
                return (HttpStatusCode.Forbidden, "{}");
            }

            if (NoProjectBackups && path.Contains("/projects/", StringComparison.Ordinal))
            {
                return (HttpStatusCode.NotFound, "{}");
            }

            var parts = path.Split('?')[0].Split('/');
            var at = Array.IndexOf(parts, "backups");
            var owner = parts[at - 1];
            var list = parts[at - 2] == "projects" ? ProjectRuns
                : _volumes.TryGetValue(owner, out var found) ? found : _volumes[owner] = [];
            if (method == "POST")
            {
                var id = $"new-{++_next}";
                var holds = parts[at - 2] == "projects" ? new[] { ("data", "who_data", "named", true) } : null;
                // As Arcane records it: where it was asked to go, or on the host only when the copy off it failed.
                using var asked = JsonDocument.Parse(body);
                var destination = CopyError is null && asked.RootElement.TryGetProperty("destination", out var to) ? to.GetString()! : "local";
                list.Insert(0, Run(id, "2026-06-01T11:00:00Z", NewRunStatus, destination, volumes: holds, error: CopyError));
                return (HttpStatusCode.Accepted, Data(Run(id, "2026-06-01T11:00:00Z", "running")));
            }

            return (HttpStatusCode.OK, parts.Length > at + 1
                ? Data(list.Single(r => JsonSerializer.SerializeToElement(r).GetProperty("id").GetString() == parts[at + 1]))
                : Data(list));
        }

        private static string Data(object data) => JsonSerializer.Serialize(new { success = true, data });
    }

    private static async Task<EngineHarness> StartAsync()
    {
        var h = await EngineHarness.StartAsync(services => services.AddSingleton(sp => new StatusProbes
        {
            ResolveAsync = (_, _) => Task.FromResult(Array.Empty<IPAddress>()),
            CertificateAsync = (_, _, _) => Task.FromResult<CertificateStatus?>(null),
            IsConnected = sp.GetRequiredService<Rigging.Web.Agents.AgentConnections>().IsConnected,
        }));
        var key = Path.GetTempFileName();
        File.WriteAllText(key, h.Arcane.ApiKey);
        h.AgentEnvironment["RIGGING_ARCANE_URL"] = "http://192.168.1.10:3552";
        h.AgentEnvironment["RIGGING_ARCANE_API_KEY_FILE"] = key;
        h.Docker.Containers = () =>
        [
            FakeDocker.Container("who", "traefik/whoami", "who") with { Mounts = [Volume("who_data", "/data"), Bind("/srv/who", "/srv")] },
            FakeDocker.Container("loose", "example.com/loose:1") with { Mounts = [Volume("loose_data", "/data"), Volume(Anonymous, "/cache")] },
            FakeDocker.Container("arcane", "ghcr.io/getarcaneapp/arcane"),
        ];
        await h.Get<Rigging.Web.Agents.InventoryRefresh>().RefreshNowAsync(h.HostId, h.Ct);
        h.Get<AppsService>().PollEvery = TimeSpan.FromMilliseconds(20);
        return h;
    }
}
