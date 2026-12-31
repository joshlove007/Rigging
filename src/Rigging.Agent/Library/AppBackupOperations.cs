using Rigging.Agent.Inventory;
using Rigging.Agent.Jobs;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// <c>arcane.backups</c> and <c>arcane.backup</c>: what Arcane has backed up of each app's volumes and folders, and
/// "Back up now". Arcane makes and keeps the backups; nothing here touches the data or the repository password.
/// Coverage only counts backups Arcane says succeeded and can still be read, and anything that couldn't be asked is
/// said to be unknown, never "not backed up".
/// </summary>
internal sealed class AppBackupOperations(
    Func<ArcaneSettings> arcane, Func<IAgentOperations> docker, HttpMessageHandler handler, AgentJobs jobs, TextWriter log,
    TimeProvider time) : IDisposable
{
    internal static readonly TimeSpan BackupLimit = TimeSpan.FromHours(2);

    private const string Unreachable = "The agent couldn't reach Arcane.";

    private const string NoProjectBackups = "This Arcane has no project backups (3.2 or newer has them)";

    /// <summary>How long one coverage check may take; apps left over are reported as not checked.</summary>
    internal TimeSpan CheckLimit { get; init; } = TimeSpan.FromSeconds(150);

    internal TimeSpan PollEvery { get; init; } = TimeSpan.FromSeconds(3);

    public void Dispose() => handler.Dispose();

    /// <summary>One thing an app keeps data in.</summary>
    /// <param name="Since">When a volume was made: a backup from before then is of another volume of the same name.</param>
    internal sealed record AppData(DataKind Kind, string Name, string At, DateTimeOffset? Since = null);

    public async Task<BackupCoverageReport> CoverageAsync(CancellationToken ct)
    {
        var at = time.GetUtcNow();
        var settings = arcane();
        if (settings.Problem() is { } problem)
        {
            return new(at, [], problem);
        }

        var snapshot = await docker().InventoryListAsync(ct);
        using var http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };
        var client = Client(http, settings);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(CheckLimit);

        var apps = new List<AppBackups>();
        try
        {
            var projects = await client.ListProjectsAsync(limit.Token);
            var volumes = new Dictionary<string, Runs>(StringComparer.Ordinal);
            foreach (var app in snapshot.Containers.GroupBy(AppId, StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.Ordinal))
            {
                apps.Add(await CheckAsync(client, app.Key, [.. app], projects, volumes, limit.Token));
            }
        }
        catch (ArcaneException e)
        {
            return new(at, [], e.Message);
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            // Out of time: what was checked still counts, and the rest says it wasn't.
            return new(at, apps, limit.IsCancellationRequested ? "Arcane was too slow to check every app." : Unreachable);
        }

        return new(at, apps);
    }

    /// <summary>Starts the backup as a job. Null when the arguments don't name exactly one app.</summary>
    public JobResult? Request(BackupNowArgs args)
    {
        if ((args.Project is null) == (args.Container is null))
        {
            return null;
        }

        var settings = arcane();
        if (settings.Problem() is { } problem)
        {
            return new(null, JobStates.Failed, problem);
        }

        var app = args.Project ?? args.Container!;
        var kind = args.Project is null ? "container" : "project";
        // The same key as the app's other actions, so a redeploy can't recreate it in the middle of a backup.
        return jobs.Start($"back up {kind} {ReadCommands.TerminalSafe(app)}", $"action:{kind}:{app}", BackupLimit,
            ct => BackUpAsync(settings, args, ct));
    }

    private async Task<string> BackUpAsync(ArcaneSettings settings, BackupNowArgs args, CancellationToken ct)
    {
        var containers = WritableLayers.Of(await docker().InventoryListAsync(ct), args.Project, args.Container);
        if (containers.Count == 0)
        {
            throw new AgentRefusal("This host has no containers for that app.");
        }

        var data = DataOf(containers);
        using var http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(30) };
        var client = Client(http, settings);
        var project = args.Project is { } name ? (await client.ListProjectsAsync(ct)).FirstOrDefault(p => p.Is(name)) : null;
        var volumes = data.Where(d => d.Kind == DataKind.Volume).ToList();
        var folders = data.Where(d => d.Kind == DataKind.Folder).ToList();

        // Arcane 3.0 and 3.1 have volume backups but no project ones: the volumes are still copied.
        IReadOnlyList<ArcaneRun> projectRuns = [];
        var oldArcane = false;
        if (project is not null)
        {
            try
            {
                projectRuns = await client.ProjectBackupsAsync(project.Id, ct);
            }
            catch (ArcaneException e) when (e.NotFound)
            {
                (project, oldArcane) = (null, true);
            }
        }

        if (project is null && volumes.Count == 0)
        {
            throw new AgentRefusal(folders.Count == 0
                ? "There's nothing to back up: the app keeps no data in volumes or folders."
                : $"Arcane can't back this up from here: its data is in folders on the host ({Names(folders)}) and "
                    + (oldArcane ? "this Arcane has no project backups (3.2 or newer has them)." : "it has no Arcane project."));
        }

        var done = new List<string>();
        ArcaneRun? whole = null;
        if (project is not null)
        {
            whole = await BackUpProjectAsync(client, project, Newest(projectRuns), containers, data, ct);
            done.Add($"the Arcane project {project.Name}");
        }

        // One volume Arcane won't copy doesn't stop the others; the job then fails, naming it.
        var rest = volumes.Where(v => whole is null || !Holds(whole, v, containers, project!)).ToList();
        var copied = new List<AppData>();
        var failures = new List<string>();
        foreach (var volume in rest)
        {
            try
            {
                var last = Newest(await client.VolumeBackupsAsync(volume.Name, ct));
                var started = await client.StartVolumeBackupAsync(volume.Name, last, ct);
                await FollowAsync(started, $"volume {volume.Name}", last, async token =>
                    (await client.VolumeBackupsAsync(volume.Name, token)).FirstOrDefault(r => r.Id == started.Id), ct);
                copied.Add(volume);
            }
            catch (Exception e) when (e is ArcaneException or AgentRefusal)
            {
                failures.Add($"volume {Shown(volume)}: {e.Message}");
            }
        }

        if (copied.Count > 0)
        {
            done.Add(copied.Count == 1 ? $"volume {Shown(copied[0])}" : $"{copied.Count} volumes");
        }

        if (failures.Count > 0)
        {
            var some = done.Count == 0 ? "" : $"Backed up {string.Join(" and ", done)}, but not everything. ";
            throw new AgentRefusal(some + string.Join(" ", failures.Take(3)));
        }

        var message = $"Backed up {string.Join(" and ", done)}.";
        if (oldArcane)
        {
            message += $" {NoProjectBackups}, so the compose files weren't copied.";
        }

        if (copied.Count > 0 && containers.Any(c => c.State == ContainerState.Running))
        {
            message += " Volumes outside a project backup were copied while the app ran.";
        }

        var missed = folders.Where(f => whole is null || !Holds(whole, f, containers, project!)).ToList();
        if (missed.Count > 0)
        {
            message += $" Arcane didn't copy {(missed.Count == 1 ? "the folder" : "the folders")} {Names(missed)}.";
        }

        return message;
    }

    private async Task<ArcaneRun> BackUpProjectAsync(
        ArcaneClient client, ArcaneProject project, ArcaneRun? last, List<ContainerInfo> containers, List<AppData> data,
        CancellationToken ct)
    {
        // Arcane leaves bind mounts out unless they're named, so the ones the last backup had are named again.
        var binds = last?.Volumes.Where(v => v.Included && v.Kind == "bind").Select(v => v.Key).ToHashSet(StringComparer.Ordinal) ?? [];
        List<string>? include = null;
        if (binds.Count > 0)
        {
            include = [.. (await client.ProjectBackupOptionsAsync(project.Id, ct))
                .Where(v => v.Kind == "bind" ? binds.Contains(v.Key) : v.Included && !v.Missing)
                .Select(v => v.Key)];
        }

        // Stopped for the copy, so a database in it is whole. Never Arcane or Rigging, which couldn't finish the job.
        var stop = data.Count > 0 && !containers.Any(c => AppActions.IsProtected(c.Image.Reference));
        var started = await client.StartProjectBackupAsync(project.Id, stop, last, include, ct);
        try
        {
            return await FollowAsync(started, $"project {project.Name}", last,
                async token => await client.ProjectBackupAsync(project.Id, started.Id, token), ct);
        }
        catch (AgentRefusal refusal) when (stop)
        {
            // Arcane starts what it stopped, but a failed backup is when to check.
            var now = (await docker().InventoryListAsync(ct)).Containers;
            var down = containers.Where(c => c.State == ContainerState.Running
                    && !now.Any(n => n.Name == c.Name && n.State == ContainerState.Running))
                .Select(c => c.Name.TrimStart('/')).ToList();
            if (down.Count == 0)
            {
                throw;
            }

            throw new AgentRefusal($"{refusal.Message} Check the app: {ReadCommands.TerminalSafe(string.Join(", ", down.Take(5)))} "
                + $"{(down.Count == 1 ? "isn't" : "aren't")} running.");
        }
    }

    /// <param name="like">The backup this one was asked to be like, with a copy off the host if it had one.</param>
    private async Task<ArcaneRun> FollowAsync(
        ArcaneRun run, string what, ArcaneRun? like, Func<CancellationToken, Task<ArcaneRun?>> read, CancellationToken ct)
    {
        var lost = 0;
        while (run.Running)
        {
            await Task.Delay(PollEvery, time, ct);
            try
            {
                if (await read(ct) is { } now)
                {
                    (run, lost) = (now, 0);
                }
                else
                {
                    lost++;
                }
            }
            catch (Exception e) when (e is HttpRequestException or IOException
                || (e is OperationCanceledException && !ct.IsCancellationRequested))
            {
                lost++;
            }

            if (lost >= 20)
            {
                throw new AgentRefusal($"The agent lost track of Arcane's backup of the {ReadCommands.TerminalSafe(what)}. Check it in Arcane.");
            }
        }

        var onlyHere = run.CopyFailed || (run.Usable && !run.Remote && like?.RemoteDestination is not null);
        if (onlyHere || !run.Usable)
        {
            if (run.Error is { } error)
            {
                var line = $"backup of {ReadCommands.TerminalSafe(what)}: {ReadCommands.TerminalSafe(error)}";
                await log.WriteLineAsync(line.AsMemory(), ct);
            }

            throw new AgentRefusal(onlyHere
                ? $"Arcane copied the {ReadCommands.TerminalSafe(what)} on this host, but the copy off this host failed. Its activity log says why."
                : $"Arcane's backup of the {ReadCommands.TerminalSafe(what)} failed. Its activity log says why.");
        }

        return run;
    }

    private sealed record Runs(IReadOnlyList<ArcaneRun> All, string? Problem = null, bool NoRoute = false);

    private static async Task<Runs> ReadAsync(Func<Task<IReadOnlyList<ArcaneRun>>> read)
    {
        try
        {
            return new(await read());
        }
        catch (ArcaneException e)
        {
            return new([], e.Message, e.NotFound);
        }
    }

    private static async Task<AppBackups> CheckAsync(
        ArcaneClient client, string appId, List<ContainerInfo> containers, IReadOnlyList<ArcaneProject> projects,
        Dictionary<string, Runs> volumes, CancellationToken ct)
    {
        var data = DataOf(containers);
        var compose = containers[0].Compose?.Project;
        var project = compose is null ? null : projects.FirstOrDefault(p => p.Is(compose));
        var whole = project is null ? new Runs([]) : await ReadAsync(() => client.ProjectBackupsAsync(project.Id, ct));
        string? note = null;
        if (whole.NoRoute)
        {
            // Arcane 3.0 and 3.1: no project backups, so only volume ones count.
            (project, whole, note) = (null, new Runs([]), $"{NoProjectBackups}, so only volumes can be backed up.");
        }

        var problem = whole.Problem;

        var items = new List<DataBackup>();
        foreach (var item in data)
        {
            var own = new Runs([]);
            if (item.Kind == DataKind.Volume)
            {
                if (!volumes.TryGetValue(item.Name, out var known))
                {
                    volumes[item.Name] = known = await ReadAsync(() => client.VolumeBackupsAsync(item.Name, ct));
                }

                own = known;
            }

            problem ??= own.Problem;
            var runs = own.All.Concat(project is null ? [] : whole.All.Where(r => Holds(r, item, containers, project))).ToList();
            var unmatched = false;
            if (item.Kind == DataKind.Volume)
            {
                // Matched by name only, so a backup older than the volume is of one since removed.
                if (item.Since is { } since)
                {
                    runs.RemoveAll(r => r.CreatedAt < since);
                }
                else
                {
                    (runs, unmatched) = ([], true);
                    problem ??= $"Docker didn't say when the volume {Shown(item)} was made, so its backups can't be matched to it.";
                }
            }

            var last = Newest(runs);
            var failed = runs.Where(r => r.Failed && (last is null || r.CreatedAt > last.CreatedAt))
                .Select(r => (DateTimeOffset?)r.CreatedAt).Max();
            items.Add(new DataBackup(
                item.Kind, item.Name, item.At, last?.CreatedAt, last?.Remote ?? false, failed, runs.Any(r => r.Running),
                unmatched || own.Problem is not null || whole.Problem is not null));
        }

        var unseen = containers.FirstOrDefault(c => !c.Inspected);
        if (unseen is not null)
        {
            problem = $"Docker couldn't inspect {unseen.Name.TrimStart('/')}, so what it keeps isn't all known.";
        }

        return new(appId, items, Newest(whole.All)?.CreatedAt, project is not null || data.Any(d => d.Kind == DataKind.Volume),
            problem ?? note, unseen is not null);
    }

    /// <summary>Whether a project backup has this volume or folder in it.</summary>
    private static bool Holds(ArcaneRun run, AppData item, IReadOnlyList<ContainerInfo> containers, ArcaneProject project)
    {
        if (item.Kind == DataKind.Volume)
        {
            return run.Volumes.Any(v => v.Included && v.Kind != "bind" && v.Name == item.Name);
        }

        if (run.Volumes.Any(v => v.Included && v.Kind == "bind" && Trimmed(v.Name) == Trimmed(item.Name)))
        {
            return true;
        }

        // Arcane copies the project's folder with its files. Only trusted when the folder the app was started from is
        // Arcane's folder for the project: started somewhere else, what Arcane copied isn't what the app uses.
        return run.Files && project.DirName is { Length: > 0 } dir
            && containers.Select(c => c.Compose?.WorkingDir).FirstOrDefault(w => w is not null) is { } working
            && Trimmed(working).EndsWith("/" + dir, StringComparison.Ordinal)
            && !item.Name.Split('/').Contains("..")
            && (Trimmed(item.Name) + "/").StartsWith(Trimmed(working) + "/", StringComparison.Ordinal);
    }

    private static string Trimmed(string path) => path.TrimEnd('/');

    private static ArcaneRun? Newest(IEnumerable<ArcaneRun> runs) => runs.Where(r => r.Usable).MaxBy(r => r.CreatedAt);

    private static string AppId(ContainerInfo container) =>
        container.Compose is { Project: { Length: > 0 } project } ? $"compose:{project}" : $"container:{container.Name.TrimStart('/')}";

    /// <summary>
    /// The volumes and writable host folders an app keeps data in. Read-only folders, sockets and the host's own system
    /// paths aren't the app's data.
    /// </summary>
    internal static List<AppData> DataOf(IEnumerable<ContainerInfo> containers) =>
        [.. containers.SelectMany(c => c.Mounts)
            .Select(m => m switch
            {
                { Kind: MountKind.Volume, VolumeName: { Length: > 0 } name } =>
                    new AppData(DataKind.Volume, name, m.Destination, m.VolumeCreatedAt),
                { Kind: MountKind.Bind, ReadOnly: false, Source: { Length: > 0 } source } when !IsSystem(source) =>
                    new AppData(DataKind.Folder, source, m.Destination),
                _ => null,
            })
            .OfType<AppData>()
            .DistinctBy(d => (d.Kind, d.Name))
            .OrderBy(d => d.Kind).ThenBy(d => d.Name, StringComparer.Ordinal)];

    private static readonly string[] HostFolders = ["/dev", "/proc", "/sys", "/run", "/var/run"];

    private static bool IsSystem(string source) =>
        source is "/" or "/etc/localtime" or "/etc/timezone"
        || source.EndsWith(".sock", StringComparison.Ordinal)
        || HostFolders.Any(root =>
            source == root || source.StartsWith(root + "/", StringComparison.Ordinal));

    // An anonymous volume's name is 64 hex digits, which says nothing: its place in the container does.
    private static string Shown(AppData volume) =>
        ReadCommands.TerminalSafe(volume.Name.Length == 64 && volume.Name.All(char.IsAsciiHexDigit) ? $"at {volume.At}" : volume.Name);

    private static string Names(List<AppData> items) =>
        ReadCommands.TerminalSafe(string.Join(", ", items.Take(5).Select(i => i.Name)) + (items.Count > 5 ? ", …" : ""));

    private static ArcaneClient Client(HttpClient http, ArcaneSettings settings) =>
        new(http, new Uri(settings.Url!), settings.Environment, settings.ReadApiKey()!);
}
