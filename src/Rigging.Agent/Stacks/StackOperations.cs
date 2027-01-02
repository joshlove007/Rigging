using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Rigging.Agent.Alerts;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Agent.Secrets;
using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary>
/// <c>stack.status</c>, <c>stack.adopt</c>, <c>stack.release</c> and <c>stack.settings</c> (docs/design-host-control.md;
/// start, stop, restart, remove, apply and rollback are in the other parts of this class). Adopting records an existing compose project in the agent's registry and keeps an encrypted copy of its
/// compose files and <c>.env</c>; releasing forgets both. Neither changes anything in Docker. Each is a plan: asked
/// without a hash, the agent says what it would do and the hash of that; asked with the hash, it does it only if
/// everything the plan was made from is still the same (<see cref="StackCodes.BasisMoved"/> otherwise).
/// </summary>
internal sealed partial class StackOperations(
    IAgentOperations operations,
    Func<CancellationToken, Task<ArcaneProjects>> arcane,
    ProjectRegistry registry,
    HostControlSettings settings,
    SecretStore store,
    AgentAlerts alerts,
    Func<CancellationToken, Task<IReadOnlyList<WriteCall>>> probe,
    TimeProvider time)
{
    public const int MaxSnapshotBytes = 256 * 1024;
    internal const string SnapshotPrefix = SecretStore.ReservedPrefix + "snapshots/";
    internal const string ProbeName = SecretStore.ReservedPrefix + "write-probe";
    private static readonly SecretUse Use = new("agent", "registry", "Project registry");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private static readonly string[] ComposeNames = ["compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"];
    private static readonly string[] OverrideNames =
        ["compose.override.yaml", "compose.override.yml", "docker-compose.override.yaml", "docker-compose.override.yml"];

    /// <summary>Reads a compose file at its host path; null when it can't be read. Tests swap in their own.</summary>
    internal Func<string, byte[]?> ReadFile { get; init; } = ReadRegularFile;

    /// <summary>Whether anything is at a host path, readable or not (a link counts). Tests swap in their own.</summary>
    internal Func<string, bool> FileExists { get; init; } = Exists;

    /// <summary>Whether the agent sees a folder at a host path. Tests swap in their own.</summary>
    internal Func<string, bool> FolderExists { get; init; } = Directory.Exists;

    // Compose: which of the files are compose files; the rest are environment files. Null in a copy kept before that was noted.
    private sealed record Snapshot(IReadOnlyDictionary<string, string> Files, IReadOnlyList<string>? Compose = null);

    // What an adoption would record, or why it can't happen.
    private sealed record Candidate(RegistryEntry? Entry, Snapshot? Snapshot, IReadOnlyList<string> Problems, IReadOnlyList<string> Services);

    public async Task<StackStatus> StatusAsync(CancellationToken ct)
    {
        var state = settings.Current();
        var (entries, problem) = registry.Read();
        var inventory = await operations.InventoryListAsync(ct);
        var projects = await ArcaneNamesAsync(ct);
        var names = inventory.Containers.Select(c => c.Compose?.Project).OfType<string>().Concat(entries.Select(e => e.Project))
            .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
        var list = new List<StackProject>();
        foreach (var name in names)
        {
            var entry = entries.FirstOrDefault(e => e.Project == name);
            var candidate = Consider(name, inventory, projects, state);
            // For an adopted project, what would stop a change: what moved since, or why it no longer qualifies.
            IReadOnlyList<string>? changes = entry is null ? null
                : candidate.Entry is null ? candidate.Problems : Changes(entry, candidate.Entry);
            if (entry is { Executor: StackExecutors.NeedsALook })
            {
                changes = ["Arcane listed it, so Rigging stopped changing it", .. changes!];
            }
            list.Add(new StackProject(name, entry is not null, entry?.Executor, entry?.Source, entry?.AdoptedAt,
                entry?.Services.Select(s => s.Name).ToList() ?? candidate.Services, entry is null ? candidate.Problems : [], changes));
        }

        var calls = await ProbeAsync(ct);
        return new StackStatus(list, calls, calls.All(c => c.State == ProbeStates.Allowed), DockerWriteClient.ProxyLines,
            state.Folders, ProtectedImages.Defaults, state.Protected, HostControlSettings.PendingOf(state), alerts.IsWorking,
            time.GetUtcNow(), problem, state.WritesOn, state.UpdatesOn);
    }

    public Task<StackReply> SettingsAsync(StackSettingsArgs args) => Task.FromResult(settings.Apply(args));

    public async Task<StackReply> AdoptAsync(StackArgs args, CancellationToken ct)
    {
        if (registry.Read().Problem is { } damaged)
        {
            return new(false, damaged, StackCodes.RegistryDamaged);
        }

        var existing = registry.Find(args.Project);
        var inventory = await operations.InventoryListAsync(ct);
        var candidate = Consider(args.Project, inventory, await ArcaneNamesAsync(ct), settings.Current());
        if (candidate.Entry is null)
        {
            var code = candidate.Problems.Any(p => p.StartsWith("Arcane", StringComparison.Ordinal)) ? StackCodes.ExecutorIsArcane
                : candidate.Problems.Any(p => p.StartsWith("Protected", StringComparison.Ordinal)) ? StackCodes.Protected
                : StackCodes.NotAllowed;
            return new(false, $"{args.Project} can't be adopted: {string.Join(" ", candidate.Problems)}", code);
        }

        var entry = candidate.Entry;
        // An adopted project can be adopted again to accept what changed since (docs/design-host-control.md A.5, drift).
        var changes = existing is null ? [] : Changes(existing, entry);
        if (existing is { Executor: StackExecutors.Agent } && changes.Count == 0)
        {
            return new(true, $"{args.Project} is already adopted.");
        }

        var copy = $"Keeps an encrypted copy of {Count(candidate.Snapshot!.Files.Count, "file")} ({string.Join(", ", candidate.Snapshot.Files.Keys.Select(Path.GetFileName))}) for un-adopting and spotting changes.";
        var plan = Plan(AgentOps.StackAdopt, entry, existing is null
            ?
            [
                $"Records {entry.Project} ({Count(entry.Services.Count, "service")}: {string.Join(", ", entry.Services.Select(s => s.Name))}) as adopted, run by this agent.",
                copy,
                "Nothing in Docker changes: no container is restarted, relabelled or recreated.",
            ]
            :
            [
                $"Accepts {entry.Project} as it is now, run by this agent.",
                .. changes.Select(c => $"Changed: {c}."),
                copy,
                "Nothing in Docker changes: no container is restarted, relabelled or recreated.",
            ]);
        if (existing is not null)
        {
            // With no kept copy to read there's nothing to compare with: every file would look new.
            plan = plan with
            {
                Diffs = Kept(entry.Project) is { Files.Count: > 0 } kept
                    ? ComposeDiff.Of(kept.Files, candidate.Snapshot.Files, ComposeAmong(kept, candidate.Snapshot))
                    : [new("The copy kept at adoption", [], "Rigging couldn't read it, so it can't show what changed. Compare the files yourself.")],
            };
        }

        if (args.Plan is null)
        {
            return new(true, "Here's the plan.", Plan: plan);
        }

        if (args.Plan != plan.Hash)
        {
            return new(false, $"{entry.Project} changed since the plan was made. Look at the new plan.", StackCodes.BasisMoved, plan);
        }

        try
        {
            registry.Change(entries =>
                [.. entries.Where(e => e.Project != entry.Project), entry with { AdoptedAt = time.GetUtcNow() }]);
            store.ChangeReserved(new Dictionary<string, SecretPut?>
            {
                [SnapshotPrefix + entry.Project] = new(SecretKinds.ComposeSnapshot, JsonSerializer.Serialize(candidate.Snapshot, Json), [Use]),
            });
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            return new(false, e is AgentRefusal ? e.Message : "The agent couldn't write its state folder.");
        }

        alerts.Send(existing is null
            ? new AgentAlert("project adopted", $"Rigging adopted {entry.Project} on this host, plan {plan.Hash[..8]}. Nothing in Docker changed.", Urgent: false)
            : new AgentAlert("project changes accepted", $"Rigging accepted the changes to {entry.Project} on this host, plan {plan.Hash[..8]}: {string.Join("; ", changes)}."));
        return new(true, existing is null ? $"Adopted {entry.Project}. Nothing in Docker changed." : $"Accepted {entry.Project} as it is now.", Plan: plan);
    }

    public Task<StackReply> ReleaseAsync(StackArgs args)
    {
        var (entries, damaged) = registry.Read();
        if (damaged is not null)
        {
            return Task.FromResult(new StackReply(false, damaged, StackCodes.RegistryDamaged));
        }

        if (entries.FirstOrDefault(e => e.Project == args.Project) is not { } entry)
        {
            return Task.FromResult(new StackReply(true, $"{args.Project} isn't adopted."));
        }

        var plan = Plan(AgentOps.StackRelease, entry,
        [
            $"Forgets {entry.Project}: its registry entry and the saved copy of its compose files.",
            "Nothing in Docker changes. Rigging can't change its containers again until it's adopted again.",
        ]);
        if (args.Plan is null)
        {
            return Task.FromResult(new StackReply(true, "Here's the plan.", Plan: plan));
        }

        if (args.Plan != plan.Hash)
        {
            return Task.FromResult(new StackReply(false, $"{entry.Project} changed since the plan was made. Look at the new plan.", StackCodes.BasisMoved, plan));
        }

        try
        {
            registry.Change(list => [.. list.Where(e => e.Project != entry.Project)]);
            store.ChangeReserved(new Dictionary<string, SecretPut?> { [SnapshotPrefix + entry.Project] = null });
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            return Task.FromResult(new StackReply(false, e is AgentRefusal ? e.Message : "The agent couldn't write its state folder."));
        }

        alerts.Send(new AgentAlert("project released", $"Rigging released {entry.Project} on this host, plan {plan.Hash[..8]}. Nothing in Docker changed.", Urgent: false));
        return Task.FromResult(new StackReply(true, $"Released {entry.Project}. Nothing in Docker changed.", Plan: plan));
    }

    private Candidate Consider(string project, InventorySnapshot inventory, (IReadOnlySet<string>? Names, string? Problem) arcaneProjects, HostControlSettings.State state)
    {
        var containers = ProjectContainers(inventory, project);
        var services = containers.Select(c => c.Compose!.Service).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var problems = new List<string>();
        if (containers.Count == 0)
        {
            return new(null, null, ["There's no compose project of that name on this host."], []);
        }

        if (arcaneProjects.Problem is { } arcaneProblem)
        {
            problems.Add($"Arcane is set up but couldn't be asked about its projects ({arcaneProblem})");
        }
        else if (arcaneProjects.Names?.Contains(project) == true)
        {
            // It's never adopted, so there's nothing else for anyone to sort out.
            return new(null, null, ["Arcane manages this project, so Arcane does its changes."], services);
        }

        foreach (var c in containers)
        {
            var name = c.Name;
            if (!c.Inspected)
            {
                problems.Add($"{name} couldn't be fully inspected.");
                continue;
            }

            if (ProtectedImages.IsProtected(c.Image.Reference, state.Protected))
            {
                problems.Add($"Protected: {name} runs {ProtectedImages.Repository(c.Image.Reference)}.");
            }

            // A service may use another of the same project's network or IPC (a VPN container, say), not one outside it.
            bool Own(string? target) => target is not null && containers.Any(o =>
                o.Id == target || o.Name.TrimStart('/') == target || (target.Length >= 12 && o.Id.StartsWith(target, StringComparison.Ordinal)));
            var risk = c.Risk with
            {
                NetworkContainer = Own(c.Risk.NetworkContainer) ? null : c.Risk.NetworkContainer,
                IpcContainer = Own(c.Risk.IpcContainer) ? null : c.Risk.IpcContainer,
            };
            var risky = new[]
            {
                risk.Privileged ? "privileged" : null, risk.HostNetwork ? "host network" : null, risk.HostPid ? "host PID" : null,
                risk.DockerSocketMounted ? "the Docker socket" : null, risk.Devices ? "host devices" : null,
                risk.CapAdd.Count > 0 ? "added capabilities" : null,
            }.OfType<string>().Concat(risk.Loosened()).ToList();
            if (risky.Count > 0)
            {
                problems.Add($"{name} uses {string.Join(", ", risky)}.");
            }

            if (c.Mounts.Any(m => m.Kind == MountKind.Volume && ((m.VolumeDriver ?? "local") != "local" || m.VolumeType is not null)))
            {
                problems.Add($"{name} uses a volume with another driver or mount options (a disk or network share).");
            }
        }

        var files = containers.SelectMany(c => c.Compose!.ConfigFiles).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var snapshot = new Dictionary<string, string>(StringComparer.Ordinal);
        var recorded = new List<RegistryFile>();
        var composePaths = new HashSet<string>(files, StringComparer.Ordinal);
        if (containers.Any(c => c.LabelKeys.Contains("com.docker.compose.project.environment_file")))
        {
            problems.Add("It was started with --env-file, which Rigging doesn't track.");
        }

        if (files.Count == 0)
        {
            problems.Add("Docker doesn't say which compose files made it.");
        }
        else if (state.Folders.Count == 0)
        {
            problems.Add("No folders are allowed yet: add the folder with your compose files in Settings > Container managers.");
        }
        else
        {
            TrackFiles(containers, files, state, problems, snapshot, recorded, composePaths);
        }

        if (problems.Count > 0)
        {
            return new(null, null, problems, services);
        }

        var entry = new RegistryEntry(
            project,
            StackSources.Adopted,
            StackExecutors.Agent,
            DateTimeOffset.MinValue,
            recorded,
            [.. containers.SelectMany(c => c.Mounts).Where(m => m.Kind == MountKind.Bind && m.Source is not null).Select(m => m.Source!).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
            [.. containers.SelectMany(c => c.Mounts).Where(m => m.Kind == MountKind.Volume && m.VolumeName is not null).Select(m => m.VolumeName!).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)],
            [.. services.Select(s =>
            {
                var of = containers.Where(c => c.Compose!.Service == s).ToList();
                var image = of[0].Image;
                return new RegistryService(s, ProtectedImages.Repository(image.Reference), image.Digest, null,
                    [.. of.Select(c => c.Id).Order(StringComparer.Ordinal)]);
            })]);
        return new(entry, new Snapshot(snapshot, [.. composePaths.Where(snapshot.ContainsKey).Order(StringComparer.Ordinal)]), [], services);
    }

    // Every file that shapes the project, hashed into the entry (and so into the plan's basis) and kept in the
    // snapshot: the compose files, the .env beside the project (watched even while there's none), and each env_file.
    // One that's there but can't be read, or reads files Rigging can't follow, stops the adoption.
    private void TrackFiles(
        IReadOnlyList<ContainerInfo> containers, IReadOnlyList<string> composeFiles, HostControlSettings.State state,
        List<string> problems, Dictionary<string, string> snapshot, List<RegistryFile> recorded, HashSet<string> composePaths)
    {
        var projectDirs = containers
            .Select(c => c.Compose!.WorkingDir ?? (c.Compose.ConfigFiles.Count > 0 ? c.Compose.ConfigFiles[0][..Math.Max(0, c.Compose.ConfigFiles[0].LastIndexOf('/'))] : null))
            .OfType<string>().Select(d => d.TrimEnd('/')).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var size = 0;
        var envFiles = new List<EnvFile>();

        byte[]? Track(string path, bool required)
        {
            if (!seen.Add(path))
            {
                return null;
            }

            if (!Inside(path, state.Folders))
            {
                problems.Add($"{path} isn't inside an allowed folder.");
                return null;
            }

            if (!required && !FileExists(path))
            {
                recorded.Add(new RegistryFile(path, ""));
                return null;
            }

            if (ReadFile(path) is not { } bytes)
            {
                problems.Add($"The agent can't read {path}: it must be a plain file (not a link) of at most 256 KB, in a folder mounted into the agent at the same path, read-only.");
                return null;
            }

            size += bytes.Length;
            snapshot[path] = Encoding.UTF8.GetString(bytes);
            try
            {
                recorded.Add(new RegistryFile(path, registry.FileHash(bytes)));
            }
            catch (AgentRefusal e)
            {
                problems.Add(e.Message);
            }

            return bytes;
        }

        void Read(string file, byte[]? bytes)
        {
            if (bytes is null)
            {
                return;
            }

            var (reads, problem) = ComposeFiles.Inspect(Encoding.UTF8.GetString(bytes).TrimStart('\uFEFF'));
            if (problem is not null)
            {
                problems.Add($"{file} {problem}.");
            }

            envFiles.AddRange(reads);
        }

        foreach (var file in composeFiles)
        {
            Read(file, Track(file, required: true));
        }

        // Files Compose would pick up by itself next time: an override file changes what runs, and a compose file of a
        // higher rank takes over. Watched in the project folder and beside the compose files, "none" included.
        // A folder outside the allowed ones is reported once, by its compose file or .env.
        var dirs = projectDirs.Concat(composeFiles.Select(f => f[..Math.Max(0, f.LastIndexOf('/'))])).Distinct(StringComparer.Ordinal)
            .Where(d => Inside(d + "/x", state.Folders)).ToList();
        foreach (var dir in dirs)
        {
            // "No such file" is only worth recording when the agent can see the folder it would be in.
            if (!FolderExists(dir))
            {
                problems.Add($"The agent can't see {dir}: mount it into the agent at the same path, read-only.");
                continue;
            }

            composePaths.UnionWith(OverrideNames.Concat(ComposeNames).Select(name => dir + "/" + name));

            foreach (var name in OverrideNames)
            {
                Read(dir + "/" + name, Track(dir + "/" + name, required: false));
            }

            foreach (var name in ComposeNames)
            {
                Track(dir + "/" + name, required: false);
            }
        }

        foreach (var dir in projectDirs)
        {
            Track(dir + "/.env", required: false);
        }

        // Compose resolves a relative env_file against the project folder.
        foreach (var env in envFiles.Distinct().OrderByDescending(e => e.Required).ThenBy(e => e.Path, StringComparer.Ordinal))
        {
            foreach (var dir in env.Path.StartsWith('/') ? [""] : projectDirs)
            {
                var path = ContainerMapper.NormalizePath(env.Path.StartsWith('/') ? env.Path : dir + "/" + env.Path);
                // Named like a compose file or not, it's an environment file, unless Docker says a container was made from it.
                if (!composeFiles.Contains(path, StringComparer.Ordinal))
                {
                    composePaths.Remove(path);
                }

                Track(path, env.Required);
            }
        }

        if (size > MaxSnapshotBytes)
        {
            problems.Add("Its compose and environment files are larger than 256 KB together.");
        }
    }

    private StackPlan Plan(string op, RegistryEntry entry, IReadOnlyList<string> steps)
    {
        // The basis is the entry as recorded, without when: same containers, digests and file contents, same hash.
        var canonical = JsonSerializer.Serialize(new { op, entry = entry with { AdoptedAt = DateTimeOffset.MinValue } }, Json);
        return new StackPlan(op, entry.Project, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))), steps, time.GetUtcNow());
    }

    private async Task<(IReadOnlySet<string>? Names, string? Problem)> ArcaneNamesAsync(CancellationToken ct)
    {
        var projects = await arcane(ct);
        if (!projects.Configured)
        {
            return (null, null);
        }

        if (projects.Problem is { } problem)
        {
            return (null, problem);
        }

        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in projects.Projects)
        {
            names.Add(p.ComposeName is { Length: > 0 } compose ? compose : p.Name);
        }

        return (names, null);
    }

    // The probe's result is remembered, and a change is a tier-0 alert: the proxy now allows more or fewer writes.
    private async Task<IReadOnlyList<WriteCall>> ProbeAsync(CancellationToken ct)
    {
        var calls = await probe(ct);
        if (calls.Any(c => c.State == ProbeStates.Unknown))
        {
            return calls;
        }

        var allowed = string.Join(",", calls.Where(c => c.State == ProbeStates.Allowed).Select(c => c.Call));
        var before = store.Get(ProbeName)?.Value;
        if (before != allowed)
        {
            try
            {
                store.ChangeReserved(new Dictionary<string, SecretPut?> { [ProbeName] = new(SecretKinds.Other, allowed, [Use]) });
            }
            catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
            {
                return calls;
            }

            if (before is not null)
            {
                alerts.Send(new AgentAlert("socket proxy rules changed",
                    $"The Docker socket proxy on this host now lets through: {(allowed.Length == 0 ? "no write calls" : allowed.Replace(",", ", ", StringComparison.Ordinal))}. Before: {(before.Length == 0 ? "none" : before.Replace(",", ", ", StringComparison.Ordinal))}."));
            }
        }

        return calls;
    }

    internal static bool Inside(string path, IEnumerable<string> folders) =>
        path.StartsWith('/') && !path.Split('/').Any(s => s is "." or "..")
        && folders.Any(f => path.StartsWith(f.TrimEnd('/') + "/", StringComparison.Ordinal));

    // Only "there's no such file or folder" counts as nothing there: a file the agent may not look at is there.
    internal static bool Exists(string path)
    {
        try
        {
            _ = File.GetAttributes(path);
            return true;
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    // A regular file, not a link (so a link inside an allowed folder can't point outside it), at most the snapshot size.
    private static byte[]? ReadRegularFile(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.LinkTarget is not null || info.Length > MaxSnapshotBytes)
            {
                return null;
            }

            for (var dir = info.Directory; dir is not null; dir = dir.Parent)
            {
                if (dir.LinkTarget is not null)
                {
                    return null;
                }
            }

            return File.ReadAllBytes(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string Count(int n, string what) => n == 1 ? $"1 {what}" : $"{n} {what}s";
}
