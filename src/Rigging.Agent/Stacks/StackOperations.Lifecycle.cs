using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Rigging.Agent.Alerts;
using Rigging.Agent.Docker;
using Rigging.Agent.Jobs;
using Rigging.Agent.Secrets;
using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary>
/// <c>stack.start</c>, <c>stack.stop</c>, <c>stack.restart</c> and <c>stack.remove</c> (docs/design-host-control.md A.2
/// to A.4): the only things the agent changes in Docker. The control plane isn't trusted, so each is decided from the agent's own state:
/// writes turned on for this host, the project in the registry and still as adopted (containers and files), not
/// protected, not Arcane's, within the rate limit. Asked without a hash the agent answers with a plan in plain words;
/// asked with that hash within 30 minutes it does it once, as a job, if nothing it was made from moved. Every write is
/// journalled, and each applied plan and refusal is told to the host's alert target.
/// </summary>
internal sealed partial class StackOperations
{
    public static readonly TimeSpan PlanLifetime = TimeSpan.FromMinutes(30);

    /// <summary>How long a service waits for what it depends on to be healthy or finished.</summary>
    public static readonly TimeSpan DependencyWait = TimeSpan.FromMinutes(5);

    private const int MaxIssued = 200;
    private static readonly TimeSpan JobLimit = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan AlertAgain = TimeSpan.FromMinutes(10);

    private readonly Lock _planGate = new();
    private readonly Dictionary<string, Issued> _issued = new(StringComparer.Ordinal);
    private readonly HashSet<string> _busy = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _refusalAlerts = new(StringComparer.Ordinal);
    private StackJournal? _journal;
    private WriteBudget? _budget;

    /// <summary>What changes containers, and where the changes run; without both, the agent offers none.</summary>
    internal IContainerWrites? Writes { get; init; }

    internal AgentJobs? Jobs { get; init; }

    internal TimeSpan DependencyPoll { get; init; } = TimeSpan.FromSeconds(2);

    public bool CanWrite => Writes is not null && Jobs is not null;

    // One of each, whichever request asks first.
    private StackJournal Journal
    {
        get
        {
            lock (_planGate)
            {
                return _journal ??= new StackJournal(Path.GetDirectoryName(registry.FilePath)!);
            }
        }
    }

    private WriteBudget Budget
    {
        get
        {
            lock (_planGate)
            {
                return _budget ??= new WriteBudget(Journal, time);
            }
        }
    }

    /// <param name="Update">For apply and rollback: the digests the plan chose, so approving it doesn't ask again.</param>
    private sealed record Issued(string Op, string Project, string? Service, DateTimeOffset ExpiresAt, Chosen? Update = null);

    private sealed record Gate(
        RegistryEntry Entry, HostControlSettings.State State, InventorySnapshot Inventory, IReadOnlyList<ContainerInfo> Containers,
        (IReadOnlySet<string>? Names, string? Problem) Arcane);

    /// <summary>A service this one needs healthy or finished first, by the containers it has now.</summary>
    private sealed record Wait(string Service, string Condition, IReadOnlyList<string> Ids, bool Required = true);

    /// <summary>One Docker write of a plan, on a container or a network.</summary>
    private sealed record Target(ContainerWrite Write, string Id, string Name, IReadOnlyList<Wait> Waits);

    /// <summary>A volume only its container's configuration names, which a remove leaves behind.</summary>
    private sealed record Unnamed(string Container, string Path, string Volume);

    public async Task<StackReply> LifecycleAsync(string op, StackArgs args, CancellationToken ct)
    {
        var (write, verb, doing, past) = op switch
        {
            AgentOps.StackStart => (ContainerWrite.Start, "start", "Starting", "started"),
            AgentOps.StackStop => (ContainerWrite.Stop, "stop", "Stopping", "stopped"),
            AgentOps.StackRestart => (ContainerWrite.Restart, "restart", "Restarting", "restarted"),
            AgentOps.StackRemove => (ContainerWrite.Remove, "remove", "Removing", "removed"),
            _ => throw new ArgumentOutOfRangeException(nameof(op)),
        };
        var project = args.Project;

        StackReply Refuse(string code, string message, StackPlan? next = null) => Refusal(op, verb, args, code, message, next);

        if (!CanWrite)
        {
            return Refuse(StackCodes.NotAllowed, "This agent can't change containers.");
        }

        var (gate, refused) = await GateAsync(op, verb, args, ct);
        if (gate is null)
        {
            return refused!;
        }

        var (entry, state, inventory, containers, _) = gate;

        if (write == ContainerWrite.Remove && args.Service is not null)
        {
            return Refuse(StackCodes.NotAllowed, "Remove takes the whole project.");
        }

        if (args.Service is { } wanted && entry.Services.All(s => s.Name != wanted))
        {
            return Refuse(StackCodes.NotAllowed, $"{project} has no service {wanted}.");
        }

        var removing = write == ContainerWrite.Remove;
        var targets = Targets(write, containers, args.Service);
        var notes = new List<string>();
        IReadOnlyList<Unnamed> unnamed = [];
        if (removing)
        {
            (targets, unnamed) = await RemovalAsync(project, inventory, containers, notes, ct);
        }

        // Stopping or deleting a container others join (a VPN, say) cuts them off, protected apps included.
        if (write != ContainerWrite.Start)
        {
            foreach (var (outsider, target) in Joined(inventory, containers, targets))
            {
                if (ProtectedImages.IsProtected(outsider.Image.Reference, state.Protected))
                {
                    return Refuse(StackCodes.Protected,
                        $"{outsider.Name.TrimStart('/')} is protected and uses {target}'s network or IPC, so Rigging won't {verb} {project}.");
                }

                notes.Add($"{outsider.Name.TrimStart('/')} uses {target}'s network or IPC, and loses it.");
            }
        }

        if (targets.Count == 0)
        {
            return new(true, $"There's nothing to {verb}: {args.Service ?? project} is already {(write == ContainerWrite.Stop ? "stopped" : "running")}.");
        }

        var now = time.GetUtcNow();
        var canonical = JsonSerializer.Serialize(
            new
            {
                op,
                service = args.Service,
                entry = entry with { AdoptedAt = DateTimeOffset.MinValue },
                targets = targets.Select(t => $"{t.Write} {t.Id}"),
            }, Json);
        var plan = new StackPlan(op, project, Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))),
            [.. removing ? RemovalSteps(targets) : Steps(write, targets), .. notes], now, now + PlanLifetime);

        // The writable layers are looked into only for a plan that's shown: it can be slow on a big container.
        async Task<StackPlan> ShownAsync() =>
            removing ? plan with { Steps = [.. plan.Steps, .. await WritableNotesAsync(containers, ct)] } : plan;

        if (args.Plan is null)
        {
            Issue(plan.Hash, new(op, project, args.Service, now + PlanLifetime));
            return new(true, "Here's the plan.", Plan: await ShownAsync());
        }

        // Approved once, within its 30 minutes, for exactly this op, project and service.
        Issued? issued;
        lock (_planGate)
        {
            _issued.TryGetValue(args.Plan, out issued);
        }

        if (issued is null || issued.Op != op || issued.Project != project || issued.Service != args.Service || now >= issued.ExpiresAt)
        {
            Issue(plan.Hash, new(op, project, args.Service, now + PlanLifetime));
            return Refuse(StackCodes.Expired, "That plan has expired. Look at the new one.", await ShownAsync());
        }

        if (args.Plan != plan.Hash)
        {
            Issue(plan.Hash, new(op, project, args.Service, now + PlanLifetime));
            return Refuse(StackCodes.BasisMoved, $"{project} changed since the plan was made. Look at the new plan.", await ShownAsync());
        }

        lock (_planGate)
        {
            if (!_busy.Add(project))
            {
                return new(false, $"Another change to {project} is still running. Try again when it's done.", StackCodes.NotAllowed);
            }

            _issued.Remove(args.Plan);
        }

        var started = false;
        try
        {
            if (!Budget.TryTake(targets.Count))
            {
                return Refuse(StackCodes.RateLimited,
                    $"Too many changes: this host allows {WriteBudget.Limit} in {WriteBudget.Window.TotalMinutes:0} minutes, and this takes {targets.Count}. Try again later{(write == ContainerWrite.Remove ? ", or stop it first" : "")}.");
            }

            if (write == ContainerWrite.Remove && !Budget.TryTakeRemove())
            {
                Budget.Return(targets.Count);
                return Refuse(StackCodes.RateLimited, $"This host allows one remove in {WriteBudget.Window.TotalMinutes:0} minutes. Try again later.");
            }

            var by = string.IsNullOrWhiteSpace(args.By) ? "" : $", asked by {ReadCommands.TerminalSafe(args.By)}";
            // No job key: _busy already allows one change to a project at a time.
            var job = Jobs!.Start($"{op} {project} {plan.Hash[..8]}", null, JobLimit,
                stop => RunAsync(plan, targets, unnamed, verb, past, by, stop));
            started = true;
            var result = await Jobs.WaitAsync(job.Id!, TimeSpan.FromSeconds(5), ct);
            return new(result.State != JobStates.Failed,
                result.Message ?? $"{doing} {project}…", null, plan, job.Id);
        }
        finally
        {
            if (!started)
            {
                lock (_planGate)
                {
                    _busy.Remove(project);
                }
            }
        }
    }

    // What every change needs first, whatever it does: writes on, a working alert target, an adopted project that
    // Arcane doesn't run, that isn't protected and is still as it was adopted.
    private async Task<(Gate? Gate, StackReply? Refused)> GateAsync(string op, string verb, StackArgs args, CancellationToken ct)
    {
        var project = args.Project;
        (Gate?, StackReply?) Refuse(string code, string message) => (null, Refusal(op, verb, args, code, message));

        if (registry.Read().Problem is { } damaged)
        {
            return Refuse(StackCodes.RegistryDamaged, damaged);
        }

        if (registry.Find(project) is not { } entry)
        {
            return Refuse(StackCodes.NotAdopted, $"{project} isn't adopted. Adopt it first.");
        }

        var state = settings.Current();
        if (!state.WritesOn)
        {
            return Refuse(StackCodes.WritesOff, "Rigging doesn't change containers on this host. Turn it on in Settings > Container managers.");
        }

        if (!alerts.IsWorking)
        {
            return Refuse(StackCodes.WritesOff, $"This host has no working alert target, so Rigging won't change containers. Set one up in {AgentAlertWords.Where}.");
        }

        var inventory = await operations.InventoryListAsync(ct);
        var arcaneProjects = await ArcaneNamesAsync(ct);
        if (arcaneProjects.Problem is { } arcaneProblem)
        {
            return Refuse(StackCodes.NotAllowed, $"Arcane is set up but couldn't be asked about its projects ({arcaneProblem})");
        }

        if (arcaneProjects.Names?.Contains(project) == true)
        {
            MarkNeedsALook(project);
            return Refuse(StackCodes.ExecutorIsArcane, $"Arcane lists {project} now, so Arcane does its changes.");
        }

        if (entry.Executor != StackExecutors.Agent)
        {
            return Refuse(StackCodes.BasisMoved, $"{project} needs a look: Arcane listed it. Accept the changes on its app page to have Rigging run it again.");
        }

        var containers = ProjectContainers(inventory, project);
        if (containers.Any(c => ProtectedImages.IsProtected(c.Image.Reference, state.Protected))
            || entry.Services.Any(s => ProtectedImages.IsProtected(s.Repository, state.Protected)))
        {
            return Refuse(StackCodes.Protected, $"{project} has a protected app in it, so Rigging won't change it.");
        }

        var candidate = Consider(project, inventory, arcaneProjects, state);
        if (candidate.Entry is null)
        {
            return Refuse(StackCodes.NotAllowed, $"Rigging can't {verb} {project}: {string.Join(" ", candidate.Problems)}");
        }

        if (Changes(entry, candidate.Entry) is { Count: > 0 } changes)
        {
            return Refuse(StackCodes.BasisMoved,
                $"{project} changed since it was adopted ({string.Join("; ", changes)}). Accept the changes on its app page, or leave it.");
        }

        return (new Gate(entry, state, inventory, containers, arcaneProjects), null);
    }

    // A refused write is journalled and, unless the plan only ran out, told to the alert target: once per reason and
    // project in 10 minutes, so a flood of requests can't fill the journal or bury the alerts.
    private StackReply Refusal(string op, string verb, StackArgs args, string code, string message, StackPlan? next = null)
    {
        var project = args.Project;
        // A name that isn't in the registry is the sender's own choice, so those count as one.
        var key = code is StackCodes.NotAdopted or StackCodes.RegistryDamaged ? code : code + " " + project;
        if (args.Plan is { } hash && FirstLately(key))
        {
            TryJournal(new(time.GetUtcNow(), "refused", hash, op, project, Result: code));
            if (code != StackCodes.Expired)
            {
                alerts.Send(new AgentAlert("change refused", $"Rigging refused to {verb} {project} on this host: {message}"));
            }
        }

        return new(false, message, code, next);
    }

    private async Task<string> RunAsync(
        StackPlan plan, IReadOnlyList<Target> targets, IReadOnlyList<Unnamed> unnamed, string verb, string past, string by,
        CancellationToken ct)
    {
        var (op, project) = (plan.Op, plan.Project);
        var removing = op == AgentOps.StackRemove;
        var unit = removing ? "steps" : "containers";
        var sent = 0;
        var done = 0;
        var result = "failed";
        var journalled = false;
        var deleted = 0;
        var leftNetworks = new List<string>();
        // Which unnamed volume was whose, said wherever a remove is told, since the containers that knew are gone.
        var kept = unnamed.Count == 0 ? ""
            : " Unnamed volumes kept: " + string.Join("; ", unnamed.Select(u => $"{u.Container} {u.Path} is {u.Volume}")) + ".";
        try
        {
            Record("start", [.. targets.Select(t => t.Name)]);
            journalled = true;
            foreach (var volume in unnamed)
            {
                Record("kept-volume", [volume.Container], $"{volume.Path} {volume.Volume}");
            }

            foreach (var target in targets)
            {
                StopIfWithdrawn(project, target);
                if (target.Write is ContainerWrite.Start or ContainerWrite.Restart)
                {
                    await WaitForAsync(target, ct);
                }

                // Again: a wait can take minutes, and nothing may come between this and the write.
                StopIfWithdrawn(project, target);
                Record("step-start", [target.Name]);
                Budget.Sent();
                sent++;
                var answer = await Writes!.WriteAsync(target.Write, target.Id, ct);
                // Docker's own words, cut short, when it wouldn't.
                var detail = answer.Detail is { } said ? " " + ReadCommands.TerminalSafe(said[..Math.Min(said.Length, 200)]) : "";
                Record("step-end", [target.Name], answer.Outcome + detail);
                // What a remove wanted gone and is gone already counts as done.
                if (answer.Outcome is not (WriteOutcome.Done or WriteOutcome.Already) && !(removing && answer.Outcome == WriteOutcome.Gone))
                {
                    // The containers are gone by now: a network left over doesn't undo that.
                    if (target.Write == ContainerWrite.RemoveNetwork)
                    {
                        leftNetworks.Add(target.Name);
                        continue;
                    }

                    var why = answer.Outcome switch
                    {
                        WriteOutcome.Blocked => "the Docker socket proxy on this host doesn't allow it (see Settings > Container managers)",
                        WriteOutcome.Gone => "it isn't there any more",
                        _ => "Docker didn't do it; the agent's journal has what it said",
                    };
                    var did = target.Write switch
                    {
                        ContainerWrite.Stop => "stop",
                        ContainerWrite.Remove => "delete",
                        ContainerWrite.RemoveNetwork => "delete the network",
                        _ => verb,
                    };
                    throw new AgentRefusal($"Couldn't {did} {target.Name}: {why}.");
                }

                done++;
                deleted += target.Write == ContainerWrite.Remove ? 1 : 0;
            }

            result = "done";
            if (removing)
            {
                var left = leftNetworks.Count == 0 ? "" : $" Couldn't delete the network {string.Join(", ", leftNetworks)}: delete it with Docker.";
                return $"Removed {project}. Its volumes and folders are still there, and Rigging has forgotten it.{left}{kept}";
            }

            return $"{char.ToUpperInvariant(past[0])}{past[1..]} {string.Join(", ", targets.Select(t => t.Name))}.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new AgentRefusal("The agent couldn't write its journal, so it stopped.", e);
        }
        finally
        {
            Budget.Return(targets.Count - sent);
            // With every container gone there's no app left to manage it from, however the rest went.
            if (removing && deleted > 0 && deleted == targets.Count(t => t.Write == ContainerWrite.Remove))
            {
                Forget(project);
            }

            if (journalled)
            {
                TryJournal(new(time.GetUtcNow(), "end", plan.Hash, op, project, Result: $"{result}, {done} of {targets.Count}"));
                var told = result == "done"
                    ? $"Rigging {past} {project} on this host ({done} of {targets.Count} {unit}), plan {plan.Hash[..8]}{by}."
                    : $"Rigging tried to {verb} {project} on this host and stopped after {done} of {targets.Count} {unit}, plan {plan.Hash[..8]}{by}.";
                alerts.Send(new AgentAlert(result == "done" ? $"project {past}" : $"{verb} failed", told + kept, Urgent: removing));
            }

            lock (_planGate)
            {
                _busy.Remove(project);
            }
        }

        void Record(string kind, IReadOnlyList<string> names, string? outcome = null) =>
            Journal.Append(new(time.GetUtcNow(), kind, plan.Hash, op, project, names, outcome));
    }

    // Turning writes off, releasing the project or protecting one of its images stops a running plan before its next step.
    private void StopIfWithdrawn(string project, Target target)
    {
        var state = settings.Current();
        if (!state.WritesOn || registry.Find(project) is not { Executor: StackExecutors.Agent } entry
            || entry.Services.Any(s => ProtectedImages.IsProtected(s.Repository, state.Protected)))
        {
            throw new AgentRefusal($"Stopped before {target.Name}: Rigging may no longer change {project}.");
        }
    }

    // Compose's "service_healthy" and "service_completed_successfully": what a service needs before it starts.
    private async Task WaitForAsync(Target target, CancellationToken ct)
    {
        foreach (var (service, condition, ids, _) in target.Waits.Where(w => w.Condition != "service_started"))
        {
            var healthy = condition == "service_healthy";
            var until = time.GetUtcNow() + DependencyWait;
            foreach (var id in ids)
            {
                while (true)
                {
                    var needed = await operations.InventoryGetAsync(id, ct);
                    if (healthy
                        ? needed is { State: ContainerState.Running, Health: HealthState.Healthy or HealthState.None }
                        : needed is { State: ContainerState.Exited, ExitCode: 0 })
                    {
                        break;
                    }

                    var failed = needed is null
                        || (!healthy && needed is { State: ContainerState.Exited or ContainerState.Dead } && needed.ExitCode != 0);
                    if (failed || time.GetUtcNow() >= until)
                    {
                        throw new AgentRefusal(
                            $"Stopped before {target.Name}: {service} {(failed ? "failed" : healthy ? "didn't become healthy" : "didn't finish")}.");
                    }

                    await Task.Delay(DependencyPoll, ct);
                }
            }
        }
    }

    // What the op acts on, in the order it does it: dependencies first to start and restart, last to stop.
    private static List<Target> Targets(ContainerWrite write, IReadOnlyList<ContainerInfo> containers, string? service)
    {
        var dependsOn = containers.GroupBy(c => c.Compose!.Service, StringComparer.Ordinal).ToDictionary(
            g => g.Key,
            g => Dependencies(g.First().AllowedLabels.GetValueOrDefault("com.docker.compose.depends_on")),
            StringComparer.Ordinal);
        var order = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        void Visit(string name)
        {
            if (!dependsOn.TryGetValue(name, out var needs) || !seen.Add(name))
            {
                return;
            }

            foreach (var (needed, _) in needs)
            {
                Visit(needed);
            }

            order.Add(name);
        }

        foreach (var name in dependsOn.Keys.Order(StringComparer.Ordinal))
        {
            Visit(name);
        }

        if (write == ContainerWrite.Stop)
        {
            order.Reverse();
        }

        bool Applies(ContainerState state) => write switch
        {
            ContainerWrite.Start => state is ContainerState.Created or ContainerState.Exited or ContainerState.Dead,
            ContainerWrite.Stop => state is ContainerState.Running or ContainerState.Restarting or ContainerState.Paused,
            _ => true,
        };
        return [.. order.Where(s => service is null || s == service).SelectMany(s => containers
            .Where(c => c.Compose!.Service == s && Applies(c.State))
            .Select(c => new Target(write, c.Id, c.Name.TrimStart('/'), service is null ? Waits(s) : [])))];

        // A dependency with no container (a profile that's off) is nothing to wait for.
        IReadOnlyList<Wait> Waits(string of) => [.. dependsOn[of].Select(d =>
            new Wait(d.Service, d.Condition, [.. containers.Where(c => c.Compose!.Service == d.Service).Select(c => c.Id)]))];
    }

    // Stop what runs, delete every container (dependents first), then the networks Compose made for the project that
    // nothing else is on. Never a volume, never a file.
    private async Task<(List<Target> Targets, IReadOnlyList<Unnamed> Unnamed)> RemovalAsync(
        string project, InventorySnapshot inventory, IReadOnlyList<ContainerInfo> containers, List<string> notes, CancellationToken ct)
    {
        var all = Targets(ContainerWrite.Restart, containers, null);
        all.Reverse();
        var targets = Targets(ContainerWrite.Stop, containers, null);
        targets.AddRange(all.Select(t => t with { Write = ContainerWrite.Remove, Waits = [] }));
        var mine = containers.Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
        var others = inventory.Containers.Where(c => !mine.Contains(c.Id)).ToList();
        foreach (var network in await operations.ProjectNetworksAsync(project, ct))
        {
            // A container that couldn't be inspected might be on it.
            if (others.Any(c => !c.Inspected || c.Networks.Any(n => n.Name == network.Name)))
            {
                notes.Add($"Keeps the network {network.Name}: something else may be on it.");
            }
            else
            {
                targets.Add(new Target(ContainerWrite.RemoveNetwork, network.Id, network.Name, []));
            }
        }

        notes.Add("Keeps every volume and every file in its folders. Rigging forgets the project afterwards.");
        // A volume Docker named itself (an image's VOLUME with nothing in the compose file) has 64 hex digits for a name.
        var unnamed = containers
            .SelectMany(c => c.Mounts
                .Where(m => m.Kind == MountKind.Volume && m.VolumeName is { Length: 64 } name && name.All(char.IsAsciiHexDigitLower))
                .Select(m => new Unnamed(c.Name.TrimStart('/'), ReadCommands.TerminalSafe(m.Destination), m.VolumeName!)))
            .ToList();
        notes.AddRange(unnamed.Select(u =>
            $"{u.Container} keeps {u.Path} in an unnamed volume, {u.Volume}. It stays, but starting the app again won't reattach it: a new, empty one is made. Note the name if you need what's in it."));
        return (targets, unnamed);
    }

    private async Task<List<string>> WritableNotesAsync(IReadOnlyList<ContainerInfo> containers, CancellationToken ct)
    {
        var notes = new List<string>();
        foreach (var c in containers)
        {
            var name = c.Name.TrimStart('/');
            WritableLayer? layer;
            try
            {
                layer = await operations.WritableLayerAsync(c.Id, ct);
            }
            catch (Exception e) when (e is HttpRequestException or TimeoutException or InvalidDataException or JsonException)
            {
                layer = null;
            }

            if (layer is null)
            {
                notes.Add($"Couldn't check what {name} keeps outside its volumes. Anything there is deleted with it.");
            }
            else if (layer.Changed > 0)
            {
                notes.Add($"{name} keeps files outside its volumes, which are deleted with it, such as {string.Join(", ", layer.Sample)}.");
            }
        }

        return notes;
    }

    // Containers outside the project that share a target's network or IPC namespace, with that target's name.
    private static List<(ContainerInfo Outsider, string Target)> Joined(
        InventorySnapshot inventory, IReadOnlyList<ContainerInfo> containers, IReadOnlyList<Target> targets)
    {
        var mine = containers.Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
        var found = new List<(ContainerInfo, string)>();
        foreach (var outsider in inventory.Containers.Where(c => !mine.Contains(c.Id)).OrderBy(c => c.Name, StringComparer.Ordinal))
        {
            var joins = new[] { outsider.Risk.NetworkContainer, outsider.Risk.IpcContainer }.OfType<string>().ToList();
            var target = targets.FirstOrDefault(t => t.Write != ContainerWrite.RemoveNetwork && joins.Any(j =>
                t.Id == j || t.Name == j || (j.Length >= 12 && t.Id.StartsWith(j, StringComparison.Ordinal))));
            if (target is not null)
            {
                found.Add((outsider, target.Name));
            }
        }

        return found;
    }

    private static List<string> RemovalSteps(IReadOnlyList<Target> targets)
    {
        var steps = new List<string>();
        foreach (var (write, words) in new[]
        {
            (ContainerWrite.Stop, "Stops "),
            (ContainerWrite.Remove, "Deletes the containers "),
            (ContainerWrite.RemoveNetwork, "Deletes the networks "),
        })
        {
            var names = targets.Where(t => t.Write == write).Select(t => t.Name).ToList();
            if (names.Count > 0)
            {
                steps.Add($"{words}{string.Join(", ", names)}.");
            }
        }

        return steps;
    }

    // Its containers are gone, so there's nothing left to manage; the compose files stay where the user keeps them.
    private void Forget(string project)
    {
        try
        {
            registry.Change(entries => [.. entries.Where(e => e.Project != project)]);
            store.ChangeReserved(new Dictionary<string, SecretPut?> { [SnapshotPrefix + project] = null });
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            // It stays listed as adopted with its containers gone, which is refused until it's released.
        }
    }

    // "db:service_healthy:false,init:service_completed_successfully": what's waited on, the started-only ones without.
    private static IReadOnlyList<(string Service, string Condition)> Dependencies(string? label) =>
        label is null || !LabelPolicy.IsDependsOn(label) || label.Length == 0
            ? []
            : [.. label.Split(',').Select(e => e.Split(':')).Select(p => (p[0], p[1]))];

    private static List<string> Steps(ContainerWrite write, IReadOnlyList<Target> targets)
    {
        var names = string.Join(", then ", targets.Select(t => t.Name));
        var steps = new List<string>
        {
            write switch
            {
                ContainerWrite.Start => $"Starts {names}.",
                ContainerWrite.Stop => $"Stops {names}. Containers and volumes stay.",
                _ => $"Restarts {names}. Each is unavailable for a moment.",
            },
        };
        if (write != ContainerWrite.Stop)
        {
            foreach (var target in targets)
            {
                steps.AddRange(target.Waits.Where(w => w.Condition != "service_started" && w.Ids.Count > 0).Select(w =>
                    $"{target.Name} waits for {w.Service} to {(w.Condition == "service_healthy" ? "be healthy" : "finish")} first."));
            }
        }

        return steps;
    }

    /// <summary>What differs between the adoption and now, in words; empty when nothing does.</summary>
    private static List<string> Changes(RegistryEntry adopted, RegistryEntry now)
    {
        var changes = new List<string>();
        var before = adopted.Files.ToDictionary(f => f.Path, f => f.Hash, StringComparer.Ordinal);
        var after = now.Files.ToDictionary(f => f.Path, f => f.Hash, StringComparer.Ordinal);
        foreach (var path in before.Keys.Union(after.Keys).Order(StringComparer.Ordinal))
        {
            // Watched-but-absent ("") and not listed mean the same: there's no such file.
            var (was, isNow) = (before.GetValueOrDefault(path, ""), after.GetValueOrDefault(path, ""));
            if (was != isNow)
            {
                changes.Add($"{path} {(was.Length == 0 ? "was added" : isNow.Length == 0 ? "was removed" : "changed")}");
            }
        }

        foreach (var service in adopted.Services.Select(s => s.Name).Union(now.Services.Select(s => s.Name)).Order(StringComparer.Ordinal))
        {
            var was = adopted.Services.FirstOrDefault(s => s.Name == service);
            var isNow = now.Services.FirstOrDefault(s => s.Name == service);
            if (was is null || isNow is null)
            {
                changes.Add($"service {service} {(was is null ? "was added" : "has no container")}");
            }
            else if (was.Repository != isNow.Repository)
            {
                changes.Add($"service {service} runs {isNow.Repository} now");
            }
            else if (!was.ContainerIds.SequenceEqual(isNow.ContainerIds, StringComparer.Ordinal))
            {
                changes.Add($"service {service}'s containers were recreated");
            }
        }

        if (!adopted.Folders.SequenceEqual(now.Folders, StringComparer.Ordinal) || !adopted.Volumes.SequenceEqual(now.Volumes, StringComparer.Ordinal))
        {
            changes.Add("the folders or volumes it mounts changed");
        }

        return changes;
    }

    private static List<ContainerInfo> ProjectContainers(InventorySnapshot inventory, string project) =>
        // One-off containers (compose run) aren't part of the project: starting one would rerun its command.
        [.. inventory.Containers
            .Where(c => c.Compose?.Project == project
                && !string.Equals(c.AllowedLabels.GetValueOrDefault("com.docker.compose.oneoff"), "true", StringComparison.OrdinalIgnoreCase))
            .OrderBy(c => c.Name, StringComparer.Ordinal)];

    private void Issue(string hash, Issued issued)
    {
        lock (_planGate)
        {
            var now = time.GetUtcNow();
            foreach (var old in _issued.Where(i => now >= i.Value.ExpiresAt).Select(i => i.Key).ToList())
            {
                _issued.Remove(old);
            }

            if (_issued.Count >= MaxIssued)
            {
                _issued.Remove(_issued.MinBy(i => i.Value.ExpiresAt).Key);
            }

            _issued[hash] = issued;
        }
    }

    private bool FirstLately(string key)
    {
        lock (_planGate)
        {
            var now = time.GetUtcNow();
            foreach (var old in _refusalAlerts.Where(a => now - a.Value >= AlertAgain).Select(a => a.Key).ToList())
            {
                _refusalAlerts.Remove(old);
            }

            return _refusalAlerts.Count < MaxIssued && _refusalAlerts.TryAdd(key, now);
        }
    }

    private void MarkNeedsALook(string project)
    {
        try
        {
            registry.Change(entries => [.. entries.Select(e => e.Project == project ? e with { Executor = StackExecutors.NeedsALook } : e)]);
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            // The write is refused either way.
        }
    }

    private void TryJournal(JournalLine line)
    {
        try
        {
            Journal.Append(line);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Nothing was changed by what this records.
        }
    }
}
