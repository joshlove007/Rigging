using System.Text;
using System.Text.Json;
using Rigging.Agent.Alerts;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary>
/// <c>stack.apply</c> and <c>stack.rollback</c> (docs/design-host-control.md A.1, A.6): recreate an adopted project's
/// services on another digest of the same image. The control plane names the project; the agent picks the digest (what
/// the compose file's tag points at, or the one it kept from before), renders the project with the bundled Compose,
/// checks the result, and gives Compose exactly that. Only services whose image changes are recreated, with those that
/// share their network. What needs what, and which services are steps that finish, comes from that checked result
/// (<see cref="ProjectModel"/>), never from what the old containers say. No named volume or network is made, and none is removed (a new image's own <c>VOLUME</c> gets an
/// unnamed one). Writes and the separate updates switch must both be on.
/// If what it started doesn't come up healthy, it goes back to the digests before. Once containers are being changed, a
/// read Docker doesn't answer in full says nothing about them: it's asked again, and with no answer in time they're left.
/// </summary>
internal sealed partial class StackOperations
{
    /// <summary>How long the new containers have to come up.</summary>
    public static readonly TimeSpan HealthWait = TimeSpan.FromMinutes(3);

    /// <summary>How long one with no health check has to stay up.</summary>
    public static readonly TimeSpan HealthSettle = TimeSpan.FromSeconds(60);

    /// <summary>How long getting the images may take. What comes after has its own limits, step by step.</summary>
    internal TimeSpan UpdateJobLimit { get; init; } = TimeSpan.FromMinutes(90);

    // The first Engine API that takes all of a container's networks when it's created; before it, each needs a connect call.
    private static readonly Version ManyNetworks = new(1, 44);

    /// <summary>The bundled Compose, and what updating asks Docker; without them and a registry, no updates.</summary>
    internal IComposeRunner? Compose { get; init; }

    internal IUpdateDocker? Docker { get; init; }

    internal RegistryChecker? Registries { get; init; }

    internal Func<string, RegistryLogin?>? RegistryLogins { get; init; }

    /// <summary>For the <c>io.rigging.host</c> label.</summary>
    internal string? HostId { get; init; }

    public bool CanUpdate => CanWrite && Compose is not null && Docker is not null && Registries is not null;

    /// <summary>The digests each service goes from and to, as the plan chose them.</summary>
    private sealed record Chosen(IReadOnlyDictionary<string, (string From, string To)> Digests, bool KeepOnFailure);

    /// <summary>One service to recreate: its image as the files name it, and the digests it goes from and to.</summary>
    private sealed record Swap(string Service, string Image, string From, string To, IReadOnlyList<ContainerInfo> Old);

    /// <param name="Starting">The services started once recreated.</param>
    private sealed record Update(
        string Op, string Directory, IReadOnlyList<string> Files, string Rendered, IReadOnlyList<Swap> Swaps, RegistryEntry Entry,
        ProjectModel Model, HashSet<string> Starting)
    {
        // The rendered config holds the project's settings, secrets among them.
        public override string ToString() => nameof(Update);
    }

    private sealed record Prepared(Update? Update, StackPlan? Plan, Chosen? Chosen, string? Code, string Message);

    /// <param name="Started">A new container was started, so the new version may have run.</param>
    /// <param name="Untouched">Every container is still there and as it was: there's nothing to go back from.</param>
    /// <param name="Starting">Nothing failed: a health check simply hasn't decided yet.</param>
    /// <param name="Unknown">Docker didn't say how things are, so nothing more is done to the containers.</param>
    private sealed record Failure(string Why, bool Started, bool Untouched = false, bool Starting = false, bool Unknown = false);

    public async Task<StackReply> UpdateAsync(string op, StackArgs args, CancellationToken ct)
    {
        var rollback = op switch
        {
            AgentOps.StackApply => false,
            AgentOps.StackRollback => true,
            _ => throw new ArgumentOutOfRangeException(nameof(op)),
        };
        var verb = rollback ? "roll back" : "update";
        var project = args.Project;
        StackReply Refuse(string code, string message, StackPlan? next = null) => Refusal(op, verb, args, code, message, next);

        if (!CanUpdate)
        {
            return Refuse(StackCodes.NotAllowed, "This agent can't update apps.");
        }

        var (gate, refused) = await GateAsync(op, verb, args, ct);
        if (gate is null)
        {
            return refused!;
        }

        if (!gate.State.UpdatesOn)
        {
            return Refuse(StackCodes.WritesOff, "Rigging doesn't update apps on this host. Turn updates on in Settings > Container managers.");
        }

        if (args.Service is not null && gate.Entry.Services.All(s => s.Name != args.Service))
        {
            return Refuse(StackCodes.NotAllowed, $"{project} has no service {args.Service}.");
        }

        var now = time.GetUtcNow();
        Issued? issued = null;
        if (args.Plan is not null)
        {
            lock (_planGate)
            {
                _issued.TryGetValue(args.Plan, out issued);
            }

            if (issued is not { Update: not null } || issued.Op != op || issued.Project != project || issued.Service != args.Service
                || now >= issued.ExpiresAt || issued.Update.KeepOnFailure != args.KeepOnFailure)
            {
                issued = null;
            }
        }

        // Approving uses the digests the admin was shown: a registry that moved on meanwhile changes nothing here.
        var prepared = await PrepareAsync(op, args, gate, issued?.Update, ct);
        if (prepared.Update is not { } update || prepared.Plan is not { } plan)
        {
            return prepared.Code is { } code ? Refuse(code, prepared.Message) : new(true, prepared.Message);
        }

        void IssueThis() => Issue(plan.Hash, new(op, project, args.Service, now + PlanLifetime, prepared.Chosen));
        if (args.Plan is null)
        {
            IssueThis();
            return new(true, "Here's the plan.", Plan: plan);
        }

        if (issued is null)
        {
            IssueThis();
            return Refuse(StackCodes.Expired, "That plan has expired. Look at the new one.", plan);
        }

        if (args.Plan != plan.Hash)
        {
            IssueThis();
            return Refuse(StackCodes.BasisMoved, $"{project} changed since the plan was made. Look at the new plan.", plan);
        }

        if (plan.NeedsAnyway && !args.Anyway)
        {
            return new(false, $"Updating {project} would lose files its containers keep outside their volumes. Approve it with \"Update anyway\" if that's fine.",
                StackCodes.NotAllowed, plan);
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
            // A recreate and a start for each container.
            var writes = 2 * update.Swaps.Sum(s => s.Old.Count);
            if (!Budget.TryTake(writes))
            {
                return Refuse(StackCodes.RateLimited,
                    $"Too many changes: this host allows {WriteBudget.Limit} in {WriteBudget.Window.TotalMinutes:0} minutes, and this takes {writes}. Try again later, or update one service at a time.");
            }

            var by = string.IsNullOrWhiteSpace(args.By) ? "" : $", asked by {ReadCommands.TerminalSafe(args.By)}";
            var job = Jobs!.Start($"{op} {project} {plan.Hash[..8]}", null, UpdateJobLimit,
                stop => RunUpdateAsync(plan, update, prepared.Chosen!, args, writes, by, stop));
            started = true;
            var result = await Jobs.WaitAsync(job.Id!, TimeSpan.FromSeconds(5), ct);
            return new(result.State != JobStates.Failed,
                result.Message ?? $"{(rollback ? "Rolling back" : "Updating")} {project}…", null, plan, job.Id);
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

    // Everything the plan is made from: nothing here changes anything, on the host or in the registry.
    private async Task<Prepared> PrepareAsync(string op, StackArgs args, Gate gate, Chosen? chosen, CancellationToken ct)
    {
        var (entry, state, inventory, containers, arcaneProjects) = gate;
        var project = args.Project;
        var rollback = op == AgentOps.StackRollback;
        var verb = rollback ? "roll back" : "update";
        Prepared No(string message, string code = StackCodes.NotAllowed) => new(null, null, null, code, message);
        Prepared Nothing(string message) => new(null, null, null, null, message);
        var cant = $"Rigging can't {verb} {project}: ";
        var moved = $"{project} changed since the plan was made. Ask for a new one.";

        var files = containers.Count == 0 ? [] : containers[0].Compose!.ConfigFiles;
        var directory = containers.Count == 0 ? null : containers[0].Compose!.WorkingDir;
        if (files.Count == 0 || directory is null || !containers.All(c => c.Compose!.WorkingDir == directory && c.Compose.ConfigFiles.SequenceEqual(files, StringComparer.Ordinal)))
        {
            return No(cant + "its containers weren't all made from the same compose files. Run docker compose up once, then accept the changes.");
        }

        var tracked = entry.Files.Where(f => f.Hash.Length > 0).Select(f => f.Path).ToHashSet(StringComparer.Ordinal);
        if (!files.All(tracked.Contains) || !Inside(directory.TrimEnd('/') + "/x", state.Folders))
        {
            return No(cant + "its compose files or project folder aren't the ones adopted. Accept the changes on its app page.");
        }

        var read = Consider(project, inventory, arcaneProjects, state);
        if (read.Entry is not { } asRead || read.Snapshot is not { } snapshot || Changes(entry, asRead).Count > 0)
        {
            return No(cant + "its files changed while they were read. Try again.", StackCodes.BasisMoved);
        }

        if (ReadsPastTheCopy(directory, files.Select(f => snapshot.Files[f])))
        {
            return No(cant + "an env_file is given by its full path (or climbs above the root). Give it relative to the project folder.");
        }

        var rendered = await RenderAsync(project, directory, files, snapshot.Files, ct);
        if (!rendered.Ok)
        {
            return No(cant + $"Docker Compose couldn't read its files. Run \"docker compose config\" in {directory} to see why.");
        }

        if (UpdateDocument.UnsetVariables(rendered.Errors) is { Count: > 0 } unset)
        {
            return No(cant + $"its compose files use {string.Join(", ", unset.Take(10))}, not set in .env, which would be left empty. Docker Compose may have taken them from your shell when you started it.");
        }

        var (services, problem) = UpdateDocument.Services(rendered.Output);
        if (services is null)
        {
            return No(cant + problem);
        }

        var model = new ProjectModel(services);
        var ofService = containers.GroupBy(c => c.Compose!.Service, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
        var known = entry.Services.ToDictionary(s => s.Name, StringComparer.Ordinal);
        var swaps = new Dictionary<string, Swap>(StringComparer.Ordinal);

        // The digests of the repository that the image a service runs is known by; empty when there are none.
        async Task<IReadOnlyList<string>> RunningAsync(string service, string repository)
        {
            var ids = new List<string?>();
            foreach (var container in ofService[service])
            {
                ids.Add(await Docker!.ContainerImageIdAsync(container.Id, ct));
            }

            return ids is [{ } id, ..] && ids.All(i => i == id) && await Docker!.ImageAsync(id, ct) is { } image
                ? [.. DigestsOf(image, repository)]
                : [];
        }

        // Why a service can't get a new image, or null with its image and the digests it runs.
        async Task<(string? Problem, string Image, IReadOnlyList<string> Running)> LookAsync(string service)
        {
            (string?, string, IReadOnlyList<string>) Cannot(string why) => (why, "", []);
            if (model.Find(service) is not { } file)
            {
                return Cannot($"the compose files don't have the service {service} any more.");
            }

            if (file.Image is not { Length: > 0 } image)
            {
                return Cannot($"{service} has no image, so it's built on this host.");
            }

            var repository = ProtectedImages.Repository(image);
            if (!known.TryGetValue(service, out var recorded) || recorded.Repository != repository)
            {
                return Cannot($"the compose files run {ReadCommands.TerminalSafe(repository)} for {service} now. Rigging only updates within the same image.");
            }

            if (ProtectedImages.IsProtected(image, state.Protected))
            {
                return Cannot($"{service} runs a protected image.");
            }

            if (ofService[service].Count != file.Replicas)
            {
                return Cannot($"the compose files ask for {file.Replicas} of {service}, and {ofService[service].Count} exist.");
            }

            // Starting again is decided per service: a stopped one beside a running one would be started too.
            if (ofService[service].Any(Runs) && !ofService[service].All(Runs))
            {
                return Cannot($"some of {service}'s containers are running and some aren't. Start or stop them all first.");
            }

            var running = await RunningAsync(service, repository);
            return running.Count == 0
                ? Cannot($"there's no registry digest for the image {service} runs (it was built here, never pulled, or its containers run different images).")
                : (null, image, running);
        }

        // The digest it stays on, or goes back from: the one recorded, when the image is still known by it.
        string Current(string service, IReadOnlyList<string> running) =>
            known[service].Digest is { } was && running.Contains(was, StringComparer.Ordinal) ? was : running[0];

        // One service is updated with every step on its image, whether or not it says it waits for one: a worker often
        // only waits for the database, and would run the new version against data the step hasn't changed yet.
        var asked = args.Service is null ? null : services
            .Where(s => model.IsStep(s.Name) && SameRepository(s.Image, model.Find(args.Service)?.Image))
            .Select(s => s.Name).Append(args.Service).ToHashSet(StringComparer.Ordinal);

        // A service that can't be updated is left as it is and said so; asked for by name, that's a refusal.
        var left = new List<string>();
        var cannot = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var service in entry.Services.Select(s => s.Name).Where(ofService.ContainsKey))
        {
            // Approving recreates what was shown, nothing more. Going back only takes what was updated.
            if (chosen is not null ? !chosen.Digests.ContainsKey(service)
                : (asked is not null && !asked.Contains(service)) || (rollback && known[service].PreviousDigest is null))
            {
                continue;
            }

            var (why, image, running) = await LookAsync(service);
            if (why is not null)
            {
                left.Add(why);
                cannot[service] = why;
                continue;
            }

            if (chosen is not null)
            {
                // What was shown is what's done, though the host may know the image by the new digest already: a
                // pull of it can add that name to the very image that's running.
                var (from, to) = chosen.Digests[service];
                if (running.Contains(from, StringComparer.Ordinal))
                {
                    swaps[service] = new Swap(service, image, from, to, ofService[service]);
                }

                continue;
            }

            string? target;
            if (rollback)
            {
                target = known[service].PreviousDigest;
            }
            else if (ImageDigests.FromReference(image) is { } pinned)
            {
                target = pinned;
            }
            else
            {
                var answer = await Registries!.LookAsync(new ImageInfo(image, Current(service, running)), ct);
                if (answer.State is not (ImageUpdateStates.Current or ImageUpdateStates.Available) || answer.Remote is null)
                {
                    left.Add($"{service}: {answer.Message}");
                    cannot[service] = $"{service}: {answer.Message}";
                    continue;
                }

                target = answer.Remote;
            }

            // One image can be known by two digests. Going between them would run the very same thing.
            if (rollback && target != Current(service, running) && running.Contains(target!, StringComparer.Ordinal))
            {
                var same = $"{service}: the version before is the same image as the one it runs, so there's nothing to go back to.";
                left.Add(same);
                cannot[service] = same;
                continue;
            }

            if (DockerUpdateClient.IsDigest(target) && !running.Contains(target, StringComparer.Ordinal))
            {
                swaps[service] = new Swap(service, image, Current(service, running), target!, ofService[service]);
            }
        }

        // Steps only come along for the service asked for: with no change to it there's nothing to run them for.
        if (args.Service is { } only && !swaps.ContainsKey(only))
        {
            if (cannot.TryGetValue(only, out var why))
            {
                return No(cant + why);
            }

            if (chosen is null)
            {
                return Nothing(rollback ? $"Rigging has no earlier version of {only} to go back to." : $"{only} is up to date: there's nothing to update.");
            }

            return No(moved, StackCodes.BasisMoved);
        }

        if (swaps.Count == 0)
        {
            if (chosen is not null)
            {
                return No(moved, StackCodes.BasisMoved);
            }

            var what = args.Service ?? project;
            return left.Count > 0 ? No(cant + string.Join(" ", left.Distinct()))
                : Nothing(rollback ? $"Rigging has no earlier version of {what} to go back to." : $"{what} is up to date: there's nothing to update.");
        }

        // What joins a recreated container's network or IPC loses it unless it's recreated too.
        for (var more = true; more;)
        {
            more = false;
            var old = swaps.Values.SelectMany(s => s.Old).ToList();
            var joiners = services.Where(s => ofService.ContainsKey(s.Name) && s.Joins.Any(swaps.ContainsKey)).Select(s => s.Name).ToList();
            foreach (var c in inventory.Containers.Where(c => old.All(o => o.Id != c.Id)))
            {
                var joins = new[] { c.Risk.NetworkContainer, c.Risk.IpcContainer }.OfType<string>();
                if (!joins.Any(j => old.Any(o => o.Id == j || o.Name.TrimStart('/') == j || (j.Length >= 12 && o.Id.StartsWith(j, StringComparison.Ordinal)))))
                {
                    continue;
                }

                if (containers.All(m => m.Id != c.Id))
                {
                    return No(cant + $"{c.Name.TrimStart('/')} uses the network or IPC of a container it would recreate, and would lose it.");
                }

                joiners.Add(c.Compose!.Service);
            }

            foreach (var service in joiners.Distinct(StringComparer.Ordinal).Where(s => !swaps.ContainsKey(s)))
            {
                var (why, image, running) = await LookAsync(service);
                if (why is not null)
                {
                    return No(cant + why);
                }

                var stays = Current(service, running);
                swaps[service] = new Swap(service, image, stays, stays, ofService[service]);
                more = true;
            }
        }

        if (chosen is not null && !swaps.Keys.Order(StringComparer.Ordinal).SequenceEqual(chosen.Digests.Keys.Order(StringComparer.Ordinal), StringComparer.Ordinal))
        {
            return No(moved, StackCodes.BasisMoved);
        }

        var ordered = swaps.Values.OrderBy(s => s.Service, StringComparer.Ordinal).ToList();
        var update = new Update(op, directory, files, rendered.Output, ordered, entry, model, []);
        var config = Config(update, project, toNew: true, plan: null, Names(inventory));
        if (config.Json is null)
        {
            return No(cant + string.Join(" ", config.Problems) + " Update it with Docker Compose yourself.");
        }

        if (config.Networks.Any(n => n.Value.Count > 1) && !(await Docker!.ApiVersionAsync(ct) >= ManyNetworks))
        {
            return No(cant + "a service on more than one network needs Docker 25 or newer. Update it with Docker Compose yourself.");
        }

        var notes = new List<string>();
        foreach (var swap in ordered)
        {
            foreach (var c in swap.Old)
            {
                var name = c.Name.TrimStart('/');
                foreach (var m in c.Mounts.Where(m => m.Kind is MountKind.Bind or MountKind.Volume))
                {
                    var at = m.Destination.Length > 1 ? m.Destination.TrimEnd('/') : m.Destination;
                    var next = config.Mounts[swap.Service].FirstOrDefault(n => n.Target == at);
                    var unnamed = m.Kind == MountKind.Volume && m.VolumeName is { Length: 64 } v && v.All(char.IsAsciiHexDigitLower);
                    var kept = m.Kind == MountKind.Bind
                        ? next?.Folder is { } folder && folder == (m.Source ?? "").TrimEnd('/')
                        : unnamed ? next is null or { Folder: null, Volume: null }
                        : next?.Volume == m.VolumeName;
                    if (!kept)
                    {
                        // The new container would start without what this one has there.
                        return No(cant + $"the compose files no longer mount what {name} has at {ReadCommands.TerminalSafe(m.Destination)}. Update it with Docker Compose yourself.");
                    }

                    if (!unnamed && next!.ReadOnly != m.ReadOnly)
                    {
                        return No(cant + $"the compose files change whether {name} may write to {ReadCommands.TerminalSafe(m.Destination)}. Update it with Docker Compose yourself.");
                    }

                    if (unnamed)
                    {
                        notes.Add($"{name} keeps {ReadCommands.TerminalSafe(m.Destination)} in an unnamed volume, {m.VolumeName}. Note the name: if the new version no longer asks for it, the volume stays but isn't attached.");
                    }
                }

                var joined = config.Networks[swap.Service];
                if (c.Risk.NetworkContainer is null && joined.Count > 0)
                {
                    notes.AddRange(c.Networks.Where(n => !joined.Contains(n.Name, StringComparer.Ordinal))
                        .Select(n => $"{name} is on the network {ReadCommands.TerminalSafe(n.Name)}, which its compose files don't list: the new container won't be."));
                }
            }
        }

        var recreated = swaps.Keys.ToHashSet(StringComparer.Ordinal);
        var wasRunning = ordered.Where(s => s.Old.Any(Runs)).Select(s => s.Service).ToHashSet(StringComparer.Ordinal);
        var up = containers.Where(Runs).Select(c => c.Compose!.Service).ToHashSet(StringComparer.Ordinal);
        var starting = model.ToStart(up, recreated);
        if (Unready(model, containers, starting, recreated) is { } unready)
        {
            return No(cant + unready);
        }

        // Starting a new version without a step that has to run before it could leave its data half changed. That's every
        // step on its image, for the whole app as for one service: a worker needn't say it waits for any. One that changes
        // has to run too, and may have nothing running to wait for it.
        bool Missing(string step) => cannot.ContainsKey(step) || !ofService.ContainsKey(step)
            || (swaps.TryGetValue(step, out var moved) && moved.From != moved.To && !starting.Contains(step));
        foreach (var swap in ordered.Where(s => s.From != s.To && starting.Contains(s.Service)))
        {
            if (services.Select(s => s.Name).FirstOrDefault(step => model.IsStep(step) && !model.IsOptional(step)
                && SameRepository(model.Find(step)?.Image, swap.Image) && Missing(step)) is { } step)
            {
                var reason = cannot.GetValueOrDefault(step) ?? (ofService.ContainsKey(step)
                    ? "Nothing running waits for it, so it wouldn't run. Start what does first."
                    : "It has no container: run docker compose up once, then accept the changes.");
                return No(cant + $"{step} is a step on the same image as {swap.Service}, and can't be updated with it. {reason}");
            }
        }

        // Nor may a step run one version while something on its image ends up on another: they work on the same data. One
        // that moves is judged by where it goes; one that doesn't by what it runs, whatever the reason (not asked for, no
        // earlier version, can't be updated, or only recreated along with something else). The files needn't say it waits.
        foreach (var step in ordered.Where(s => s.From != s.To && starting.Contains(s.Service) && model.IsStep(s.Service)))
        {
            var repository = ProtectedImages.Repository(step.Image);
            foreach (var other in up.Order(StringComparer.Ordinal))
            {
                var moves = swaps.TryGetValue(other, out var swap) && swap.From != swap.To;
                var shares = (model.Find(other)?.Image is { } image && ProtectedImages.Repository(image) == repository)
                    || (known.TryGetValue(other, out var recorded) && recorded.Repository == repository);
                if (!shares || (moves ? swap!.To == step.To : (await RunningAsync(other, repository)).Contains(step.To, StringComparer.Ordinal)))
                {
                    continue;
                }

                if (moves)
                {
                    return No(cant + $"{step.Service} and {other} run the same image and would end up on different versions of it. Update them with Docker Compose yourself.");
                }

                var why = cannot.GetValueOrDefault(other)
                    ?? (args.Service is null ? $"Stop {other} first, or use Docker Compose yourself." : "Do the whole app instead.");
                return No(cant + $"{step.Service} would run {(rollback ? "the version before" : "the new version")} while {other}, on the same image, keeps running the one it has. {why}");
            }
        }

        foreach (var service in starting.Order(StringComparer.Ordinal))
        {
            notes.AddRange(model.Needs(service)
                .Where(n => !n.Required && n.Condition != Dependency.Started && !recreated.Contains(n.Service)
                    && containers.Any(d => d.Compose!.Service == n.Service && !Holds(d, n.Condition)))
                .Select(n => $"{n.Service} {(n.Condition == Dependency.Healthy ? "isn't healthy" : "hasn't finished well")}. {service} says it can do without it, so it's started anyway."));
        }

        notes.AddRange(ordered.SelectMany(s => s.Old).Where(c => Runs(c) && c.Health == HealthState.Starting)
            .Select(c => $"{c.Name.TrimStart('/')} is still starting. If it's changing its data, recreating it now cuts that off."));

        var lost = new List<string>();
        foreach (var c in ordered.SelectMany(s => s.Old))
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
                lost.Add($"Couldn't check what {name} keeps outside its volumes. Anything there is deleted with the old container.");
            }
            else if (layer.Changed > 0)
            {
                lost.Add($"{name} keeps files outside its volumes, which are deleted with the old container, such as {string.Join(", ", layer.Sample)}.");
            }
        }

        var steps = new List<string>();
        foreach (var swap in ordered)
        {
            var image = ReadCommands.TerminalSafe(swap.Image.Split('@')[0]);
            steps.Add(swap.From == swap.To
                ? $"Recreates {swap.Service} on the same image, because it shares a network or memory with what changes."
                : rollback
                    ? $"Takes {swap.Service} back from {ShortDigest(swap.From)} to {ShortDigest(swap.To)} of {image}."
                    : $"Updates {swap.Service} from {ShortDigest(swap.From)} to {ShortDigest(swap.To)} of {image}.");
        }

        var all = ordered.SelectMany(s => s.Old).ToList();
        var again = all.Where(Runs).Select(c => c.Name.TrimStart('/')).ToList();
        var first = all.Where(c => starting.Contains(c.Compose!.Service) && !wasRunning.Contains(c.Compose.Service)).Select(c => c.Name.TrimStart('/')).ToList();
        var nothing = again.Count == 0 && first.Count == 0;
        steps.Add($"Recreates {string.Join(", ", all.Select(c => c.Name.TrimStart('/')))} from the compose files as they are now: anything you changed in them since the containers were made takes effect too. Volumes stay.");
        if (first.Count > 0)
        {
            steps.Add($"Runs {string.Join(", ", first)} again first, and waits for it to finish: what starts afterwards asks for that.");
        }

        if (again.Count > 0)
        {
            steps.Add($"Starts {string.Join(", ", again)} again. They're unavailable for a while.");
        }
        else if (nothing)
        {
            steps.Add("Nothing is started, as none of them is running.");
        }

        if (!nothing)
        {
            steps.Add(args.KeepOnFailure
                ? "If they don't come up healthy, they're left as they are for you to look at: you said the new version changes its data."
                : $"Watches them until each is healthy, or, with no health check, has stayed up for {HealthSettle.TotalSeconds:0} seconds. If one turns unhealthy, stops or keeps restarting before then, or isn't up after {HealthWait.TotalMinutes:0} minutes, they go back to the version before. One whose health check is still starting by then is left running: it may be changing its data. They're also left as they are if Docker doesn't say how they are.");
        }

        // Compose would restart these too. Left alone, as only what's recreated is touched.
        steps.AddRange(up.Where(s => !recreated.Contains(s)).Order(StringComparer.Ordinal).SelectMany(s => model.Needs(s)
            .Where(n => n.Restart && starting.Contains(n.Service))
            .Select(n => $"Doesn't restart {s}, which your compose files say to restart along with {n.Service}. Restart it yourself if it loses its connection.")));

        var tagged = ordered.Where(s => s.From != s.To && ImageDigests.FromReference(s.Image) is null).Select(s => ReadCommands.TerminalSafe(s.Image)).ToList();
        if (tagged.Count > 0)
        {
            steps.Add($"Your compose files still say {string.Join(", ", tagged)}. Run \"docker compose pull\" before \"docker compose up\" yourself, or it may put an older version back.");
        }

        steps.AddRange(left.Distinct().Select(why => $"Leaves the rest as it is: {why}"));
        steps.AddRange(lost);
        steps.AddRange(notes.Distinct());

        var canonical = JsonSerializer.Serialize(
            new
            {
                op,
                service = args.Service,
                args.KeepOnFailure,
                entry = entry with { AdoptedAt = DateTimeOffset.MinValue },
                swaps = ordered.Select(s => new { s.Service, s.From, s.To, containers = s.Old.Select(c => $"{c.Id} {Runs(c)}") }),
                starting = starting.Order(StringComparer.Ordinal),
                target = config.Json,
                lost = lost.Count > 0,
            }, Json);
        // Keyed, as the file hashes are: the config holds the project's secrets, and the hash leaves the host.
        var hash = registry.FileHash(Encoding.UTF8.GetBytes(canonical));
        var made = time.GetUtcNow();
        var plan = new StackPlan(op, project, hash, steps, made, made + PlanLifetime, NeedsAnyway: lost.Count > 0);
        return new(update with { Starting = starting }, plan,
            new Chosen(ordered.ToDictionary(s => s.Service, s => (s.From, s.To), StringComparer.Ordinal), args.KeepOnFailure), null, "");
    }

    // Compose renders a private copy of exactly the bytes that were hashed, never the folder: nothing swapped on the host
    // while it reads (a link to the agent's own files, say) can reach what's applied.
    private async Task<ComposeResult> RenderAsync(
        string project, string directory, IReadOnlyList<string> files, IReadOnlyDictionary<string, string> snapshot, CancellationToken ct)
    {
        var copy = Directory.CreateTempSubdirectory("rigging-render-");
        try
        {
            var root = copy.FullName.Replace('\\', '/').TrimEnd('/');
            foreach (var (path, text) in snapshot)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(root + path)!);
                await File.WriteAllTextAsync(root + path, text, new UTF8Encoding(false), ct);
            }

            var folder = root + directory.TrimEnd('/');
            Directory.CreateDirectory(folder);
            var result = await Compose!.RunAsync(
                ["--project-name", project, "--project-directory", folder, .. files.SelectMany(f => new[] { "-f", root + f }), "config", "--format", "json"],
                null, envFiles: true, ct);
            // Relative folders were resolved against the copy.
            return result with { Output = result.Output.Replace(root, "", StringComparison.Ordinal) };
        }
        finally
        {
            try
            {
                copy.Delete(recursive: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // Left in the container's own /tmp, which only the agent reads; it goes with the container.
            }
        }
    }

    // A full path, or one with more ".." than the folder is deep, is read from outside the copy.
    private static bool ReadsPastTheCopy(string directory, IEnumerable<string> composeFiles)
    {
        foreach (var env in composeFiles.SelectMany(text => ComposeFiles.Inspect(text.TrimStart('\uFEFF')).EnvFiles))
        {
            var depth = directory.Split('/', StringSplitOptions.RemoveEmptyEntries).Length;
            if (env.Path.StartsWith('/') || env.Path.Split('/').Any(part => (depth += part switch { ".." => -1, "" or "." => 0, _ => 1 }) < 0))
            {
                return true;
            }
        }

        return false;
    }

    private UpdateTarget Config(Update update, string project, bool toNew, string? plan, IReadOnlySet<string> networks)
    {
        var labels = new Dictionary<string, string>
        {
            ["io.rigging.managed"] = "true",
            ["io.rigging.project"] = project,
            ["io.rigging.files"] = string.Join(',', update.Files),
        };
        if (HostId is not null)
        {
            labels["io.rigging.host"] = HostId;
        }

        if (plan is not null)
        {
            labels["io.rigging.plan"] = "sha256:" + plan;
        }

        // The name and tag stay, so people can still read which version line it follows; the digest decides. A tag the
        // files leave out is written, and noted as the one to look for updates of; a digest the files pin is theirs.
        var follows = update.Swaps.Where(s => !s.Image.Contains('@', StringComparison.Ordinal))
            .ToDictionary(s => s.Service, s => s.Image.LastIndexOf(':') > s.Image.LastIndexOf('/') ? s.Image : s.Image + ":latest", StringComparer.Ordinal);
        var images = update.Swaps.ToDictionary(
            s => s.Service, s => $"{follows.GetValueOrDefault(s.Service) ?? s.Image.Split('@')[0]}@{(toNew ? s.To : s.From)}", StringComparer.Ordinal);
        return UpdateDocument.Build(update.Rendered, images, update.Entry.Folders, update.Entry.Volumes, networks, labels, follows);
    }

    private async Task<string> RunUpdateAsync(
        StackPlan plan, Update update, Chosen chosen, StackArgs args, int writes, string by, CancellationToken ct)
    {
        var (op, project, keepOnFailure) = (plan.Op, plan.Project, args.KeepOnFailure);
        var rollback = op == AgentOps.StackRollback;
        var taken = 0;
        var changed = false;
        var result = "failed";
        var journalled = false;
        var said = "";
        try
        {
            Record("start", [.. update.Swaps.SelectMany(s => s.Old).Select(c => c.Name.TrimStart('/'))],
                string.Join(" ", update.Swaps.Select(s => $"{s.Service} {s.From} {s.To}")));
            journalled = true;

            // Everything is on the host before anything is touched.
            var stopping = Jobs!.Stopping;
            var ids = await PullAsync(update, toNew: true, Record, project, ct);
            // The job's limit ends here. Containers get touched from now on, and being cut off part way would leave the app
            // stopped, the way back included: each step has a limit of its own, and only the agent stopping ends it early.
            ct = stopping;
            // A pull can take half an hour, so everything the plan was made from is looked at again.
            update = await StillAsync(plan, args, chosen, ct);
            var inventory = await operations.InventoryListAsync(ct);
            var networks = Names(inventory);
            var warnings = new List<string>();
            var failure = await RecreateAsync(Config(update, project, toNew: true, plan.Hash, networks), update, toNew: true, ids, Record, Sent, warnings, project, ct);
            if (failure is null)
            {
                result = "done";
                said = $"{(rollback ? "Rolled back" : "Updated")} {string.Join(", ", update.Swaps.Where(s => s.From != s.To).Select(s => s.Service))}"
                    + (update.Starting.Count == 0 ? ". Nothing was started, as nothing was running." : ".")
                    + string.Concat(warnings.Distinct().Select(w => " " + w));
                return said;
            }

            if (!changed || failure.Untouched)
            {
                throw new AgentRefusal(failure.Why + " Nothing was changed.");
            }

            // Going back would recreate containers nobody can see, one changing its data among them.
            if (failure.Unknown)
            {
                throw new AgentRefusal($"{failure.Why} The containers are left as they are, and some may be stopped. Look at the app on the host.");
            }

            if (failure.Started && (keepOnFailure || failure.Starting))
            {
                throw new AgentRefusal($"{failure.Why} The new containers are left as they are{(keepOnFailure ? ", as asked" : "")}. Rigging can take it back from the app's page; back up first if the new version changed its data.");
            }

            // Back to the digests before. The old images are still here: Rigging removes none.
            Record("rollback", [.. update.Swaps.Select(s => s.Service)], null);
            Failure? back;
            try
            {
                var old = await PullAsync(update, toNew: false, Record, project, ct);
                back = await RecreateAsync(Config(update, project, toNew: false, plan.Hash, networks), update, toNew: false, old, Record, SentBack, [], project, ct);
            }
            catch (Exception e) when (Unanswered(e))
            {
                back = new("Docker didn't answer.", false, Unknown: true);
            }

            result = back is null or { Starting: true } ? "rolled back" : "failed";
            throw new AgentRefusal(back switch
            {
                // One still at work says what that is: the app itself may not have been started yet.
                null => $"{failure.Why} Rigging went back to the version before, which is up again.",
                { Starting: true } => $"{failure.Why} Rigging went back to the version before. {back.Why}",
                { Unknown: true } => $"{failure.Why} Rigging couldn't finish going back to the version before. {back.Why} The containers are left as they are, and some may be stopped. Look at the app on the host.",
                _ => $"{failure.Why} Going back to the version before didn't work either: {back.Why} Look at the app on the host.",
            });
        }
        catch (AgentRefusal e)
        {
            said = e.Message;
            throw;
        }
        catch (OperationCanceledException)
        {
            // For the alert; the job says its own.
            said = changed ? "The agent stopped before it finished. Look at the app on the host."
                : "Getting the images took too long, or the agent stopped, so nothing was changed.";
            throw;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or HttpRequestException or TimeoutException or InvalidDataException or JsonException)
        {
            said = changed ? "The agent couldn't finish. Look at the app on the host." : "The agent couldn't finish, so nothing was changed.";
            throw new AgentRefusal(said, e);
        }
        finally
        {
            Budget.Return(Math.Max(0, writes - taken));
            if (journalled)
            {
                TryJournal(new(time.GetUtcNow(), "end", plan.Hash, op, project, Result: result));
                var to = string.Join(", ", update.Swaps.Where(s => s.From != s.To).Select(s => $"{s.Service} to {ShortDigest(s.To)}"));
                var tried = $"Rigging tried to {(rollback ? "roll back" : "update")} {project} on this host ({to})";
                alerts.Send(result switch
                {
                    "done" => new AgentAlert(rollback ? "project rolled back" : "project updated",
                        $"Rigging {(rollback ? "rolled back" : "updated")} {project} on this host ({to}), plan {plan.Hash[..8]}{by}.", Urgent: false),
                    "rolled back" => new AgentAlert("update undone", $"{tried}, plan {plan.Hash[..8]}{by}. {said}"),
                    _ => new AgentAlert(rollback ? "roll back failed" : "update failed", $"{tried} and failed, plan {plan.Hash[..8]}{by}. {said}"),
                });
            }

            lock (_planGate)
            {
                _busy.Remove(project);
            }
        }

        // Before anything changed, a journal that can't be written stops the update. After, stopping would leave the app down.
        void Record(string kind, IReadOnlyList<string> names, string? outcome)
        {
            var line = new JournalLine(time.GetUtcNow(), kind, plan.Hash, op, project, names, outcome);
            if (changed)
            {
                TryJournal(line);
            }
            else
            {
                Journal.Append(line);
            }
        }

        void Sent()
        {
            changed = true;
            taken++;
            Budget.Sent();
        }

        // Going back isn't refused by the rate limit, but counts against it.
        void SentBack() => Budget.SentUntaken();
    }

    // Prepares again, with the digests chosen, and goes on only if it's the very plan that was approved: the gate,
    // the containers and what runs, their mounts, the config and the health of what they depend on.
    private async Task<Update> StillAsync(StackPlan plan, StackArgs args, Chosen chosen, CancellationToken ct)
    {
        var verb = plan.Op == AgentOps.StackRollback ? "roll back" : "update";
        // Without the hash, a refusal here isn't journalled or alerted by itself: the failed job is.
        var (gate, refused) = await GateAsync(plan.Op, verb, args with { Plan = null }, ct);
        if (gate is null)
        {
            throw new AgentRefusal($"{refused!.Message} Nothing was changed.");
        }

        var now = await PrepareAsync(plan.Op, args, gate, chosen, ct);
        if (now.Update is { } update && now.Plan?.Hash == plan.Hash)
        {
            return update;
        }

        var why = now.Update is null ? now.Message : $"{plan.Project} changed while its images were pulled.";
        throw new AgentRefusal($"{why} Nothing was changed.");
    }

    /// <summary>Pulls what isn't here and gives each service's expected image id.</summary>
    private async Task<IReadOnlyDictionary<string, string>> PullAsync(
        Update update, bool toNew, Action<string, IReadOnlyList<string>, string?> record, string project, CancellationToken ct)
    {
        var ids = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var swap in update.Swaps)
        {
            var digest = toNew ? swap.To : swap.From;
            var repository = ProtectedImages.Repository(swap.Image);
            var reference = repository + "@" + digest;
            var image = await AskAsync(() => Docker!.ImageAsync(reference, ct), ct);
            if (image is null)
            {
                StopIfUpdateWithdrawn(project);
                record("pull-start", [swap.Service], reference);
                var login = RegistryImage.Parse(swap.Image.Split('@')[0]) is { } parts ? RegistryLogins?.Invoke(parts.Host) : null;
                var answer = await Docker!.PullAsync(repository, digest, login, ct);
                var detail = answer.Detail is { } words ? " " + ReadCommands.TerminalSafe(words[..Math.Min(words.Length, 200)]) : "";
                record("pull-end", [swap.Service], answer.Outcome + detail);
                if (answer.Outcome != WriteOutcome.Done)
                {
                    throw new AgentRefusal(answer.Outcome == WriteOutcome.Blocked
                        ? $"The Docker socket proxy on this host doesn't let Rigging pull images (see Settings > Container managers), so {swap.Service} wasn't pulled."
                        : $"Docker couldn't pull the image for {swap.Service}; the agent's journal has what it said.");
                }

                image = await AskAsync(() => Docker!.ImageAsync(reference, ct), ct);
            }

            // The digest must be one this repository's image is known by: not just an image that happens to answer.
            if (image is null || !DigestsOf(image, repository).Contains(digest, StringComparer.Ordinal))
            {
                throw new AgentRefusal($"The image Docker has for {swap.Service} isn't the one asked for.");
            }

            ids[swap.Service] = image.Id;
        }

        return ids;
    }

    // Creates the containers from what was checked, makes sure they're on the expected images, records them, starts what
    // was running and watches it. Null when all of that worked.
    private async Task<Failure?> RecreateAsync(
        UpdateTarget target, Update update, bool toNew, IReadOnlyDictionary<string, string> imageIds,
        Action<string, IReadOnlyList<string>, string?> record, Action sent, List<string> warnings, string project,
        CancellationToken ct)
    {
        var startedAny = false;
        try
        {
            if (target.Json is null)
            {
                return new("Rigging couldn't write the config for Compose.", false);
            }

            StopIfUpdateWithdrawn(project);
            var was = ProjectContainers(await AskAsync(() => operations.InventoryListAsync(ct), ct), project)
                .ToDictionary(c => c.Id, Runs, StringComparer.Ordinal);
            var services = update.Swaps.Select(s => s.Service).ToList();
            foreach (var c in update.Swaps.SelectMany(s => s.Old))
            {
                record("step-start", [c.Name.TrimStart('/')], "recreate");
                sent();
            }

            var made = await Compose!.RunAsync(
                ["--project-name", project, "--project-directory", update.Directory, "-f", "-", "up",
                    "--no-start", "--no-deps", "--pull", "never", "--no-build", "--force-recreate", "--", .. services],
                target.Json, envFiles: false, ct);
            record("step-end", services, made.Ok ? "Done" : "Failed");
            // After a failed run only which containers there are and run matters; going on needs each one read in full.
            var containers = ProjectContainers(await AskAsync(() => operations.InventoryListAsync(ct), ct,
                listed => !made.Ok || ProjectContainers(listed, project).All(c => c.Inspected)), project);
            if (!made.Ok)
            {
                var same = containers.Count == was.Count && containers.All(c => was.TryGetValue(c.Id, out var ran) && ran == Runs(c));
                return new("Docker Compose couldn't recreate the containers (the socket proxy may not allow it: see Settings > Container managers).", false, same);
            }

            var fresh = containers.Where(c => !was.ContainsKey(c.Id) && services.Contains(c.Compose!.Service)).ToList();
            foreach (var swap in update.Swaps)
            {
                var mine = fresh.Where(c => c.Compose!.Service == swap.Service).ToList();
                if (mine.Count != swap.Old.Count)
                {
                    return new($"Compose made {mine.Count} containers for {swap.Service} instead of {swap.Old.Count}.", false);
                }

                foreach (var c in mine)
                {
                    // Never started unless it's on the image the plan named.
                    if (await AskAsync(() => Docker!.ContainerImageIdAsync(c.Id, ct), ct) != imageIds[swap.Service])
                    {
                        return new($"The new container for {swap.Service} isn't on the image asked for.", false);
                    }
                }
            }

            try
            {
                Remember(project, update, toNew, containers);
            }
            catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
            {
                // The app still gets started; it then shows as changed, to be accepted.
                record("not-recorded", services, null);
            }

            // What was running, and the steps those wait for, each after what it needs.
            var model = update.Model;
            var starting = model.InOrder(update.Starting).SelectMany(s => fresh.Where(c => c.Compose!.Service == s)).ToList();
            var live = containers.Where(Runs).Concat(starting).Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
            var watched = new List<(Target Target, bool Step, bool Optional)>();
            foreach (var c in starting)
            {
                StopIfUpdateWithdrawn(project);
                var service = c.Compose!.Service;
                // Only what's running or about to be is waited for: a dependency left stopped stays so. Going back, nor is
                // one that wasn't recreated: the version before ran beside it as it is, and mustn't be left stopped for it.
                // A step further back that runs now is waited for too: what's in between may be up already, and hold nothing.
                var further = model.StepsBefore(service)
                    .Where(s => update.Starting.Contains(s) && !model.Needs(service).Any(n => n.Service == s && n.Condition == Dependency.Completed))
                    .Select(s => new Dependency(s, Dependency.Completed, Required: !model.IsOptional(s)));
                var waits = model.Needs(service).Concat(further)
                    .Where(n => toNew || services.Contains(n.Service))
                    // A step it can't do without has to have ended well, whether it runs now or ran before.
                    .Where(n => (n.Condition == Dependency.Completed && n.Required)
                        || containers.Where(o => o.Compose!.Service == n.Service).All(o => live.Contains(o.Id)))
                    .Select(n => new Wait(n.Service, n.Condition, [.. containers.Where(o => o.Compose!.Service == n.Service).Select(o => o.Id)], n.Required));
                var next = new Target(ContainerWrite.Start, c.Id, c.Name.TrimStart('/'), [.. waits]);
                if (await DependenciesAsync(next, startedAny, warnings, ct) is { } held)
                {
                    // A wait that ran out on something still working says nothing about what's started already: one of
                    // those that failed meanwhile still goes back.
                    return held.Starting && await HealthAsync(watched, warnings, ct) is { Starting: false } broken ? broken : held;
                }

                StopIfUpdateWithdrawn(project);
                record("step-start", [next.Name], "start");
                sent();
                var ranBefore = startedAny;
                startedAny = true;
                var answer = await Writes!.WriteAsync(ContainerWrite.Start, next.Id, ct);
                record("step-end", [next.Name], answer.Outcome.ToString());
                if (answer.Outcome is not (WriteOutcome.Done or WriteOutcome.Already))
                {
                    // Refused outright, so this one never ran. Any other failure may have started it.
                    var refused = answer.Outcome is WriteOutcome.Blocked or WriteOutcome.Gone;
                    if (refused && model.IsOptional(service))
                    {
                        warnings.Add($"{next.Name} couldn't be started; the compose files say the rest can do without it.");
                        startedAny = ranBefore;
                        live.Remove(next.Id);
                        continue;
                    }

                    return new($"Docker couldn't start {next.Name}.", ranBefore || !refused);
                }

                watched.Add((next, model.IsStep(service), model.IsOptional(service)));
            }

            return await HealthAsync(watched, warnings, ct);
        }
        catch (Exception e) when (Unanswered(e))
        {
            return new("Docker didn't say how the containers are.", startedAny, Unknown: true);
        }
    }

    // The new containers, and what each recreated service now runs and ran before.
    private void Remember(string project, Update update, bool toNew, IReadOnlyList<ContainerInfo> containers)
    {
        var swaps = update.Swaps.ToDictionary(s => s.Service, StringComparer.Ordinal);
        var rollback = update.Op == AgentOps.StackRollback;
        // The entry as the plan found it: going back after a failure puts this back, not what the first try wrote.
        var before = update.Entry.Services.ToDictionary(s => s.Name, s => s.PreviousDigest, StringComparer.Ordinal);
        var volumes = containers.SelectMany(c => c.Mounts).Where(m => m.Kind == MountKind.Volume && m.VolumeName is not null)
            .Select(m => m.VolumeName!).ToHashSet(StringComparer.Ordinal);
        registry.Change(entries => [.. entries.Select(e => e.Project != project ? e : e with
        {
            // A named volume is never added here: only one Docker named itself, for a folder the new image asks for.
            Volumes = [.. volumes.Where(v => e.Volumes.Contains(v, StringComparer.Ordinal) || (v.Length == 64 && v.All(char.IsAsciiHexDigitLower)))
                .Order(StringComparer.Ordinal)],
            Services = [.. e.Services.Select(s => !swaps.TryGetValue(s.Name, out var swap) ? s : s with
            {
                ContainerIds = [.. containers.Where(c => c.Compose!.Service == s.Name).Select(c => c.Id).Order(StringComparer.Ordinal)],
                Digest = toNew ? swap.To : swap.From,
                // An update that was undone leaves the earlier version as it was, unless that's the one that just failed.
                PreviousDigest = swap.From == swap.To ? s.PreviousDigest
                    : toNew ? swap.From
                    : rollback || before.GetValueOrDefault(s.Name) != swap.To ? before.GetValueOrDefault(s.Name) : null,
            })],
        })]);
    }

    // Why these can't be recreated now: a dependency that stays as it is and isn't well, or isn't there, would leave
    // what's recreated stopped or started without it, whichever way it then went.
    private static string? Unready(ProjectModel model, IReadOnlyList<ContainerInfo> containers, HashSet<string> starting, HashSet<string> recreated)
    {
        var ofService = containers.ToLookup(c => c.Compose!.Service, StringComparer.Ordinal);
        foreach (var service in starting.Order(StringComparer.Ordinal))
        {
            foreach (var need in model.Needs(service)
                .Where(n => n.Required && !recreated.Contains(n.Service) && n.Condition != Dependency.Started))
            {
                var needed = ofService[need.Service];
                if (!needed.Any())
                {
                    return $"{service} waits for {need.Service}, which has no container. Run docker compose up once, then accept the changes.";
                }

                if (needed.FirstOrDefault(d => !Holds(d, need.Condition)) is { } wanting)
                {
                    return need.Condition == Dependency.Healthy
                        ? $"{need.Service} isn't healthy, so {service} couldn't start again. See to {need.Service} first."
                        : Runs(wanting)
                            ? $"{need.Service} is still running, and {service} waits for it to finish. Let it finish first."
                            : $"{need.Service} didn't finish well, and {service} waits for it to. Run docker compose up once, then accept the changes.";
                }
            }
        }

        // A step does its work once: run without something it needs, it would only fail.
        foreach (var service in starting.Where(model.IsStep).Order(StringComparer.Ordinal))
        {
            if (model.Needs(service).FirstOrDefault(n => n.Required && n.Condition != Dependency.Completed
                && !starting.Contains(n.Service) && !ofService[n.Service].Any(Runs)) is { } stopped)
            {
                return $"{service} has to run again and needs {stopped.Service}, which isn't running. Start {stopped.Service} first.";
            }
        }

        // Recreating a step while it works would cut it off half way.
        return containers.FirstOrDefault(c => recreated.Contains(c.Compose!.Service) && model.IsStep(c.Compose.Service) && Runs(c)) is { } busy
            ? $"{busy.Compose!.Service} is still running. Let it finish, or stop it, first."
            : null;
    }

    // Whether a dependency that stays as it is meets the condition. A stopped one that only has to be healthy is left
    // stopped, as it was; a step has to have ended well.
    private static bool Holds(ContainerInfo dependency, string condition) => condition == Dependency.Completed
        ? dependency is { State: ContainerState.Exited, ExitCode: 0 }
        : !Runs(dependency) || dependency is { State: ContainerState.Running, Health: HealthState.Healthy or HealthState.None };

    // Compose's conditions, waited for before a start. One still at work when the wait runs out hasn't failed, and going
    // back from it could cut a data migration off half way.
    private async Task<Failure?> DependenciesAsync(Target target, bool started, List<string> warnings, CancellationToken ct)
    {
        foreach (var (service, condition, ids, required) in target.Waits.Where(w => w.Condition != "service_started"))
        {
            var healthy = condition == "service_healthy";
            var until = time.GetUtcNow() + DependencyWait;
            // Nothing to look at is not the same as having ended well.
            if (ids.Count == 0)
            {
                if (required)
                {
                    return new($"{service} has no container, so {target.Name} wasn't started.", started);
                }

                warnings.Add($"{service} has no container; {target.Name} was started without it, as the compose files allow.");
            }

            foreach (var id in ids)
            {
                // The restart count, and since when it has stood there.
                var last = (Restarts: 0, At: time.GetUtcNow());
                while (true)
                {
                    var (known, needed) = await LookAtAsync(id, ct);
                    if (!known)
                    {
                        // Not even an optional one is passed over: it may be at work, and so may what's beside it.
                        if (time.GetUtcNow() >= until)
                        {
                            return new($"Docker didn't say how {service} is, so {target.Name} wasn't started.", started, Unknown: true);
                        }

                        await Task.Delay(DependencyPoll, ct);
                        continue;
                    }

                    var restarts = needed?.Runtime?.RestartCount ?? 0;
                    if (restarts != last.Restarts)
                    {
                        last = (restarts, time.GetUtcNow());
                    }

                    if (healthy
                        ? needed is { State: ContainerState.Running, Health: HealthState.Healthy or HealthState.None }
                        : needed is { State: ContainerState.Exited, ExitCode: 0 })
                    {
                        break;
                    }

                    var failed = needed is null || (healthy
                        ? needed.Health == HealthState.Unhealthy
                        : needed is { State: ContainerState.Exited or ContainerState.Dead } && needed.ExitCode != 0);
                    // "required: false": Compose says so and carries on.
                    if (!required && (failed || time.GetUtcNow() >= until))
                    {
                        warnings.Add($"{service} {(failed ? "failed" : healthy ? "didn't become healthy" : "didn't finish")}; {target.Name} was started without it, as the compose files allow.");
                        break;
                    }

                    if (failed)
                    {
                        return new($"{service} failed, so {target.Name} wasn't started.", started);
                    }

                    if (time.GetUtcNow() >= until)
                    {
                        // Still at it: running, and not restarting again and again. A restart long ago is no crash loop.
                        var working = needed is { State: ContainerState.Running }
                            && (restarts == 0 || time.GetUtcNow() - last.At >= HealthSettle)
                            && (!healthy || needed.Health == HealthState.Starting);
                        return new(
                            $"{service} {(working ? healthy ? "was still starting" : "was still running" : healthy ? "didn't become healthy" : "didn't finish")} after {DependencyWait.TotalMinutes:0} minutes, so {target.Name} wasn't started.",
                            started, Starting: working);
                    }

                    await Task.Delay(DependencyPoll, ct);
                }
            }
        }

        return null;
    }

    // A step has to end well, whatever a health check says of it meanwhile (it's often the image's own, meant for the
    // app). Anything else has to stay up: by Docker's health check where there is one, else for a while without
    // restarting. One that has passed is still watched until they all have.
    private async Task<Failure?> HealthAsync(
        IReadOnlyList<(Target Target, bool Step, bool Optional)> started, List<string> warnings, CancellationToken ct)
    {
        var until = time.GetUtcNow() + HealthWait;
        var waiting = started.ToDictionary(t => t.Target.Id, t => (t.Target.Name, t.Step, t.Optional), StringComparer.Ordinal);
        var since = new Dictionary<string, (DateTimeOffset At, int Restarts)>(StringComparer.Ordinal);
        var passed = new HashSet<string>(StringComparer.Ordinal);
        var undecided = new HashSet<string>(StringComparer.Ordinal);
        var unseen = new HashSet<string>(StringComparer.Ordinal);
        while (true)
        {
            undecided.Clear();
            unseen.Clear();
            foreach (var (id, (name, step, optional)) in waiting.ToList())
            {
                var (known, c) = await LookAtAsync(id, ct);
                if (!known)
                {
                    // Not passed until it's seen again. Since when it has run stands: the restart count will tell.
                    unseen.Add(id);
                    passed.Remove(id);
                    continue;
                }

                if (c is null && optional)
                {
                    warnings.Add($"{name} is gone; the compose files say the rest can do without it.");
                    waiting.Remove(id);
                    continue;
                }

                if (c is null)
                {
                    return new($"{name} is gone.", true);
                }

                var now = time.GetUtcNow();
                var restarts = c.Runtime?.RestartCount ?? 0;
                if (!step && c.Health == HealthState.Unhealthy)
                {
                    return new($"{name} is unhealthy.", true);
                }

                var ended = c.State is ContainerState.Exited or ContainerState.Dead;
                // Docker won't start it again: there's no policy, or it only restarts what failed and this didn't.
                var over = ended && (c.RestartPolicy == "no" || (c.ExitCode == 0 && c.RestartPolicy.StartsWith("on-failure", StringComparison.Ordinal)));
                if (step && c.State == ContainerState.Exited && c.ExitCode == 0)
                {
                    waiting.Remove(id);
                    continue;
                }

                if (over && optional)
                {
                    warnings.Add($"{name} failed; the compose files say the rest can do without it.");
                    waiting.Remove(id);
                    continue;
                }

                if (over)
                {
                    return new($"{name} {(step ? "failed" : "stopped")}.", true);
                }

                var ok = false;
                if (c.State != ContainerState.Running)
                {
                    since.Remove(id);
                }
                else
                {
                    // Since when it has run without another restart.
                    if (!since.TryGetValue(id, out var up) || up.Restarts != restarts)
                    {
                        since[id] = up = (now, restarts);
                    }

                    var settled = now - up.At >= HealthSettle;
                    // One that keeps restarting is crashing, however often Docker sets its health back to "starting". One
                    // that restarted once and has run since is at work.
                    if ((step || c.Health == HealthState.Starting) && (restarts == 0 || settled))
                    {
                        undecided.Add(id);
                    }
                    else if (!step && c.Health == HealthState.Healthy && restarts == 0)
                    {
                        ok = true;
                    }
                    // Healthy between two crashes isn't up: one that has restarted has to hold, as one with no check does.
                    else if (!step && c.Health is HealthState.None or HealthState.Healthy)
                    {
                        ok = settled;
                    }
                }

                if (ok)
                {
                    passed.Add(id);
                }
                else
                {
                    passed.Remove(id);
                }
            }

            if (waiting.Keys.All(passed.Contains))
            {
                return null;
            }

            if (time.GetUtcNow() >= until)
            {
                var late = waiting.Where(w => !passed.Contains(w.Key)).ToList();
                var held = late.Where(w => !w.Value.Optional).ToList();
                if (held.Count == 0)
                {
                    warnings.AddRange(late.Select(w => $"{(unseen.Contains(w.Key) ? $"Docker didn't say how {w.Value.Name} is" : $"{w.Value.Name} didn't finish")}; the compose files say the rest can do without it."));
                    return null;
                }

                // One there's no answer about, optional or not, may be changing data: going back could cut it off.
                if (late.Where(w => unseen.Contains(w.Key)).Select(w => w.Value.Name).ToList() is { Count: > 0 } silent)
                {
                    return new($"After {HealthWait.TotalMinutes:0} minutes Docker still didn't say how {string.Join(", ", silent)} {(silent.Count == 1 ? "is" : "are")}.", true, Unknown: true);
                }

                var names = string.Join(", ", held.Select(w => w.Value.Name));
                return held.All(w => undecided.Contains(w.Key))
                    ? new($"{names} was still {(held.All(w => w.Value.Step) ? "running" : "starting")} after {HealthWait.TotalMinutes:0} minutes.", true, Starting: true)
                    : new($"{names} didn't come up healthy in {HealthWait.TotalMinutes:0} minutes.", true);
            }

            await Task.Delay(DependencyPoll, ct);
        }
    }

    // What a read throws when Docker doesn't answer it, or answers with nothing usable.
    private static bool Unanswered(Exception e) => e is HttpRequestException or TimeoutException or InvalidDataException or JsonException;

    // For a read outside a wait: asked again until Docker answers, for as long as the health watch would run. An answer
    // that isn't whole counts as none.
    private async Task<T> AskAsync<T>(Func<Task<T>> read, CancellationToken ct, Func<T, bool>? whole = null)
    {
        var until = time.GetUtcNow() + HealthWait;
        while (true)
        {
            try
            {
                var answer = await read();
                if (whole?.Invoke(answer) != false)
                {
                    return answer;
                }
            }
            catch (Exception e) when (Unanswered(e))
            {
                // Asked again below.
            }

            if (time.GetUtcNow() >= until)
            {
                throw new TimeoutException("Docker didn't answer.");
            }

            await Task.Delay(DependencyPoll, ct);
        }
    }

    // Not known when the read failed or the container couldn't be inspected in full: neither says how it is. Known and
    // null means there's no such container.
    private async Task<(bool Known, ContainerInfo? Container)> LookAtAsync(string id, CancellationToken ct)
    {
        try
        {
            var container = await operations.InventoryGetAsync(id, ct);
            return (container is not { Inspected: false }, container);
        }
        catch (Exception e) when (Unanswered(e))
        {
            return (false, null);
        }
    }

    // Turning writes or updates off, releasing the project or protecting one of its images stops a running update.
    private void StopIfUpdateWithdrawn(string project)
    {
        var state = settings.Current();
        if (!state.WritesOn || !state.UpdatesOn || registry.Find(project) is not { Executor: StackExecutors.Agent } entry
            || entry.Services.Any(s => ProtectedImages.IsProtected(s.Repository, state.Protected)))
        {
            throw new AgentRefusal($"Stopped: Rigging may no longer change {project}.");
        }
    }

    // Two ways of writing one repository are one: postgres:16 and docker.io/library/postgres:16.
    private static bool SameRepository(string? image, string? other) =>
        image is not null && other is not null && ProtectedImages.Repository(image) == ProtectedImages.Repository(other);

    private static HashSet<string> Names(InventorySnapshot inventory) =>
        (inventory.Networks ?? []).Select(n => n.Name).ToHashSet(StringComparer.Ordinal);

    private static bool Runs(ContainerInfo c) => c.State is ContainerState.Running or ContainerState.Restarting or ContainerState.Paused;

    private static IEnumerable<string> DigestsOf(LocalImage image, string repository) => image.RepoDigests
        .Where(d => d.Contains('@', StringComparison.Ordinal) && ProtectedImages.Repository(d) == repository)
        .Select(d => d[(d.IndexOf('@', StringComparison.Ordinal) + 1)..])
        .Where(DockerUpdateClient.IsDigest)
        .Order(StringComparer.Ordinal);

    private static string ShortDigest(string digest) => digest.Length > 19 ? digest[..19] : digest;
}
