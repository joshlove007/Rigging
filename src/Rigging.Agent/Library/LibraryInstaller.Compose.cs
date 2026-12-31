using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Rigging.Agent.Alerts;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// <c>compose.check</c> and <c>compose.deploy</c>: an admin's own compose file, checked here
/// (<see cref="ComposePolicy"/>) and deployed as a new project through Arcane. Its <c>.env</c> values are never logged
/// or sent back.
/// </summary>
internal sealed partial class LibraryInstaller
{
    private const int MaxSealed = 500_000;

    /// <summary>The folders allowed in Settings, Container managers.</summary>
    public Func<IReadOnlyList<string>> Folders { get; init; } = () => [];

    /// <summary>Opens what was sealed to this agent; throws when it can't.</summary>
    public Func<string, string>? Unseal { get; init; }

    /// <summary>What a folder looks like from here.</summary>
    public Func<string, FolderState> Folder { get; init; } = Look;

    /// <summary>Sends the agent's own alert, so a deploy is never silent.</summary>
    public Action<AgentAlert>? Alert { get; init; }

    /// <summary>Whether this host's own alerts work; opening a way in needs them.</summary>
    public Func<bool> AlertsWorking { get; init; } = () => false;

    // Step-up is the control plane's check. This is the agent's: a way in is never opened where nothing could say so.
    private const string NoAlerts =
        $"Set up this host's own alerts first ({AgentAlertWords.Where}), so it can tell you when a way in from the internet is opened.";

    public async Task<ComposeCheck?> CheckAsync(ComposeArgs args, CancellationToken ct)
    {
        if (!Valid(args))
        {
            return null;
        }

        var problem = arcane().Problem();
        if (Open(args) is not { } source)
        {
            return new(problem is null, [], [], Message: CantRead);
        }

        var verdict = await VerdictAsync(args.Project, source, ct);
        return new(problem is null, verdict.Findings, verdict.Services,
            verdict.Rendered is { } rendered ? PlanOf(args.Project, rendered) : null,
            problem ?? (verdict.OpensWayIn && !AlertsWorking() ? NoAlerts : null), verdict.OpensWayIn);
    }

    /// <summary>Checks again, and only if it's still what was looked at, starts the deploy. Null for unusable arguments.</summary>
    public async Task<LibraryDeployResult?> ComposeAsync(ComposeArgs args, CancellationToken ct)
    {
        if (!Valid(args) || args.Plan is null)
        {
            return null;
        }

        var settings = arcane();
        LibraryDeployResult Refused(string message) => new(settings.Problem() is null, LibraryStates.Refused, Message: message);
        if (settings.Problem() is { } problem)
        {
            return Refused(problem);
        }

        if (Open(args) is not { } source)
        {
            return Refused(CantRead);
        }

        var verdict = await VerdictAsync(args.Project, source, ct);
        if (verdict.Rendered is not { } rendered)
        {
            return Refused(verdict.Findings.FirstOrDefault(f => f.Refused)?.Text ?? "Rigging can't deploy this file.");
        }

        var plan = PlanOf(args.Project, rendered);
        if (plan != args.Plan)
        {
            return Refused("Something changed since you checked it. Check it again.");
        }

        if (verdict.OpensWayIn && !AlertsWorking())
        {
            return Refused(NoAlerts);
        }

        var (compose, env) = Written(args.Project, rendered);
        var images = string.Join(", ", verdict.Services.Select(s => ReadCommands.TerminalSafe(s.Image)));
        var what = $"install {args.Project} from a compose file ({plan[7..15]})";
        var job = jobs.Start(what, $"library:{args.Project}", DeployLimit, ct => DeployOwnAsync(settings, args.Project, compose, env, ct));
        if (job.State == JobStates.Running)
        {
            Alert?.Invoke(verdict.OpensWayIn
                ? WayIn($"Rigging is deploying {args.Project} on this host from a pasted compose file that runs a tunnel or remote-access client (images: {images}). It can let people in from outside without your router. If that wasn't you, stop it in Arcane.")
                : new AgentAlert("app deployed from a compose file",
                    $"Rigging is deploying {args.Project} on this host from a compose file someone pasted in Rigging (images: {images}). If that wasn't you, check who has admin access.",
                    Urgent: false));
        }

        return Status(job, true);
    }

    private const string CantRead = "The agent couldn't read the file. Update the agent and pair this host again if this keeps happening.";

    private static bool Valid(ComposeArgs args) =>
        LibraryRules.IsProjectName(args.Project) && args.Sealed is { Length: > 0 and <= MaxSealed } && (args.Plan?.Length ?? 0) <= 100;

    private ComposeSource? Open(ComposeArgs args)
    {
        try
        {
            return Unseal is not null
                && JsonSerializer.Deserialize<ComposeSource>(Unseal(args.Sealed)) is { Document: not null, Env: not null } source
                && source.Document.Length <= ComposeArgs.MaxDocument && source.Env.Length <= ComposeArgs.MaxText
                    ? source
                    : null;
        }
        catch (Exception e) when (e is CryptographicException or JsonException or ArgumentException or IOException
            or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return null;
        }
    }

    private async Task<ComposeVerdict> VerdictAsync(string project, ComposeSource source, CancellationToken ct)
    {
        var containers = (await docker().InventoryListAsync(ct)).Containers;
        var verdict = ComposePolicy.Check(project, source.Document, source.Env, Folders(), containers, Folder);
        if ((await ContainersAsync(project, ct)).Count == 0)
        {
            return verdict;
        }

        ComposeFinding taken = new(true, $"This computer already has an app called {project}. Pick another name.");
        return verdict with { Findings = [taken, .. verdict.Findings], Rendered = null };
    }

    private static string PlanOf(string project, RenderedCompose rendered) =>
        LibraryRules.Hash($"{project}\n{ComposeWriter.Write(rendered.Model)}\n{string.Join(',', rendered.Env.Keys.Order(StringComparer.Ordinal))}");

    // Each named volume and network gets a new name: Compose takes over one that already has the name it would use, so a
    // deploy could otherwise pick up what another app left behind, or join its network.
    private static (string Compose, string? Env) Written(string project, RenderedCompose rendered)
    {
        var model = (JsonObject)rendered.Model.DeepClone();
        var suffix = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(3));
        foreach (var volume in rendered.Volumes)
        {
            model["volumes"]![volume]!["name"] = $"{project}_{volume}_{suffix}";
        }

        if (model["networks"] is not JsonObject networks)
        {
            model["networks"] = networks = [];
        }

        // The network a service gets without asking is one too.
        if (!networks.ContainsKey("default") && model["services"]!.AsObject().Any(s => UsesDefault(s.Value!.AsObject())))
        {
            networks["default"] = new JsonObject();
        }

        foreach (var (name, network) in networks)
        {
            network!["name"] = $"{project}_{name}_{suffix}";
        }

        return (ComposeWriter.Write(model), rendered.Env.Count == 0 ? null : DotEnv.Write(rendered.Env));
    }

    private static bool UsesDefault(JsonObject service) =>
        service["network_mode"] is null
        && (service["networks"] is not JsonObject { Count: > 0 } joined || joined.ContainsKey("default"));

    private async Task<string> DeployOwnAsync(ArcaneSettings settings, string project, string compose, string? env, CancellationToken ct)
    {
        string done;
        try
        {
            // Arcane's progress and errors could quote the .env, so neither reaches this host's log.
            done = await DeployAsync(settings, project, compose, ct, env, TextWriter.Null);
        }
        catch (ArcaneException e)
        {
            throw new ArcaneException(e.Message);
        }

        // What was checked had none of these. If it runs with one, something changed it on the way.
        var containers = await ContainersAsync(project, ct);
        if (containers.Any(c => c.Risk is { Privileged: true } or { HostNetwork: true } or { HostPid: true }
                or { DockerSocketMounted: true } or { Devices: true } || c.Risk.CapAdd.Count > 0 || Loose(c, containers)))
        {
            Alert?.Invoke(new AgentAlert("deployed app has powers Rigging refused",
                $"{project} is running with more access to this host than the compose file Rigging checked. Stop it in Arcane and check what changed it."));
            throw new ArcaneException("It's running with more access to this computer than Rigging checked. Stop it in Arcane now.");
        }

        return done;
    }

    // The newer flags. Sharing another service's network is allowed, so only a container outside the app counts.
    private static bool Loose(ContainerInfo container, List<ContainerInfo> own) =>
        container.Risk is { HostIpc: true } or { HostUserns: true } or { HostCgroup: true } or { ContainerPid: true }
            or { IpcContainer: not null }
        || container.Risk.Unconfined is { Count: > 0 }
        || (container.Risk.NetworkContainer is { } joined
            && !own.Any(o => o.Name == joined || o.Id.StartsWith(joined, StringComparison.Ordinal)));

    // HasFiles means anything but empty folders, such as the ones an earlier try left.
    internal static FolderState Look(string path)
    {
        try
        {
            var folder = new DirectoryInfo(path);
            if (folder.LinkTarget is not null)
            {
                return FolderState.Link;
            }

            if (!folder.Exists)
            {
                return File.Exists(path) ? FolderState.HasFiles : FolderState.Unseen;
            }

            var seen = 0;
            var everything = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = false };
            return folder.EnumerateFileSystemInfos("*", everything).Any(e => e is not DirectoryInfo || e.LinkTarget is not null || ++seen > 100)
                ? FolderState.HasFiles
                : FolderState.Empty;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return FolderState.HasFiles;
        }
    }
}
