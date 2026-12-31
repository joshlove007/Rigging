using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Rigging.Agent.Jobs;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// <c>library.deploy</c>: installs exactly a bundled recipe's text (or SHIP Directory's) as a new project through Arcane.
/// </summary>
internal sealed partial class LibraryInstaller(
    Func<ArcaneSettings> arcane, Func<IAgentOperations> docker, HttpMessageHandler handler, AgentJobs jobs, TextWriter log)
    : IDisposable
{
    /// <summary>The longest an install may take.</summary>
    internal static readonly TimeSpan DeployLimit = TimeSpan.FromMinutes(15);

    /// <summary>How long to wait between looks at Docker after Arcane says it's done.</summary>
    internal TimeSpan VerifyDelay { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>The SHIP Directory this agent installs.</summary>
    internal DirectoryRecipe DirectoryApp { get; init; } = DirectoryRecipe.Current;

    public void Dispose() => handler.Dispose();

    /// <summary>
    /// Says whether Arcane is configured, starts an install, or reports how one is doing. Null when the arguments aren't
    /// a built-in recipe.
    /// </summary>
    public LibraryDeployResult? Request(LibraryDeployArgs args)
    {
        var settings = arcane();
        var problem = settings.Problem();
        if (args.Code is { } code)
        {
            return Status(jobs.Get(code), problem is null);
        }

        if (args is { Project: null, Compose: null, ComposeSha256: null })
        {
            return new(problem is null, Message: problem);
        }

        if (args.Project is not { } project || args.Compose is not { } compose)
        {
            return null;
        }

        var directory = DirectoryApp.Read(project, compose);
        if (directory is null && !Recipe.IsBuiltIn(project, compose))
        {
            return null;
        }

        if (LibraryRules.Hash(compose) != args.ComposeSha256)
        {
            return new(problem is null, LibraryStates.Refused, Message: "The compose text doesn't match its hash.");
        }

        if (problem is not null)
        {
            return new(false, LibraryStates.Refused, Message: problem);
        }

        var env = RecipeEnv(compose);
        // Arcane's words about a recipe with a password could quote it, so only one without goes to this host's log.
        var hasPassword = compose.Contains("${RIGGING_ENV_", StringComparison.Ordinal);
        // A directory's name can't be changed later, so a request for another one mustn't pass for the one running.
        var what = directory is null ? $"install {project}" : $"install {project} ({args.ComposeSha256![7..19]})";
        var job = jobs.Start(what, $"library:{project}", DeployLimit,
            ct => directory is { } ports ? DeployDirectoryAsync(settings, ports.Ldap, ports.Ldaps, compose, env, ct)
                : hasPassword ? DeployOwnAsync(settings, project, compose, env, ct)
                : DeployAsync(settings, project, compose, ct, env));
        return Status(job, true);
    }

    // It listens on ports a directory or a NAS may already hold, so say so, before making a project when we can.
    private async Task<string> DeployDirectoryAsync(
        ArcaneSettings settings, int? ldap, int ldaps, string compose, string? env, CancellationToken ct)
    {
        if (DirectoryRecipe.Conflict((await docker().InventoryListAsync(ct)).Containers, ldap, ldaps) is { } conflict)
        {
            throw new ArcaneException(conflict);
        }

        try
        {
            return await DeployAsync(settings, DirectoryRecipe.Project, compose, ct, env);
        }
        catch (ArcaneException e) when (PortTaken(e.Detail))
        {
            var ports = ldap is null ? $"{ldaps}" : $"{ldap} or {ldaps}";
            throw new ArcaneException(
                $"Port {ports} is already in use on this computer. In Arcane, remove the project "
                + $"{DirectoryRecipe.Project}, then pick other ports and install again.", e.Detail);
        }
    }

    // Docker's words for a port something else holds, on Linux and on Docker Desktop.
    internal static bool PortTaken(string? detail) =>
        detail is not null && ((string[])["port is already allocated", "address already in use", "ports are not available"])
            .Any(words => detail.Contains(words, StringComparison.OrdinalIgnoreCase));

    // The passwords and name endings a recipe asks for, made here so they never leave this host. A new ending means a new
    // password never meets a database made with an old one, and an install never joins a network that's already there.
    private static string? RecipeEnv(string compose)
    {
        var values = RecipeVariable().Matches(compose).Select(m => m.Groups["name"].Value).Distinct(StringComparer.Ordinal)
            .ToDictionary(name => name, name => name.EndsWith("_SUFFIX", StringComparison.Ordinal)
                ? Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(3))
                : RandomNumberGenerator.GetString("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 32));
        return values.Count == 0 ? null : DotEnv.Write(values);
    }

    [GeneratedRegex(@"\$\{(?<name>RIGGING_ENV_[A-Z0-9_]+|RIGGING_(VOLUME|NETWORK)_SUFFIX)\}")]
    private static partial Regex RecipeVariable();

    private static LibraryDeployResult Status(JobResult job, bool configured)
    {
        var state = job.State switch
        {
            JobStates.Running => LibraryStates.Deploying,
            JobStates.Succeeded => LibraryStates.Running,
            _ => LibraryStates.Failed,
        };
        return new(configured, state, job.Id, job.State == JobStates.Running ? null : job.Message);
    }

    private async Task<string> DeployAsync(
        ArcaneSettings settings, string project, string compose, CancellationToken ct, string? env = null, TextWriter? progress = null)
    {
        // Compose would adopt, and could replace, containers of a project by this name that Arcane doesn't know.
        if ((await ContainersAsync(project, ct)).Count > 0)
        {
            throw new ArcaneException("This host already has containers of a compose project with that name.");
        }

        using var http = new HttpClient(handler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };
        var client = new ArcaneClient(http, new Uri(settings.Url!), settings.Environment, settings.ReadApiKey()!);
        var id = await client.CreateProjectAsync(project, compose, ct, env);
        await client.UpAsync(id, progress ?? log, ct);

        // Arcane's word isn't enough: Docker must show the containers running.
        for (var attempt = 0; ; attempt++)
        {
            var containers = await ContainersAsync(project, ct);
            if (containers.Any(c => c.State == ContainerState.Running) && containers.All(c => c.State == ContainerState.Running || IsFinishedStep(c)))
            {
                return $"{project} is running.";
            }

            if (attempt == 5)
            {
                throw new ArcaneException(containers.Count == 0
                    ? "Arcane said it deployed, but this host has no containers for it. Is the Arcane environment this host?"
                    : "Deployed, but a container isn't running. Check its log in Arcane.");
            }

            await Task.Delay(VerifyDelay, ct);
        }
    }

    // A one-off step, such as a database migration, that ran and finished.
    private static bool IsFinishedStep(ContainerInfo container) =>
        container is { State: ContainerState.Exited, ExitCode: 0 }
        && (container.RestartPolicy == "no" || container.RestartPolicy.StartsWith("on-failure", StringComparison.Ordinal));

    // The label too: Compose is null when a service name fails the label check, though the project is still taken.
    private async Task<List<ContainerInfo>> ContainersAsync(string project, CancellationToken ct) =>
        [.. (await docker().InventoryListAsync(ct)).Containers.Where(c =>
            c.Compose?.Project == project || c.AllowedLabels.GetValueOrDefault("com.docker.compose.project") == project)];
}
