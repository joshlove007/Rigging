using Rigging.Agent.Inventory;
using Rigging.Agent.Jobs;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// <c>arcane.projects</c> and <c>arcane.action</c>: start, stop, restart and redeploy the apps on this host through
/// Arcane. Stop, start and restart act on the app's containers (a compose <c>down</c> would remove them); redeploy uses
/// the app's Arcane project when there is one. A redeploy can recreate the containers, so it's refused while one keeps
/// data in its writable layer, unless the request says to discard it.
/// </summary>
internal sealed class AppActions(
    Func<ArcaneSettings> arcane, Func<IAgentOperations> docker, HttpMessageHandler handler, AgentJobs jobs, TextWriter log)
    : IDisposable
{
    internal static readonly TimeSpan ActionLimit = TimeSpan.FromMinutes(15);

    // Stopping these from here would leave nothing able to start them again.
    private static readonly string[] Protected = ["rigging-agent", "rigging", "arcane", "arcane-headless"];

    public void Dispose() => handler.Dispose();

    public async Task<ArcaneProjects> ProjectsAsync(CancellationToken ct)
    {
        var settings = arcane();
        if (settings.Problem() is { } problem)
        {
            return new(false, [], problem);
        }

        try
        {
            using var http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };
            return new(true, await Client(http, settings).ListProjectsAsync(ct));
        }
        catch (ArcaneException e)
        {
            return new(true, [], e.Message);
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return new(true, [], "The agent couldn't reach Arcane.");
        }
    }

    // Longer than any compose file should be, and well inside one channel message.
    private const int MaxText = 100_000;

    private const int MaxInput = 1_000_000;

    /// <summary>The app's Arcane project, links and masked compose file.</summary>
    public async Task<ArcaneAppInfo> DetailAsync(ArcaneAppArgs args, CancellationToken ct)
    {
        var settings = arcane();
        if (settings.Problem() is { } problem)
        {
            return new(false, problem);
        }

        // Arcane's detail pages answer 404 without the environment.
        var query = $"?env={Uri.EscapeDataString(settings.Environment)}";
        return await LookUpAsync(settings, args, query, ct) with { Environment = settings.Environment };
    }

    private async Task<ArcaneAppInfo> LookUpAsync(ArcaneSettings settings, ArcaneAppArgs args, string query, CancellationToken ct)
    {
        var web = settings.WebUrl?.TrimEnd('/');
        if (args.Project is not { } name)
        {
            return new(true, WebUrl: web);
        }

        try
        {
            using var http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };
            var client = Client(http, settings);
            if ((await client.ListProjectsAsync(ct)).FirstOrDefault(p => p.Is(name)) is not { } project)
            {
                return new(true, "Arcane has no project for this app.", web);
            }

            var link = $"{web}/projects/{Uri.EscapeDataString(project.Id)}{query}";
            try
            {
                var (file, compose, env) = await client.ComposeAsync(project.Id, ct);
                return new(true, null, web, link, file, Masked(compose), Masked(env));
            }
            catch (ArcaneException e)
            {
                return new(true, e.Message, web, link);
            }
        }
        catch (ArcaneException e)
        {
            return new(true, e.Message, web);
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return new(true, "The agent couldn't reach Arcane.", web);
        }

        // Masked whole, then cut: a cut first could leave half a secret that no rule recognises.
        static string? Masked(string? text)
        {
            if (text is null)
            {
                return null;
            }

            if (text.Length > MaxInput)
            {
                text = text[..(text.LastIndexOf('\n', MaxInput) + 1)];
            }

            // Values of a pasted .env are never shown again, whatever they're called.
            var masked = SecretMask.Apply(ComposePolicy.HideVariables(text));
            return masked.Length <= MaxText ? masked : masked[..MaxText];
        }
    }

    /// <summary>
    /// The project's compose file and <c>.env</c> as Arcane holds them, unmasked, for work that stays on the host
    /// (<c>stack.export</c> blanks them itself). Null when Arcane isn't set up or has no project of that name.
    /// </summary>
    internal async Task<(string? FileName, string? Compose, string? Env, string? Problem)?> RawComposeAsync(string name, CancellationToken ct)
    {
        var settings = arcane();
        if (settings.Problem() is not null)
        {
            return null;
        }

        try
        {
            using var http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };
            var client = Client(http, settings);
            if ((await client.ListProjectsAsync(ct)).FirstOrDefault(p => p.Is(name)) is not { } project)
            {
                return null;
            }

            var (file, compose, env) = await client.ComposeAsync(project.Id, ct);
            return (file, compose, env, null);
        }
        catch (ArcaneException e)
        {
            return (null, null, null, e.Message);
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return (null, null, null, "The agent couldn't reach Arcane.");
        }
    }

    /// <summary>Starts the action as a job. Null when the arguments don't name exactly one app.</summary>
    public JobResult? Request(AppActionArgs args)
    {
        if ((args.Project is null) == (args.Container is null) || !Enum.IsDefined(args.Action))
        {
            return null;
        }

        var settings = arcane();
        if (settings.Problem() is { } problem)
        {
            return new(null, JobStates.Failed, problem);
        }

        var app = args.Project ?? args.Container!;
        var verb = args.Action.ToString().ToLowerInvariant();
        var kind = args.Project is null ? "container" : "project";
        return jobs.Start($"{verb} {kind} {ReadCommands.TerminalSafe(app)}", $"action:{kind}:{app}", ActionLimit,
            ct => RunAsync(settings, args, ct));
    }

    private async Task<string> RunAsync(ArcaneSettings settings, AppActionArgs args, CancellationToken ct)
    {
        var containers = WritableLayers.Of(await docker().InventoryListAsync(ct), args.Project, args.Container);
        if (containers.Count == 0)
        {
            throw new AgentRefusal("This host has no containers for that app.");
        }

        if (args.Action == AppAction.Stop && containers.Any(c => IsProtected(c.Image.Reference)))
        {
            throw new AgentRefusal("Rigging doesn't stop itself or Arcane: nothing could start them again from here.");
        }

        using var http = new HttpClient(handler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };
        var client = Client(http, settings);
        switch (args.Action)
        {
            case AppAction.Redeploy:
                if (!args.DiscardWritable)
                {
                    var layers = await WritableLayers.CheckAsync(docker(), containers, ct);
                    if (layers.Kept.Count > 0)
                    {
                        throw new AgentRefusal($"{layers.Describe()}. A redeploy can recreate the containers, which loses that. "
                            + "Move it to a volume first, or choose Redeploy anyway.");
                    }

                    if (layers.Problem is { } unknown)
                    {
                        throw new AgentRefusal($"{unknown} A redeploy can recreate the containers, which would lose anything "
                            + "kept there. Choose Redeploy anyway to go ahead.");
                    }
                }

                if (args.Project is { } name && (await client.ListProjectsAsync(ct)).FirstOrDefault(p => p.Is(name)) is { } found)
                {
                    await client.RedeployAsync(found.Id, log, ct);
                    return $"Redeployed the Arcane project {found.Name}.";
                }

                foreach (var container in containers)
                {
                    await client.RedeployContainerAsync(container.Id, ct);
                }

                return $"Redeployed {Count(containers.Count)}.";
            default:
                var (action, done) = args.Action switch
                {
                    AppAction.Start => ("start", "Started"),
                    AppAction.Stop => ("stop", "Stopped"),
                    _ => ("restart", "Restarted"),
                };
                var targets = containers.Where(c => args.Action switch
                {
                    AppAction.Start => c.State != ContainerState.Running,
                    AppAction.Stop => c.State is ContainerState.Running or ContainerState.Restarting or ContainerState.Paused,
                    _ => true,
                }).ToList();
                foreach (var container in targets)
                {
                    await client.ContainerActionAsync(container.Id, action, ct);
                }

                return targets.Count == 0 ? "Already done: nothing to change." : $"{done} {Count(targets.Count)}.";
        }
    }

    internal static bool IsProtected(string image)
    {
        var repository = image.Split('@')[0];
        var slash = repository.LastIndexOf('/');
        var colon = repository.LastIndexOf(':');
        if (colon > slash)
        {
            repository = repository[..colon];
        }

        return Protected.Contains(repository[(repository.LastIndexOf('/') + 1)..], StringComparer.OrdinalIgnoreCase);
    }

    private static string Count(int count) => count == 1 ? "1 container" : $"{count} containers";

    private static ArcaneClient Client(HttpClient http, ArcaneSettings settings) =>
        new(http, new Uri(settings.Url!), settings.Environment, settings.ReadApiKey()!);
}
