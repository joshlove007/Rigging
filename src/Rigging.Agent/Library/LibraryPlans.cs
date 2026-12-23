using System.Text.Json;
using Rigging.Agent.Approvals;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>What one <c>library.deploy</c> plan deploys. <see cref="StartedAt"/> is set once it's approved.</summary>
internal sealed record LibraryPlan(string Project, string Compose, string ComposeSha256, DateTimeOffset? StartedAt = null);

/// <summary>
/// <c>library.deploy</c>. A request only records a plan bound to its compose text; <c>plans approve</c> on the host
/// deploys exactly that text through Arcane.
/// </summary>
internal sealed class LibraryPlans(
    ArcaneSettings arcane, PlanStore store, Func<IAgentOperations> docker, HttpMessageHandler handler, TextWriter output,
    TimeProvider time)
    : IPlanHandler, IDisposable
{
    /// <summary>The longest a deploy may take; one still unfinished well after this was interrupted.</summary>
    internal static readonly TimeSpan DeployLimit = TimeSpan.FromMinutes(15);

    private const string Interrupted = "The deploy was interrupted. Check the project in Arcane.";

    public string Op => AgentOps.LibraryDeploy;

    /// <summary>How long to wait between looks at Docker after Arcane says it's done.</summary>
    internal TimeSpan VerifyDelay { get; init; } = TimeSpan.FromSeconds(2);

    public void Dispose() => handler.Dispose();

    /// <summary>
    /// Says whether Arcane is configured, records a plan, or reports how one is doing. Nothing is sent to Arcane.
    /// Null when the arguments aren't a built-in recipe.
    /// </summary>
    public LibraryDeployResult? Request(LibraryDeployArgs args)
    {
        var problem = arcane.Problem();
        if (args.Code is { } code)
        {
            return Status(code, problem is null);
        }

        if (args is { Project: null, Compose: null, ComposeSha256: null })
        {
            return new(problem is null, Message: problem);
        }

        if (args.Project is null || args.Compose is null || !Recipe.IsBuiltIn(args.Project, args.Compose))
        {
            return null;
        }

        if (LibraryRules.Hash(args.Compose) != args.ComposeSha256)
        {
            return new(problem is null, LibraryStates.Refused, Message: "The compose text doesn't match its hash.");
        }

        if (problem is not null)
        {
            return new(false, Message: problem);
        }

        var plan = new LibraryPlan(args.Project, args.Compose, args.ComposeSha256);
        return store.Add(Op, JsonSerializer.SerializeToElement(plan, RiggingJson.Options)) is { } added
            ? new(true, LibraryStates.Pending, added.Code)
            : new(true, Message: "Too many requests are waiting for approval on this host. Approve or reject some first.");
    }

    public Task<PreparedPlan> PrepareAsync(HostPlan plan, bool undo, CancellationToken ct)
    {
        if (undo)
        {
            throw new PlanException("Rigging can't remove a Library install yet. Remove the project in Arcane.");
        }

        if (Read(plan) is not { Project: not null, Compose: not null } install
            || !Recipe.IsBuiltIn(install.Project, install.Compose)
            || LibraryRules.Hash(install.Compose) != install.ComposeSha256)
        {
            throw new PlanException("The plan's compose text doesn't match its hash or a built-in recipe, so it's refused.");
        }

        if (arcane.Problem() is { } problem)
        {
            throw new PlanException(problem);
        }

        string[] lines =
        [
            $"Deploy the new project \"{install.Project}\" through Arcane at {arcane.Url} (environment {arcane.Environment}).",
            $"Compose text ({install.ComposeSha256}):",
            "",
            .. install.Compose.TrimEnd('\n').Split('\n'),
            "",
        ];
        return Task.FromResult(new PreparedPlan(lines, plan.Payload, c => RunAsync(plan.Code, install, c)));
    }

    private LibraryDeployResult Status(string code, bool configured)
    {
        var plan = store.Get(code) is { } found && found.Op == Op ? found : null;
        var (state, message) = plan?.State switch
        {
            PlanStates.Pending => (LibraryStates.Pending, null),
            PlanStates.Approved when time.GetUtcNow() - (Read(plan)?.StartedAt ?? plan.CreatedAt + PlanStore.PendingLifetime)
                > DeployLimit + TimeSpan.FromMinutes(1) => (LibraryStates.Failed, Interrupted),
            PlanStates.Approved => (LibraryStates.Deploying, null),
            PlanStates.Applied => (LibraryStates.Running, null),
            PlanStates.Failed => (LibraryStates.Failed, plan.Message),
            PlanStates.Rejected => (LibraryStates.Rejected, null),
            _ => (LibraryStates.Expired, (string?)null),
        };
        return new(configured, state, code, message);
    }

    // Only fixed sentences leave as a PlanException, since they're recorded and go to the control plane.
    private async Task RunAsync(string code, LibraryPlan install, CancellationToken ct)
    {
        var approved = store.Get(code)!;
        store.Save(approved with
        {
            Payload = JsonSerializer.SerializeToElement(install with { StartedAt = time.GetUtcNow() }, RiggingJson.Options),
        });
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(DeployLimit);
            await DeployAsync(install, limit.Token);
        }
        catch (Exception e)
        {
            var message = e switch
            {
                ArcaneException => e.Message,
                OperationCanceledException => ct.IsCancellationRequested
                    ? Interrupted
                    : "The deploy took too long. Check the project in Arcane.",
                _ => "The agent couldn't reach Arcane or Docker.",
            };
            if ((e is ArcaneException arcaneError ? arcaneError.Detail : e.Message) is { } detail)
            {
                await SayAsync(ReadCommands.TerminalSafe(detail));
            }

            throw new PlanException(message, e);
        }

        await SayAsync($"{install.Project} is running. It shows up in Rigging's Apps list within a minute or so.");
    }

    private async Task DeployAsync(LibraryPlan install, CancellationToken ct)
    {
        // Compose would adopt, and could replace, containers of a project by this name that Arcane doesn't know.
        if ((await ContainersAsync(install.Project, ct)).Count > 0)
        {
            throw new ArcaneException("This host already has containers of a compose project with that name.");
        }

        using var http = new HttpClient(handler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };
        var client = new ArcaneClient(http, new Uri(arcane.Url!), arcane.Environment, arcane.ReadApiKey()!);
        await SayAsync("Creating the project in Arcane...");
        var id = await client.CreateProjectAsync(install.Project, install.Compose, ct);
        await SayAsync("Deploying (pulling the image can take a while)...");
        await client.UpAsync(id, output, ct);

        // Arcane's word isn't enough: Docker must show the containers running.
        for (var attempt = 0; ; attempt++)
        {
            var containers = await ContainersAsync(install.Project, ct);
            if (containers.Count > 0 && containers.All(c => c.State == ContainerState.Running))
            {
                return;
            }

            if (attempt == 5)
            {
                throw new ArcaneException(containers.Count == 0
                    ? "Arcane said it deployed, but this host has no containers for it. Is the Arcane environment this host?"
                    : "Deployed, but the container isn't running. Check its log in Arcane.");
            }

            await Task.Delay(VerifyDelay, ct);
        }
    }

    // The label too: Compose is null when a service name fails the label check, though the project is still taken.
    private async Task<List<ContainerInfo>> ContainersAsync(string project, CancellationToken ct) =>
        [.. (await docker().InventoryListAsync(ct)).Containers.Where(c =>
            c.Compose?.Project == project || c.AllowedLabels.GetValueOrDefault("com.docker.compose.project") == project)];

    // Never cancelled: what happened is worth printing even after Ctrl+C.
    private Task SayAsync(string line) => output.WriteLineAsync(line.AsMemory(), CancellationToken.None);

    private static LibraryPlan? Read(HostPlan plan)
    {
        try
        {
            return plan.Payload.Deserialize<LibraryPlan>(RiggingJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
