using System.Text.Json;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// <c>plans approve &lt;code&gt;</c>, run by the host's admin: shows the plan, and on "y" deploys exactly the text it
/// showed through Arcane (docs/design-v1.md §3.3).
/// </summary>
internal sealed class PlanApproval(
    LibraryPlans plans, ArcaneSettings arcane, IAgentOperations docker, HttpMessageHandler handler,
    TextReader input, TextWriter output)
{
    /// <summary>How long to wait between looks at Docker after Arcane says it's done.</summary>
    internal TimeSpan VerifyDelay { get; init; } = TimeSpan.FromSeconds(2);

    public async Task<int> RunAsync(string code, CancellationToken ct)
    {
        var plan = plans.Read(code);
        if (plan is null)
        {
            return await RefuseAsync("There's no plan with that code on this host.");
        }

        if (plan.State != LibraryStates.Pending)
        {
            return await RefuseAsync(plan.State == LibraryStates.Expired
                ? "That plan has expired. Make a new one in Rigging."
                : $"That plan was already approved; it's {plan.State}.");
        }

        if (!LibraryRules.IsProjectName(plan.Project) || !LibraryRules.IsShowable(plan.Compose)
            || LibraryRules.Hash(plan.Compose) != plan.ComposeSha256)
        {
            return await RefuseAsync("The plan's compose text doesn't match its hash, so it's refused.");
        }

        if (arcane.Problem() is { } problem)
        {
            return await RefuseAsync(problem);
        }

        await SayAsync($"""
            Plan {plan.Code}: deploy the new project "{plan.Project}" through Arcane
            at {arcane.Url} (environment {arcane.Environment}).
            Compose text ({plan.ComposeSha256}):

            {plan.Compose}
            """);
        await output.WriteAsync("Deploy this? [y/N] ".AsMemory(), ct);
        await output.FlushAsync(ct);
        if ((await input.ReadLineAsync(ct))?.Trim() is not ("y" or "Y" or "yes"))
        {
            return await RefuseAsync("Not approved, so nothing was deployed. (Use docker exec -it to answer.)");
        }

        // Read again: the question may have been left open past the window.
        if (plans.Read(code)?.State != LibraryStates.Pending || !plans.TryClaim(code))
        {
            return await RefuseAsync("That plan expired or was approved meanwhile.");
        }

        Record(plan, LibraryStates.Deploying);
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(LibraryPlans.DeployLimit);
            await DeployAsync(plan, limit.Token);
        }
        catch (Exception e)
        {
            // Only fixed sentences are recorded, since they go to the control plane.
            var message = e switch
            {
                ArcaneException => e.Message,
                OperationCanceledException => ct.IsCancellationRequested
                    ? "The deploy was interrupted. Check the project in Arcane."
                    : "The deploy took too long. Check the project in Arcane.",
                HttpRequestException or IOException or TimeoutException or JsonException or InvalidDataException =>
                    "The agent couldn't reach Arcane or Docker.",
                _ => "The deploy failed on the host.",
            };
            Record(plan, LibraryStates.Failed, message);
            await SayAsync($"Failed: {message}");
            if ((e is ArcaneException arcaneError ? arcaneError.Detail : e.Message) is { } detail)
            {
                await SayAsync(ReadCommands.TerminalSafe(detail));
            }

            return 1;
        }

        Record(plan, LibraryStates.Running);
        await SayAsync($"{plan.Project} is running. It shows up in Rigging's Apps list within a minute or so.");
        return 0;
    }

    private async Task DeployAsync(LibraryPlan plan, CancellationToken ct)
    {
        // Compose would adopt, and could replace, containers of a project by this name that Arcane doesn't know.
        if ((await ContainersAsync(plan.Project, ct)).Count > 0)
        {
            throw new ArcaneException("This host already has containers of a compose project with that name.");
        }

        using var http = new HttpClient(handler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };
        var client = new ArcaneClient(http, new Uri(arcane.Url!), arcane.Environment, arcane.ReadApiKey()!);
        await SayAsync("Creating the project in Arcane...");
        var id = await client.CreateProjectAsync(plan.Project, plan.Compose, ct);
        await SayAsync("Deploying (pulling the image can take a while)...");
        await client.UpAsync(id, output, ct);

        // Arcane's word isn't enough: Docker must show the containers running.
        for (var attempt = 0; ; attempt++)
        {
            var containers = await ContainersAsync(plan.Project, ct);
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

    private async Task<List<ContainerInfo>> ContainersAsync(string project, CancellationToken ct) =>
        [.. (await docker.InventoryListAsync(ct)).Containers.Where(c => c.Compose?.Project == project)];

    private void Record(LibraryPlan plan, string state, string? message = null) =>
        plans.Save(plan with { State = state, Message = message, UpdatedAt = plans.Now });

    private async Task<int> RefuseAsync(string why)
    {
        await SayAsync(why);
        return 1;
    }

    // Never cancelled: what happened is worth printing even after Ctrl+C.
    private Task SayAsync(string line) => output.WriteLineAsync(line.AsMemory(), CancellationToken.None);
}
