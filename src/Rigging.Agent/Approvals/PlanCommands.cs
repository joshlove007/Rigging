using Rigging.Agent.Channel;
using Rigging.Agent.Dns;
using Rigging.Agent.Library;
using Rigging.Contracts;

namespace Rigging.Agent.Approvals;

/// <summary>
/// <c>rigging-agent plans list|approve|reject|undo</c>: the only way a change gets made (docs/design-v1.md §3.3). The
/// control plane can't reach any of these.
/// </summary>
internal static class PlanCommands
{
    private const string Usage = "Usage: rigging-agent plans list | approve <code> | reject <code> | undo <code> [--state <folder>]";

    public static async Task<int> RunAsync(string[] args, CancellationToken ct)
    {
        var at = Array.IndexOf(args, "--state");
        var state = AgentState.Resolve(at >= 0 && at + 1 < args.Length ? args[at + 1] : null);
        if (at >= 0)
        {
            args = [.. args[..at], .. args[Math.Min(at + 2, args.Length)..]];
        }

        if ((state.Tighten() ?? state.CheckEntries()) is { } problem)
        {
            Console.Error.WriteLine(problem);
            return 1;
        }

        var store = new PlanStore(state.Directory, TimeProvider.System);
        using var dns = DnsPlans.FromEnvironment(store, TimeProvider.System);
        var docker = new Lazy<IAgentOperations>(AgentComposition.CreateOperations);
        using var library = new LibraryPlans(
            ArcaneSettings.FromEnvironment(), store, () => docker.Value, ArcaneClient.CreateHandler(), Console.Out,
            TimeProvider.System);
        return await RunAsync(args, store, [dns, library], Console.In, Console.Out, ct);
    }

    internal static async Task<int> RunAsync(
        string[] args, PlanStore store, IReadOnlyList<IPlanHandler> handlers, TextReader input, TextWriter output,
        CancellationToken ct)
    {
        switch (args)
        {
            case ["list"]:
                foreach (var plan in store.List())
                {
                    output.WriteLine($"{plan.Code}  {plan.Op}  {plan.State}  {plan.CreatedAt.UtcDateTime:u}");
                }

                return 0;
            case [("approve" or "reject" or "undo") and var verb, var code]:
                try
                {
                    using var held = store.LockForDecision();
                    return await DecideAsync(verb, code.ToUpperInvariant(), store, handlers, input, output, ct);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    output.WriteLine($"Couldn't do that: {e.Message}");
                    return 1;
                }

            default:
                output.WriteLine(Usage);
                return 2;
        }
    }

    private static async Task<int> DecideAsync(
        string verb, string code, PlanStore store, IReadOnlyList<IPlanHandler> handlers, TextReader input, TextWriter output,
        CancellationToken ct)
    {
        var undo = verb == "undo";
        bool Allowed(HostPlan p) => undo
            ? p.State is PlanStates.Applied or PlanStates.Approved or PlanStates.Failed
            : p.State == PlanStates.Pending;

        var plan = store.Get(code);
        if (plan is null)
        {
            output.WriteLine($"There's no plan {code}. See rigging-agent plans list.");
            return 1;
        }

        if (!Allowed(plan))
        {
            output.WriteLine($"Plan {code} is {plan.State}, so there's nothing to {verb}.");
            return 1;
        }

        if (verb == "reject")
        {
            store.Save(plan with { State = PlanStates.Rejected });
            output.WriteLine($"Rejected {code}. Nothing changed.");
            return 0;
        }

        if (handlers.FirstOrDefault(h => h.Op == plan.Op) is not { } handler)
        {
            output.WriteLine($"This agent doesn't know how to run {plan.Op}.");
            return 1;
        }

        var approved = false;
        try
        {
            var prepared = await handler.PrepareAsync(plan, undo, ct);
            output.WriteLine($"Plan {code}");
            foreach (var line in prepared.Lines)
            {
                output.WriteLine(line);
            }

            output.Write($"Type {verb} to do this: ");
            var answer = (await input.ReadLineAsync(ct))?.Trim();
            if (answer != verb)
            {
                output.WriteLine("Nothing changed.");
                return 1;
            }

            // It may have expired while it was on screen.
            if (store.Get(code) is not { } current || !Allowed(current))
            {
                output.WriteLine("The plan expired. Nothing changed.");
                return 1;
            }

            if (!undo)
            {
                // Saved before the write, so a write whose answer is lost can still be undone.
                plan = plan with { State = PlanStates.Approved, Payload = prepared.Payload };
                store.Save(plan);
                approved = true;
            }

            await prepared.RunAsync(ct);
            store.Save(plan with { State = undo ? PlanStates.Undone : PlanStates.Applied, Message = null });
            output.WriteLine(undo ? "Undone." : "Done.");
            return 0;
        }
        catch (Exception e) when (e is PlanException or HttpRequestException or IOException or UnauthorizedAccessException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            var message = e is PlanException ? e.Message : "Couldn't reach Azure or read the credential file.";
            if (approved)
            {
                store.Save(plan with { State = PlanStates.Failed, Message = message });
            }

            output.WriteLine(message);
            return 1;
        }
    }
}
