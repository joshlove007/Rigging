using Rigging.Agent.Jobs;
using Rigging.Agent.Library;
using Rigging.Contracts;

namespace Rigging.Agent.Vpn;

/// <summary>
/// <c>vpn.restart</c>: restarts a VPN container through Arcane, waits for it, then restarts the apps that use its
/// network, which would otherwise be left with none. The request names only the VPN container; the agent checks it is one
/// and finds its apps itself. It needs Arcane: the agent's own restart runs adopted projects only, and a VPN container
/// (added capabilities, a network device) is never adopted.
/// </summary>
internal sealed class VpnRestart(
    Func<ArcaneSettings> arcane, Func<IAgentOperations> docker, HttpMessageHandler handler, AgentJobs jobs, TextWriter log,
    TimeProvider time) : IDisposable
{
    private static readonly TimeSpan JobLimit = TimeSpan.FromMinutes(20);

    /// <summary>How long the VPN container gets to be running and past "starting" before its apps are restarted.</summary>
    internal TimeSpan WaitForVpn { get; init; } = TimeSpan.FromSeconds(90);

    internal TimeSpan Poll { get; init; } = TimeSpan.FromSeconds(2);

    public void Dispose() => handler.Dispose();

    /// <summary>Starts the restart as a job.</summary>
    public JobResult Request(VpnRestartArgs args)
    {
        var name = ReadCommands.TerminalSafe(args.Container);
        var by = string.IsNullOrWhiteSpace(args.By) ? "" : $", asked by {ReadCommands.TerminalSafe(args.By)}";
        return jobs.Start($"restart VPN {name}{by}", $"vpn:{args.Container}", JobLimit, ct => RunAsync(args.Container, ct));
    }

    private sealed record Plan(IReadOnlyList<ContainerInfo> Riders, IReadOnlyList<string> Left);

    private async Task<string> RunAsync(string container, CancellationToken ct)
    {
        var inventory = await docker().InventoryListAsync(ct);
        var vpn = VpnContainers.Find(inventory).FirstOrDefault(c => c.Name == container)
            ?? throw new AgentRefusal("This host has no VPN container by that name.");
        var joined = inventory.Containers.Where(c => VpnContainers.Joins(c, vpn)).OrderBy(c => c.Name, StringComparer.Ordinal).ToList();
        // A stopped app was someone's choice: it stays stopped.
        var plan = new Plan(
            [.. joined.Where(c => c.State is ContainerState.Running or ContainerState.Restarting)],
            [.. joined.Where(c => c.State is not (ContainerState.Running or ContainerState.Restarting)).Select(c => c.Name)]);
        if (plan.Riders.Prepend(vpn).Any(c => AppActions.IsProtected(c.Image.Reference)))
        {
            throw new AgentRefusal("Rigging doesn't restart itself or Arcane this way: the restart would cut off what's doing it.");
        }

        var settings = arcane();
        if (settings.Problem() is { } problem)
        {
            throw new AgentRefusal($"Restarting a VPN and its apps goes through Arcane. {problem} Nothing was restarted.");
        }

        return await ThroughArcaneAsync(settings, vpn, plan, ct);
    }

    private async Task<string> ThroughArcaneAsync(ArcaneSettings settings, ContainerInfo vpn, Plan plan, CancellationToken ct)
    {
        using var http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromMinutes(5) };
        var client = new ArcaneClient(http, new Uri(settings.Url!), settings.Environment, settings.ReadApiKey()!);
        await client.ContainerActionAsync(vpn.Id, "restart", ct);
        var note = await WaitAsync(vpn, plan, ct);
        var done = new List<string>();
        var failed = new List<string>();
        foreach (var rider in plan.Riders)
        {
            try
            {
                await client.ContainerActionAsync(rider.Id, "restart", ct);
                done.Add(rider.Name);
            }
            catch (Exception e) when (e is ArcaneException or HttpRequestException or IOException
                || (e is OperationCanceledException && !ct.IsCancellationRequested))
            {
                await log.WriteLineAsync($"vpn.restart {ReadCommands.TerminalSafe(rider.Name)}: {ReadCommands.TerminalSafe(e.Message)}".AsMemory(), ct);
                failed.Add(rider.Name);
            }
        }

        return failed.Count == 0
            ? Said(vpn, done, plan.Left, note)
            : throw new AgentRefusal($"Restarted {vpn.Name}, but Arcane couldn't restart {string.Join(", ", failed)}, which has no network until it is."
                + (done.Count == 0 ? "" : $" Restarted {string.Join(", ", done)}."));
    }

    // Running and past "starting". An unhealthy one still gets its apps restarted: they have no network either way.
    private async Task<string> WaitAsync(ContainerInfo vpn, Plan plan, CancellationToken ct)
    {
        var until = time.GetUtcNow() + WaitForVpn;
        while (true)
        {
            var now = await docker().InventoryGetAsync(vpn.Id, ct);
            if (now is { State: ContainerState.Running, Health: HealthState.Healthy or HealthState.None })
            {
                return "";
            }

            if (now is { State: ContainerState.Running, Health: HealthState.Unhealthy })
            {
                return $" {vpn.Name} is still unhealthy.";
            }

            if (time.GetUtcNow() >= until)
            {
                if (now is { State: ContainerState.Running })
                {
                    return $" {vpn.Name} hasn't reported healthy yet.";
                }

                throw new AgentRefusal($"{vpn.Name} didn't start again, so its apps weren't restarted"
                    + (plan.Riders.Count == 0 ? "." : $": {string.Join(", ", plan.Riders.Select(r => r.Name))} have no network until it runs and they're restarted."));
            }

            await Task.Delay(Poll, ct);
        }
    }

    private static string Said(ContainerInfo vpn, List<string> riders, IReadOnlyList<string> left, string note) =>
        $"Restarted {vpn.Name}{(riders.Count == 0 ? "" : $", then {string.Join(", ", riders)}")}.{note}"
        + (left.Count == 0 ? "" : $" Left {string.Join(", ", left)} stopped.");
}
