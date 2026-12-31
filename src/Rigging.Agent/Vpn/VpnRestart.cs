using System.Text.Json;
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

    /// <summary>How long to look for the VPN's new start time when Arcane didn't confirm its restart.</summary>
    internal TimeSpan ConfirmFor { get; init; } = TimeSpan.FromSeconds(30);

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
        var plan = new Plan(
            [.. joined.Where(VpnContainers.RestartsWithItsVpn)],
            [.. joined.Where(c => !VpnContainers.RestartsWithItsVpn(c)).Select(c => c.Name)]);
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
        var done = new List<string>();
        var failed = new List<string>();
        var note = "";
        // From the VPN's restart on, however this ends, the apps left without a network are named.
        try
        {
            try
            {
                await client.ContainerActionAsync(vpn.Id, "restart", ct);
            }
            catch (Exception e) when (IsFailedCall(e, ct))
            {
                await LogAsync(vpn.Name, e);
                // Only the answer may have been lost, which leaves every app with no network.
                if (!await RestartedAsync(vpn, ct))
                {
                    var why = e is ArcaneException or ArcaneUnreachableException ? $" {e.Message}" : "";
                    throw new AgentRefusal($"Arcane didn't confirm restarting {vpn.Name}, and it doesn't look restarted.{why}"
                        + (plan.Riders.Count == 0 ? ""
                            : $" Its apps weren't restarted. If it did restart, {Names(plan.Riders)} have no network until they're restarted."));
                }

                note = " Arcane didn't confirm that restart, but it did start again.";
            }

            note += await WaitAsync(vpn, plan, ct);
            foreach (var rider in plan.Riders)
            {
                try
                {
                    await client.ContainerActionAsync(rider.Id, "restart", ct);
                    done.Add(rider.Name);
                }
                catch (Exception e) when (IsFailedCall(e, ct))
                {
                    await LogAsync(rider.Name, e);
                    failed.Add(rider.Name);
                }
            }
        }
        catch (Exception e) when (e is not AgentRefusal)
        {
            await LogAsync(vpn.Name, e);
            var stranded = plan.Riders.Where(r => !done.Contains(r.Name)).ToList();
            throw new AgentRefusal($"Restarting {vpn.Name} and its apps didn't finish."
                + (stranded.Count == 0 ? "" : $" {Names(stranded)} may have no network until restarted."));
        }

        return failed.Count == 0
            ? Said(vpn, done, plan.Left, note)
            : throw new AgentRefusal($"Restarted {vpn.Name}, but Arcane couldn't restart {string.Join(", ", failed)}, which has no network until it is."
                + (done.Count == 0 ? "" : $" Restarted {string.Join(", ", done)}."));
    }

    // A call that failed or timed out, as opposed to the job being stopped. The Docker client throws TimeoutException for
    // a slow answer, and InvalidDataException for one that's too large.
    private static bool IsFailedCall(Exception e, CancellationToken ct) =>
        e is ArcaneException or HttpRequestException or IOException or JsonException or TimeoutException or InvalidDataException
        || (e is OperationCanceledException && !ct.IsCancellationRequested);

    private static string Names(IEnumerable<ContainerInfo> containers) => string.Join(", ", containers.Select(c => c.Name));

    private Task LogAsync(string container, Exception e) => log.WriteLineAsync(
        $"vpn.restart {ReadCommands.TerminalSafe(container)}: {ReadCommands.TerminalSafe((e as ArcaneException)?.Detail ?? e.Message)}");

    // Null when Docker couldn't be asked just now.
    private async Task<ContainerInfo?> LookAsync(ContainerInfo vpn, CancellationToken ct)
    {
        try
        {
            return await docker().InventoryGetAsync(vpn.Id, ct);
        }
        catch (Exception e) when (IsFailedCall(e, ct))
        {
            await LogAsync(vpn.Name, e);
            return null;
        }
    }

    // Whether the container has started again since the request was read.
    private async Task<bool> RestartedAsync(ContainerInfo vpn, CancellationToken ct)
    {
        var until = time.GetUtcNow() + ConfirmFor;
        while (true)
        {
            if (await LookAsync(vpn, ct) is { State: ContainerState.Running, Runtime.StartedAt: { } started }
                && started != vpn.Runtime?.StartedAt)
            {
                return true;
            }

            if (time.GetUtcNow() >= until)
            {
                return false;
            }

            await Task.Delay(Poll, ct);
        }
    }

    // Running and past "starting". An unhealthy one still gets its apps restarted: they have no network either way.
    private async Task<string> WaitAsync(ContainerInfo vpn, Plan plan, CancellationToken ct)
    {
        var until = time.GetUtcNow() + WaitForVpn;
        while (true)
        {
            var now = await LookAsync(vpn, ct);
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

                var what = now is null ? $"Rigging couldn't check that {vpn.Name} came back" : $"{vpn.Name} didn't start again";
                throw new AgentRefusal($"{what}, so its apps weren't restarted"
                    + (plan.Riders.Count == 0 ? "." : $": {Names(plan.Riders)} have no network until it runs and they're restarted."));
            }

            await Task.Delay(Poll, ct);
        }
    }

    private static string Said(ContainerInfo vpn, List<string> riders, IReadOnlyList<string> left, string note) =>
        $"Restarted {vpn.Name}{(riders.Count == 0 ? "" : $", then {string.Join(", ", riders)}")}.{note}"
        + (left.Count == 0 ? "" : $" Didn't restart {string.Join(", ", left)}: not running before.");
}
