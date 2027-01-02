using System.Net;
using Rigging.Agent.Docker;
using Rigging.Contracts;

namespace Rigging.Agent.Inventory;

/// <summary>
/// <c>stats.app</c>: CPU and memory from Docker's stats, one answer per running container. Numbers only: no logs, no
/// processes, nothing from inside a container.
/// </summary>
internal sealed partial class AgentOperations
{
    private const int MaxStatsContainers = 50;
    private const int StatsAtOnce = 8;

    /// <summary>How long all of an app's containers get, so the answer is there before the control plane gives up.</summary>
    internal TimeSpan StatsDeadline { get; init; } = TimeSpan.FromSeconds(20);

    public async Task<AppStatsReport> AppStatsAsync(AppStatsArgs args, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(args);
        // The clock covers the list too, so the whole answer stays inside what the control plane waits.
        using var deadline = new CancellationTokenSource(StatsDeadline, time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, deadline.Token);
        var summaries = await docker.GetJsonAsync("/containers/json?all=1", DockerJson.Default.IReadOnlyListDockerContainerSummary, linked.Token) ?? [];
        var running = summaries
            .Where(s => s.State == "running" && ContainerId().IsMatch(s.Id) && (args.Project is { } project
                ? s.Labels?.Allowed.GetValueOrDefault("com.docker.compose.project") == project
                : NameOf(s) == args.Container))
            .OrderBy(NameOf, StringComparer.Ordinal)
            .ToList();
        // Only so many are asked about; the answer says how many weren't.
        var omitted = Math.Max(0, running.Count - MaxStatsContainers);

        using var gate = new SemaphoreSlim(StatsAtOnce);
        var blocked = false;

        var rows = await Task.WhenAll(running.Take(MaxStatsContainers).Select(async summary =>
        {
            try
            {
                await gate.WaitAsync(linked.Token);
                try
                {
                    // Not one-shot: Docker then takes two samples a second apart, which is what CPU use needs.
                    var stats = await docker.GetJsonAsync($"/containers/{summary.Id}/stats?stream=false", DockerJson.Default.DockerStats, linked.Token);
                    return stats is null ? null : Usage(NameOf(summary), stats);
                }
                finally
                {
                    gate.Release();
                }
            }
            catch (HttpRequestException e) when (e.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.MethodNotAllowed)
            {
                blocked = true;
                return null;
            }
            catch (Exception e) when (IsItemFailure(e) || (e is OperationCanceledException && !ct.IsCancellationRequested))
            {
                return new ContainerStats(NameOf(summary), null, null, null);
            }
        }));

        return blocked ? new AppStatsReport([], Blocked: true) : new AppStatsReport([.. rows.OfType<ContainerStats>()], Omitted: omitted);
    }

    private static string NameOf(DockerContainerSummary summary) => summary.Names is [var name, ..] ? name.TrimStart('/') : "";

    /// <summary>The same sums <c>docker stats</c> makes, except that CPU is the share of the whole host.</summary>
    internal static ContainerStats Usage(string name, DockerStats stats)
    {
        double? cpu = null;
        if (stats.Cpu is { Usage.Total: { } total, System: { } system }
            && stats.PreviousCpu is { Usage.Total: { } before, System: { } systemBefore and > 0 }
            && system > systemBefore && total >= before)
        {
            cpu = Math.Min(100, 100.0 * (total - before) / (system - systemBefore));
        }

        long? used = null, limit = null;
        if (stats.Memory is { Usage: { } usage } memory)
        {
            // cgroup 1 says total_inactive_file, cgroup 2 inactive_file.
            var cache = memory.Stats is { } counters
                && (counters.TryGetValue("total_inactive_file", out var inactive) || counters.TryGetValue("inactive_file", out inactive))
                && inactive < usage ? inactive : 0;
            used = (long)Math.Min(usage - cache, long.MaxValue);
            limit = memory.Limit is { } most and > 0 ? (long)Math.Min(most, long.MaxValue) : null;
        }

        return new ContainerStats(name, cpu, used, limit);
    }
}
