using System.Globalization;
using Rigging.Agent.Jobs;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// <c>disk.cleanup</c>: removes unused images or build cache through Arcane, never with the agent's own Docker client and
/// never volumes. Arcane's environment has to have one of this host's containers first, so a wrong environment doesn't
/// get another host cleaned.
/// </summary>
internal sealed class DiskCleanup(
    Func<ArcaneSettings> arcane, Func<IAgentOperations> docker, HttpMessageHandler handler, AgentJobs jobs, TextWriter log)
    : IDisposable
{
    internal static readonly TimeSpan Limit = TimeSpan.FromMinutes(15);

    public void Dispose() => handler.Dispose();

    /// <summary>Starts the clean-up as a job. Null when it isn't one of <see cref="DiskCleanups"/>.</summary>
    public JobResult? Request(DiskCleanupArgs args)
    {
        if (!DiskCleanups.IsKnown(args.What))
        {
            return null;
        }

        var settings = arcane();
        if (settings.Problem() is { } problem)
        {
            return new(null, JobStates.Failed, problem);
        }

        return jobs.Start($"clean up {args.What}", $"disk:{args.What}", Limit, ct => RunAsync(settings, args.What, ct));
    }

    private async Task<string> RunAsync(ArcaneSettings settings, string what, CancellationToken ct)
    {
        // Arcane reads a comma as several environments at once.
        if (settings.Environment.Contains(',', StringComparison.Ordinal))
        {
            throw new AgentRefusal("Name one Arcane environment in Settings under Container managers, this host's.");
        }

        var containers = (await docker().InventoryListAsync(ct)).Containers;
        var witness = containers.FirstOrDefault(c => c.State == ContainerState.Running) ?? (containers.Count > 0 ? containers[0] : null)
            ?? throw new AgentRefusal("This host has no container to check Arcane's environment against, so nothing was removed.");

        using var http = new HttpClient(handler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };
        var client = new ArcaneClient(http, new Uri(settings.Url!), settings.Environment, settings.ReadApiKey()!);
        if (!await client.HasContainerAsync(witness.Id, ct))
        {
            throw new AgentRefusal("Arcane's environment doesn't have this host's containers, so nothing was removed. "
                + "Check the environment in Settings under Container managers.");
        }

        await log.WriteLineAsync($"disk.cleanup {what}: asking Arcane.".AsMemory(), ct);
        try
        {
            if (what == DiskCleanups.BuildCache)
            {
                await client.PruneBuildCacheAsync(ct);
                return "Arcane is clearing the unused build cache. Measure again in a few minutes.";
            }

            var freed = await client.PruneImagesAsync(what == DiskCleanups.UnusedImages, ct);
            var images = what == DiskCleanups.UnusedImages ? "unused images" : "untagged leftover images";
            return freed is { } bytes
                ? string.Create(CultureInfo.InvariantCulture, $"Arcane removed the {images} and freed {bytes / (double)(1L << 30):0.0} GB.")
                : $"Arcane removed the {images}.";
        }
        finally
        {
            // Even after a failure some may be gone.
            docker().ForgetDiskUsage();
        }
    }
}
