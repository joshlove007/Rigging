using System.Net;
using System.Text.Json;
using Rigging.Agent.Docker;
using Rigging.Contracts;

namespace Rigging.Agent.Inventory;

/// <summary>
/// <c>disk.usage</c>: what images, volumes and the build cache take, from Docker's <c>/system/df</c>. Docker walks every
/// volume to size it, which can take minutes, so one measurement runs at a time, in the background, and its answer is kept for a day. Names
/// and sizes only: no volume paths or options, and nothing from the build cache but its size.
/// </summary>
internal sealed partial class AgentOperations
{
    private const int DiskListed = 100;

    private readonly Lock diskLock = new();
    private Task<DiskUsageReport>? measuring;
    private DiskUsageReport? measured;
    private (DiskUsageReport Report, DateTimeOffset At)? failed;
    private int diskGeneration;
    private DateTimeOffset settledAt;

    /// <summary>How long Docker gets to measure.</summary>
    internal TimeSpan DiskLimit { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// How long a failed measurement is the answer. Without it, whoever asked again to hear how it went would start it
    /// over, for as long as their page was open.
    /// </summary>
    internal static readonly TimeSpan DiskRetry = TimeSpan.FromMinutes(10);

    /// <summary>How long one request waits: a longer measurement is asked about again, so it doesn't hold the channel.</summary>
    internal TimeSpan DiskWait { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>How old a measurement may be before it's made again.</summary>
    internal static readonly TimeSpan DiskFresh = TimeSpan.FromHours(24);

    /// <summary>
    /// How long a removal that carries on by itself is given: figures measured in that time are marked as possibly out of
    /// date, and measured again once it has passed.
    /// </summary>
    internal static readonly TimeSpan DiskSettle = TimeSpan.FromMinutes(10);

    public async Task<DiskUsageReport> DiskUsageAsync(bool force, CancellationToken ct)
    {
        Task<DiskUsageReport> task;
        lock (diskLock)
        {
            // While one is running, whoever asks hears about that one, however fresh the last answer is.
            var idle = measuring is not { IsCompleted: false };
            if (!force && idle)
            {
                if (failed is { } bad && time.GetUtcNow() - bad.At < DiskRetry)
                    return Marked(WithLast(bad.Report));
                if (LastDisk() is { } last)
                    return Marked(last);
            }

            if (measuring is null or { IsCompleted: true })
            {
                // Not the caller's token: whoever asks next gets this answer, even if the first one stopped waiting.
                measuring = Task.Run(MeasureDiskAsync, CancellationToken.None);
            }

            task = measuring;
        }

        try
        {
            var report = await task.WaitAsync(DiskWait, time, ct);
            lock (diskLock)
            {
                return Marked(WithLast(report));
            }
        }
        catch (TimeoutException)
        {
            lock (diskLock)
            {
                return Marked((measured ?? NotMeasured(null)) with { Measuring = true });
            }
        }
    }

    public void ForgetDiskUsage(bool stillClearing = false)
    {
        lock (diskLock)
        {
            // A measurement that is running stays the one running, and reads again: Docker only makes one at a time.
            (measured, failed) = (null, null);
            diskGeneration++;
            if (stillClearing)
                settledAt = time.GetUtcNow() + DiskSettle;
        }
    }

    /// <summary>Measures about once a day, so a host's page and Rigging's warning have an answer without anyone waiting.</summary>
    public async Task KeepDiskUsageAsync(CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromMinutes(2), time, ct);
            using var timer = new PeriodicTimer(TimeSpan.FromHours(6), time);
            do
            {
                try
                {
                    await DiskUsageAsync(force: false, ct);
                }
                catch (Exception e) when (e is HttpRequestException or IOException or TimeoutException or JsonException or InvalidDataException)
                {
                    // Docker is away; asked again later.
                }
            }
            while (await timer.WaitForNextTickAsync(ct));
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    // A failure keeps the figures from before on the page. The caller holds diskLock.
    private DiskUsageReport WithLast(DiskUsageReport report) =>
        report.Problem is { } problem && measured is { } old ? old with { Problem = problem } : report;

    private DiskUsageReport Marked(DiskUsageReport report) =>
        report.MeasuredAt < settledAt ? report with { Stale = true } : report;

    // The last good measurement, while it's still fresh: for a day, or until a removal it was made during has had its time.
    // The caller holds diskLock.
    private DiskUsageReport? LastDisk()
    {
        var now = time.GetUtcNow();
        return measured is { } last && now - last.MeasuredAt < DiskFresh && !(last.MeasuredAt < settledAt && now >= settledAt)
            ? last
            : null;
    }

    private async Task<DiskUsageReport> MeasureDiskAsync()
    {
        while (true)
        {
            int generation;
            lock (diskLock)
            {
                generation = diskGeneration;
            }

            var report = await ReadDiskAsync();
            lock (diskLock)
            {
                // Something was removed while this was read: it may count what's gone, so read again.
                if (generation != diskGeneration)
                    continue;
                // A blocked proxy answers at once and may be fixed any moment, so that isn't kept.
                if (!report.Blocked)
                {
                    failed = report.Problem is null ? null : (report, time.GetUtcNow());
                    measured = report.Problem is null ? report : measured;
                }

                return report;
            }
        }
    }

    private async Task<DiskUsageReport> ReadDiskAsync()
    {
        using var limit = new CancellationTokenSource(DiskLimit, time);
        try
        {
            // Without containers: Docker would size each one's writable layer too.
            var usage = await docker.GetJsonAsync("/system/df?type=image&type=volume&type=build-cache", DockerJson.Default.DockerDiskUsage, limit.Token, DiskLimit);
            return usage is null ? NotMeasured("This Docker can't say what it uses.") : Summarize(usage, time.GetUtcNow());
        }
        catch (HttpRequestException e) when (e.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.MethodNotAllowed)
        {
            return NotMeasured(null, blocked: true);
        }
        catch (Exception e) when (e is TimeoutException || (e is OperationCanceledException && limit.IsCancellationRequested))
        {
            return NotMeasured("Docker took too long to measure it. Try again later.");
        }
        catch (Exception e) when (IsItemFailure(e) || e is HttpRequestException or IOException)
        {
            // Docker measures one at a time, and says so with an error.
            return NotMeasured("Docker couldn't measure it just now. Try again in a few minutes.");
        }
    }

    private static DiskUsageReport NotMeasured(string? problem, bool blocked = false) =>
        new(null, DiskTotal.None, DiskTotal.None, DiskTotal.None, [], [], blocked, problem);

    /// <summary>The sums <c>docker system df</c> makes, except that unused images count only what no other image shares.</summary>
    internal static DiskUsageReport Summarize(DockerDiskUsage usage, DateTimeOffset at)
    {
        var images = usage.Images ?? [];
        // -1 means Docker didn't count: then it may be used.
        var unused = images.Where(i => i.Containers == 0).Select(i => new DiskImage(
            ImageName(i),
            i.SharedSize >= 0 ? Math.Max(0, i.Size - i.SharedSize) : 0,
            Tagged(i) is not null)).ToList();

        var volumes = (usage.Volumes ?? []).Select(v => new DiskVolume(
            v.Name ?? "",
            v.UsageData?.Size is >= 0 and { } size ? size : null,
            v.UsageData?.RefCount is >= 0 and { } count ? (int?)Math.Min(count, int.MaxValue) : null,
            v.Labels?.Allowed.GetValueOrDefault("com.docker.compose.project"))).ToList();
        var unusedVolumes = volumes.Where(v => v.UsedBy == 0).ToList();

        var cache = (usage.BuildCache ?? []).Where(c => !c.Shared).ToList();
        var idle = (usage.BuildCache ?? []).Where(c => !c.InUse).ToList();

        return new DiskUsageReport(
            at,
            new DiskTotal(images.Count, Math.Max(0, usage.LayersSize), unused.Count, Sum(unused.Select(i => i.Bytes))),
            new DiskTotal(volumes.Count, Sum(volumes.Select(v => v.Bytes ?? 0)), unusedVolumes.Count, Sum(unusedVolumes.Select(v => v.Bytes ?? 0))),
            new DiskTotal(usage.BuildCache?.Count ?? 0, Sum(cache.Select(c => c.Size)), idle.Count, Sum(cache.Where(c => !c.InUse).Select(c => c.Size))),
            [.. unused.OrderByDescending(i => i.Bytes).ThenBy(i => i.Name, StringComparer.Ordinal).Take(DiskListed)],
            [.. volumes.OrderByDescending(v => v.Bytes ?? -1).ThenBy(v => v.Name, StringComparer.Ordinal).Take(DiskListed)]);

        static long Sum(IEnumerable<long> sizes) => sizes.Aggregate(0L, (total, size) => total + Math.Clamp(size, 0, long.MaxValue - total));

        static string? Tagged(DockerDiskImage image) => image.RepoTags?.FirstOrDefault(t => t != "<none>:<none>");

        static string ImageName(DockerDiskImage image)
        {
            if (Tagged(image) is { } tag)
                return tag;
            // Untagged by a newer pull: the repository it came from still says what it was.
            var repository = image.RepoDigests?.FirstOrDefault(d => !d.StartsWith("<none>", StringComparison.Ordinal))?.Split('@')[0];
            var id = image.Id is { Length: > 19 } full ? full[..19] : image.Id ?? "";
            return repository is null ? id : $"{repository} ({id})";
        }
    }
}
