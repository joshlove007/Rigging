namespace Rigging.Contracts;

/// <summary><c>disk.usage</c>. Without <paramref name="Force"/> the agent may answer with what it measured in the last day.</summary>
public sealed record DiskUsageArgs(bool Force = false);

/// <summary>What Docker's images, volumes and build cache take on a host (<c>GET /system/df</c>).</summary>
/// <param name="MeasuredAt">Null when there are no figures.</param>
/// <param name="UnusedImages">The biggest images no container uses, at most 100.</param>
/// <param name="LargestVolumes">The biggest volumes, at most 100.</param>
/// <param name="Blocked">The host's Docker socket proxy doesn't let the agent read it (<see cref="SocketProxyRules.DiskUsage"/>).</param>
/// <param name="Problem">Why it couldn't be measured, in words for the page.</param>
/// <param name="Measuring">Docker is still at it: ask again in a few seconds.</param>
/// <param name="Stale">Measured while a clean-up may still have been removing things.</param>
public sealed record DiskUsageReport(
    DateTimeOffset? MeasuredAt,
    DiskTotal Images,
    DiskTotal Volumes,
    DiskTotal BuildCache,
    IReadOnlyList<DiskImage> UnusedImages,
    IReadOnlyList<DiskVolume> LargestVolumes,
    bool Blocked = false,
    string? Problem = null,
    bool Measuring = false,
    bool Stale = false);

/// <summary>How many of one kind there are and what they take, and how much of that nothing uses.</summary>
public sealed record DiskTotal(int Count, long Bytes, int UnusedCount, long UnusedBytes)
{
    public static DiskTotal None { get; } = new(0, 0, 0, 0);
}

/// <summary>An image no container uses.</summary>
/// <param name="Bytes">What only this image holds, so what removing it frees at least.</param>
/// <param name="Tagged">It still has a name; one without is a leftover of a newer pull or a build.</param>
public sealed record DiskImage(string Name, long Bytes, bool Tagged);

/// <summary>A volume. A value Docker didn't give is null.</summary>
/// <param name="UsedBy">How many containers use it.</param>
/// <param name="Project">The compose project that made it.</param>
public sealed record DiskVolume(string Name, long? Bytes, int? UsedBy, string? Project);

/// <summary>What <c>disk.cleanup</c> can ask Arcane to remove. Never volumes: their data can't be brought back.</summary>
public static class DiskCleanups
{
    public const string DanglingImages = "dangling-images";
    public const string UnusedImages = "unused-images";
    public const string BuildCache = "build-cache";

    public static bool IsKnown(string? what) => what is DanglingImages or UnusedImages or BuildCache;
}

/// <summary><c>disk.cleanup</c>; it answers with a job.</summary>
public sealed record DiskCleanupArgs(string What);
