namespace Rigging.Contracts;

/// <summary><c>stats.app</c>: one compose project, or one container that isn't part of one.</summary>
public sealed record AppStatsArgs(string? Project = null, string? Container = null);

/// <summary>What the app's running containers use right now.</summary>
/// <param name="Blocked">The host's Docker socket proxy doesn't let the agent read it (<see cref="SocketProxyRules.Stats"/>).</param>
/// <param name="Omitted">Running containers beyond the ones asked about, so the page can say it isn't the whole app.</param>
public sealed record AppStatsReport(IReadOnlyList<ContainerStats> Containers, bool Blocked = false, int Omitted = 0);

/// <summary>One running container. A value Docker didn't give is null, never zero.</summary>
/// <param name="CpuPercent">Its share of the whole host's processors, 0 to 100.</param>
/// <param name="MemoryBytes">What it holds, without the file cache, as <c>docker stats</c> counts it.</param>
/// <param name="MemoryLimitBytes">Its memory limit; the host's memory when it has none.</param>
public sealed record ContainerStats(string Name, double? CpuPercent, long? MemoryBytes, long? MemoryLimitBytes);
