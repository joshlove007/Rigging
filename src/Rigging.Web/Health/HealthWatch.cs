using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Components.Parts;
using Rigging.Web.Data;

namespace Rigging.Web.Health;

/// <summary>What's wrong with a container over time, for Attention and alerts.</summary>
public enum HealthProblemKind { CrashLoop, OutOfMemory, Unhealthy, Stopped }

/// <summary>One container's problem right now.</summary>
public sealed record HealthProblem(string HostId, string Container, HealthProblemKind Kind, string Detail);

/// <summary>
/// Health over time (FEAT-009). Each stored inventory is compared with what the earlier ones said about the same
/// containers (by name, so a recreated container keeps its history), kept per host in the settings table so a restart
/// of Rigging doesn't forget it. It finds crash loops (3 restarts in 15 minutes, or restarting on two refreshes in a
/// row), the out-of-memory killer, health checks failing for 10 minutes, and containers stopped though their restart
/// policy says they should run (on two refreshes in a row). A problem starting is audited (<see cref="ProblemAction"/>)
/// and alerts unless switched off; one ending is audited too, and doesn't alert. Low memory on a host only counts after
/// two low readings in a row (<see cref="MemoryConfirmed"/>).
/// </summary>
public sealed class HealthWatch(IServiceScopeFactory scopes, TimeProvider time) : IDisposable
{
    public const string ProblemAction = "health.problem";
    public const string ClearedAction = "health.problem.cleared";
    public const string Actor = "system (health)";
    public const string KeyPrefix = "health.watch.";
    public static readonly TimeSpan RestartWindow = TimeSpan.FromMinutes(15);
    public const int RestartsForLoop = 3;
    public static readonly TimeSpan UnhealthyFor = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan OomShownFor = TimeSpan.FromHours(24);

    /// <summary>The same problem on the same container is audited, and alerted, at most once in this long.</summary>
    public static readonly TimeSpan RaiseEvery = TimeSpan.FromHours(1);

    private readonly ConcurrentDictionary<string, IReadOnlyList<HealthProblem>> _problems = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> _lowMemory = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _one = new(1, 1);

    /// <summary>What a host's containers looked like over the last refreshes.</summary>
    internal sealed record HostTrack(Dictionary<string, Track> Containers);

    /// <param name="Restarts">Restart counts seen in the last <see cref="RestartWindow"/>, oldest first.</param>
    internal sealed record Track(
        List<Sample> Restarts, int RestartingRuns = 0, DateTimeOffset? UnhealthySince = null, int StoppedRuns = 0,
        DateTimeOffset? LastFinished = null, List<HealthProblemKind>? Problems = null,
        Dictionary<HealthProblemKind, DateTimeOffset>? Raised = null)
    {
        public List<HealthProblemKind> Problems { get; init; } = Problems ?? [];

        /// <summary>When each problem was last audited, so one that comes and goes doesn't alert every few minutes.</summary>
        public Dictionary<HealthProblemKind, DateTimeOffset> Raised { get; init; } = Raised ?? [];
    }

    internal sealed record Sample(DateTimeOffset At, int Count);

    /// <summary>The problems found on the host's last refresh.</summary>
    public IReadOnlyList<HealthProblem> Problems(string hostId) => _problems.GetValueOrDefault(hostId) ?? [];

    /// <summary>Whether the host's memory was low on its last two readings in a row.</summary>
    public bool MemoryConfirmed(string hostId) => _lowMemory.GetValueOrDefault(hostId) >= 2;

    /// <summary>Attention items for a host's container problems, each linking to the host.</summary>
    public IEnumerable<Issue> Issues(string hostId, string hostName) => Problems(hostId).Select(p => new Issue(
        p.Kind is HealthProblemKind.CrashLoop or HealthProblemKind.OutOfMemory ? Tone.Bad : Tone.Warn,
        $"{hostName}: {p.Container} {Words(p.Kind)}", p.Detail, Links.Host(hostId), "Open host"));

    public static string Words(HealthProblemKind kind) => kind switch
    {
        HealthProblemKind.CrashLoop => "keeps restarting",
        HealthProblemKind.OutOfMemory => "ran out of memory",
        HealthProblemKind.Unhealthy => "is unhealthy",
        _ => "has stopped",
    };

    /// <summary>Compares a freshly stored inventory with the host's history, and audits what started or ended.</summary>
    public async Task ObserveAsync(string hostId, HostFacts facts, InventorySnapshot snapshot, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(snapshot);
        var low = facts.Health is { } health && HostHealthCheck.Memory(health) is { Tone: Tone.Warn or Tone.Bad };
        _lowMemory[hostId] = low ? Math.Min(_lowMemory.GetValueOrDefault(hostId) + 1, 2) : 0;

        await _one.WaitAsync(ct);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var key = KeyPrefix + hostId;
            var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == key, ct);
            var before = Read(row?.Value);
            var hostName = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId).Select(h => h.Name).FirstOrDefaultAsync(ct) ?? hostId;
            var now = time.GetUtcNow();
            var after = new Dictionary<string, Track>(StringComparer.Ordinal);
            var found = new List<HealthProblem>();
            foreach (var container in snapshot.Containers)
            {
                var (track, problems) = Step(before.Containers.GetValueOrDefault(container.Name), container, now);
                after[container.Name] = track;
                var previous = before.Containers.GetValueOrDefault(container.Name)?.Problems ?? [];
                foreach (var problem in problems)
                {
                    found.Add(new(hostId, container.Name, problem.Kind, problem.Detail));
                    if (!previous.Contains(problem.Kind)
                        && !(track.Raised.TryGetValue(problem.Kind, out var raised) && now - raised < RaiseEvery && raised <= now))
                    {
                        track.Raised[problem.Kind] = now;
                        AgentAudit.Add(db, time, Actor, ProblemAction,
                            $"{hostName}: {container.Name} {Words(problem.Kind)}. {problem.Detail}", null);
                    }
                }

                foreach (var gone in previous.Except(problems.Select(p => p.Kind)))
                {
                    AgentAudit.Add(db, time, Actor, ClearedAction, $"{hostName}: {container.Name} no longer {Gone(gone)}.", null);
                }
            }

            // A container that's gone takes its problems with it, quietly: removing it was someone's choice.
            if (row is null)
            {
                row = new Setting { Key = key };
                db.Settings.Add(row);
            }

            row.Value = JsonSerializer.Serialize(new HostTrack(after));
            row.UpdatedAt = now;
            await db.SaveChangesAsync(CancellationToken.None);
            _problems[hostId] = found;
        }
        finally
        {
            _one.Release();
        }
    }

    private static string Gone(HealthProblemKind kind) => kind switch
    {
        HealthProblemKind.CrashLoop => "keeps restarting",
        HealthProblemKind.OutOfMemory => "shows an out-of-memory stop",
        HealthProblemKind.Unhealthy => "is unhealthy",
        _ => "is stopped",
    };

    /// <summary>One container's next track and its problems now, from its earlier track (null the first time).</summary>
    internal static (Track Track, List<(HealthProblemKind Kind, string Detail)> Problems) Step(Track? before, ContainerInfo container, DateTimeOffset now)
    {
        var problems = new List<(HealthProblemKind, string)>();
        var runtime = container.Runtime;
        var restarts = (before?.Restarts ?? []).Where(s => now - s.At <= RestartWindow && s.At <= now).ToList();
        if (runtime is not null)
        {
            // A lower count means the container was recreated: its history starts again.
            if (restarts.Count > 0 && runtime.RestartCount < restarts[^1].Count)
            {
                restarts.Clear();
            }

            restarts.Add(new(now, runtime.RestartCount));
        }

        var inWindow = restarts.Count > 0 ? restarts[^1].Count - restarts[0].Count : 0;
        var restartingRuns = container.State == ContainerState.Restarting ? (before?.RestartingRuns ?? 0) + 1 : 0;
        if (inWindow >= RestartsForLoop || restartingRuns >= 2)
        {
            problems.Add((HealthProblemKind.CrashLoop, inWindow >= RestartsForLoop
                ? string.Create(CultureInfo.InvariantCulture, $"Docker restarted it {inWindow} times in the last 15 minutes. Its logs say why.")
                : "It was restarting on two checks in a row. Its logs say why."));
        }

        var finished = runtime?.FinishedAt;
        if (runtime is { OomKilled: true } && finished is { } stop && now - stop < OomShownFor)
        {
            problems.Add((HealthProblemKind.OutOfMemory, string.Create(CultureInfo.InvariantCulture,
                $"The system stopped it at {stop.UtcDateTime:yyyy-MM-dd HH:mm} UTC because it ran out of memory. Give it a higher memory limit, or the host more memory.")));
        }

        DateTimeOffset? unhealthySince = container.Health == HealthState.Unhealthy ? before?.UnhealthySince ?? now : null;
        if (unhealthySince is { } since && now - since >= UnhealthyFor)
        {
            problems.Add((HealthProblemKind.Unhealthy, string.Create(CultureInfo.InvariantCulture,
                $"Its health check has failed for {(int)(now - since).TotalMinutes} minutes.")));
        }

        var shouldRun = container.State is ContainerState.Exited or ContainerState.Dead
            && (container.RestartPolicy == "always"
                || (container.RestartPolicy.StartsWith("on-failure", StringComparison.Ordinal) && container.ExitCode is { } code && code != 0));
        var stoppedRuns = shouldRun ? (before?.StoppedRuns ?? 0) + 1 : 0;
        if (stoppedRuns >= 2)
        {
            problems.Add((HealthProblemKind.Stopped, string.Create(CultureInfo.InvariantCulture,
                $"It stopped (exit code {container.ExitCode ?? 0}) and Docker didn't start it again, though its restart policy is {container.RestartPolicy}.")));
        }

        var track = new Track(restarts, restartingRuns, unhealthySince, stoppedRuns, finished ?? before?.LastFinished,
            [.. problems.Select(p => p.Item1)],
            (before?.Raised ?? []).Where(r => now - r.Value < RaiseEvery).ToDictionary(r => r.Key, r => r.Value));
        return (track, problems);
    }

    public void Dispose() => _one.Dispose();

    private static HostTrack Read(string? json)
    {
        try
        {
            return json is null ? new(new(StringComparer.Ordinal)) : JsonSerializer.Deserialize<HostTrack>(json) ?? new(new(StringComparer.Ordinal));
        }
        catch (JsonException)
        {
            return new(new(StringComparer.Ordinal));
        }
    }
}
