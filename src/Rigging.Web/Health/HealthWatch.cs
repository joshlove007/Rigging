using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Components.Parts;
using Rigging.Web.Data;
using Rigging.Web.Status;

namespace Rigging.Web.Health;

/// <summary>What's wrong with a container over time, for Attention and alerts.</summary>
public enum HealthProblemKind { CrashLoop, OutOfMemory, Unhealthy, Stopped }

/// <summary>One container's problem right now.</summary>
public sealed record HealthProblem(string HostId, string Container, HealthProblemKind Kind, string Detail);

/// <summary>
/// Health over time (FEAT-009). Each stored inventory is compared with what the earlier ones said about the same
/// containers (by name, so a recreated container keeps its history), kept per host in the settings table so a restart
/// of Rigging doesn't forget it. It finds crash loops (3 restarts in 15 minutes, or restarting on two refreshes in a
/// row), the out-of-memory killer, running containers whose health check has failed for 10 minutes, and containers that
/// Docker couldn't start or that failed and stayed stopped under an <c>on-failure</c> policy (on two refreshes in a
/// row). The problems that start on a host at one refresh are audited together (<see cref="ProblemAction"/>) and alert unless switched off; one ending is audited too, and doesn't
/// alert. Low memory on a host only counts after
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

    /// <summary>Restart counts kept per container, however often it's refreshed by hand.</summary>
    public const int MaxSamples = 30;

    // Container names are the agent's word and go into email and webhooks, so their length and number are capped.
    private const int MaxNameLength = 60;
    private const int MaxListed = 100;

    private readonly ConcurrentDictionary<string, IReadOnlyList<HealthProblem>> _problems = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, int> _lowMemory = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _one = new(1, 1);

    /// <summary>What a host's containers looked like over the last refreshes.</summary>
    internal sealed record HostTrack(Dictionary<string, Track> Containers);

    /// <param name="Restarts">Restart counts seen in the last <see cref="RestartWindow"/>, oldest first.</param>
    /// <param name="Id">The container they were seen on: a new one under the same name starts again.</param>
    /// <param name="Announced">The present problems already audited; one held back by <see cref="RaiseEvery"/> isn't yet.</param>
    internal sealed record Track(
        List<Sample> Restarts, int RestartingRuns = 0, DateTimeOffset? UnhealthySince = null, int StoppedRuns = 0,
        DateTimeOffset? LastFinished = null, List<HealthProblemKind>? Problems = null,
        Dictionary<HealthProblemKind, DateTimeOffset>? Raised = null, string? Id = null, List<HealthProblemKind>? Announced = null)
    {
        public List<HealthProblemKind> Problems { get; init; } = Problems ?? [];

        public List<HealthProblemKind> Announced { get; init; } = Announced ?? [];

        /// <summary>When each problem was last audited, so one that comes and goes doesn't alert every few minutes.</summary>
        public Dictionary<HealthProblemKind, DateTimeOffset> Raised { get; init; } = Raised ?? [];
    }

    internal sealed record Sample(DateTimeOffset At, int Count);

    /// <summary>The problems found on the host's last refresh.</summary>
    public IReadOnlyList<HealthProblem> Problems(string hostId) => _problems.GetValueOrDefault(hostId) ?? [];

    /// <summary>Whether the host's memory was low on its last two readings in a row.</summary>
    public bool MemoryConfirmed(string hostId) => _lowMemory.GetValueOrDefault(hostId) >= 2;

    /// <summary>
    /// Attention items for a host's container problems, each linking to the app the container is part of, or to the host
    /// when <paramref name="apps"/> doesn't have it.
    /// </summary>
    /// <param name="quieted">Containers of apps an admin quieted: not listed.</param>
    public IEnumerable<Issue> Issues(string hostId, string hostName, IReadOnlySet<string>? quieted = null, IEnumerable<AppRow>? apps = null) =>
        Problems(hostId).Where(p => quieted?.Contains(p.Container) != true).Select(p =>
        {
            var app = apps?.FirstOrDefault(a => a.Status.HostId == hostId && a.Containers.Any(c => Clean(c.Name) == p.Container));
            return new Issue(
                p.Kind is HealthProblemKind.CrashLoop or HealthProblemKind.OutOfMemory ? Tone.Bad : Tone.Warn,
                $"{hostName}: {p.Container} {Words(p.Kind)}", p.Detail,
                app is null ? Links.Host(hostId) : Links.App(hostId, app.Status.AppId),
                app is null ? "Open host" : "Open app")
            {
                Trouble = app is null ? null : new(hostId, app.Status.AppId,
                    app.Containers.First(c => Clean(c.Name) == p.Container).Name.TrimStart('/'), $"{p.Container} {Words(p.Kind)}. {p.Detail}"),
            };
        });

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
            var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId).Select(h => new { h.Name, h.Removed }).FirstOrDefaultAsync(ct);
            if (host is { Removed: true })
            {
                return;
            }

            var hostName = host?.Name ?? hostId;
            var now = time.GetUtcNow();
            var after = new Dictionary<string, Track>(StringComparer.Ordinal);
            var found = new List<HealthProblem>();
            var started = new List<HealthProblem>();
            var steps = snapshot.Containers.Select(container =>
            {
                var earlier = before.Containers.GetValueOrDefault(container.Name);
                var (track, problems) = Step(earlier, container, now);
                return (Container: container, Earlier: earlier, Track: track, Problems: problems);
            }).ToList();
            // Running and passing its check, with no failure waiting to be old enough to say and no restart lately: a
            // crash loop's running moment isn't a recovery.
            var well = steps.Where(s => s.Container is { State: ContainerState.Running, Health: HealthState.None or HealthState.Healthy }
                    && s.Problems.All(p => p.Kind == HealthProblemKind.OutOfMemory)
                    && s.Earlier is not { RestartingRuns: > 0 }
                    && (s.Track.Restarts.Count == 0 || s.Track.Restarts[^1].Count == s.Track.Restarts[0].Count))
                .Select(s => s.Container.Name).ToHashSet(StringComparer.Ordinal);
            var fresh = steps.Where(s => s.Problems.Any(p => s.Earlier?.Problems.Contains(p.Kind) != true))
                .Select(s => s.Container.Name).ToHashSet(StringComparer.Ordinal);
            var quieted = await QuietedAsync(db, hostId, hostName, snapshot, well, fresh, now, ct);
            foreach (var (container, earlier, track, problems) in steps)
            {
                var name = Clean(container.Name);
                var announced = (earlier?.Announced ?? []).Where(k => problems.Any(p => p.Kind == k)).ToList();
                foreach (var problem in problems)
                {
                    found.Add(new(hostId, name, problem.Kind, problem.Detail));
                    // Held back while it was alerted within the hour, then said if it's still there.
                    // Nothing is sent about a quieted app.
                    if (!quieted.Contains(container.Name) && !announced.Contains(problem.Kind)
                        && !(track.Raised.TryGetValue(problem.Kind, out var raised) && now - raised < RaiseEvery && raised <= now))
                    {
                        track.Raised[problem.Kind] = now;
                        announced.Add(problem.Kind);
                        started.Add(found[^1]);
                    }
                }

                foreach (var gone in (earlier?.Announced ?? []).Except(problems.Select(p => p.Kind)))
                {
                    AgentAudit.Add(db, time, Actor, ClearedAction, $"{hostName}: {name} no longer {Gone(gone)}.", null);
                }

                after[container.Name] = track with { Announced = announced };
            }

            // One entry, so one alert, per host and refresh: a full disk can take every container down at once.
            if (started.Count > 0)
            {
                AgentAudit.Add(db, time, Actor, ProblemAction, Started(hostName, started), null);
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

    // The containers of the host's quieted apps, after ending the quiet of those that recovered or where something that
    // was fine broke. It happens here, on every inventory, so it doesn't wait for anyone to look. A container that was
    // down and is well again is struck off the quiet's list, so its next failure counts as something breaking.
    private static async Task<HashSet<string>> QuietedAsync(
        RiggingDb db, string hostId, string hostName, InventorySnapshot snapshot, HashSet<string> well, HashSet<string> fresh,
        DateTimeOffset now, CancellationToken ct)
    {
        var quiet = await QuietApps.ListAsync(db, ct);
        var containers = new HashSet<string>(StringComparer.Ordinal);
        foreach (var app in AppGrouping.Group(snapshot))
        {
            if (!quiet.TryGetValue((hostId, app.Id), out var down))
            {
                continue;
            }

            var finished = StatusColumns.FinishedSteps(app.Containers, new HashSet<string>(StringComparer.Ordinal));
            var counted = app.Containers.Except(finished).ToList();
            var broke = counted.Any(c => !down.Contains(AppGrouping.ContainerName(c)) && (QuietApps.IsDown(c) || fresh.Contains(c.Name)));
            var still = counted.Where(c => !well.Contains(c.Name)).Select(AppGrouping.ContainerName).Where(down.Contains).ToList();
            var recovered = down.Count > 0 && still.Count == 0;
            if (broke || recovered)
            {
                var why = broke ? "had something else break" : "is running again";
                await QuietApps.ShowAsync(db, hostId, app.Id, $"{app.Name} on {hostName} {why}", Actor, null, ct);
            }
            else
            {
                if (still.Count < down.Count)
                {
                    await QuietApps.NarrowAsync(db, hostId, app.Id, still, now, ct);
                }

                containers.UnionWith(app.Containers.Select(c => c.Name));
            }
        }

        return containers;
    }

    /// <summary>The audit sentence for what started on a host. The count comes first, as the alert cuts long lists.</summary>
    private static string Started(string hostName, List<HealthProblem> started)
    {
        if (started is [var only])
        {
            return $"{hostName}: {only.Container} {Words(only.Kind)}. {only.Detail}";
        }

        var containers = started.GroupBy(p => p.Container, StringComparer.Ordinal)
            .Select(g => $"{g.Key} {string.Join(" and ", g.Select(p => Words(p.Kind)))}").ToList();
        var count = containers.Count == 1 ? "" : string.Create(CultureInfo.InvariantCulture, $"{containers.Count} containers need attention: ");
        var more = containers.Count <= MaxListed ? "" : string.Create(CultureInfo.InvariantCulture, $" and {containers.Count - MaxListed} more");
        return $"{hostName}: {count}{string.Join(", ", containers.Take(MaxListed))}{more}.";
    }

    // Only what Docker allows in a name: a compromised agent isn't Docker.
    private static string Clean(string name)
    {
        var kept = new string([.. name.Where(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-').Take(MaxNameLength)]);
        return kept.Length == 0 ? "a container" : kept;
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
        // A different container under the same name (compose recreates them) starts again, though what was already
        // alerted for the name stays quiet.
        var same = before is { Id: { } id } && id != container.Id ? null : before;
        var restarts = (same?.Restarts ?? []).Where(s => now - s.At <= RestartWindow && s.At <= now).ToList();
        if (runtime is not null)
        {
            // Docker sets the count back to 0 when someone starts the container by hand.
            if (restarts.Count > 0 && runtime.RestartCount < restarts[^1].Count)
            {
                restarts.Clear();
            }

            // Only the latest reading of an unchanged count matters: it stays in the window longest.
            if (restarts.Count > 0 && runtime.RestartCount == restarts[^1].Count)
            {
                restarts.RemoveAt(restarts.Count - 1);
            }

            restarts.Add(new(now, runtime.RestartCount));
            if (restarts.Count > MaxSamples)
            {
                restarts.RemoveRange(0, restarts.Count - MaxSamples);
            }
        }

        var inWindow = restarts.Count > 0 ? restarts[^1].Count - restarts[0].Count : 0;
        var restartingRuns = container.State == ContainerState.Restarting ? (same?.RestartingRuns ?? 0) + 1 : 0;
        if (inWindow >= RestartsForLoop || restartingRuns >= 2)
        {
            problems.Add((HealthProblemKind.CrashLoop, inWindow >= RestartsForLoop
                ? string.Create(CultureInfo.InvariantCulture, $"Docker restarted it {inWindow} times in the last 15 minutes. Its logs say why.")
                : "It was restarting on two checks in a row. Its logs say why."));
        }

        var running = container.State == ContainerState.Running;
        var carried = !container.Inspected && !running;
        var finished = runtime?.FinishedAt ?? (carried ? same?.LastFinished : null);
        var outOfMemory = runtime is { OomKilled: true } || (carried && same?.Problems.Contains(HealthProblemKind.OutOfMemory) == true);
        if (outOfMemory && finished is { } stop && now - stop < OomShownFor)
        {
            problems.Add((HealthProblemKind.OutOfMemory, string.Create(CultureInfo.InvariantCulture,
                $"The system stopped it at {stop.UtcDateTime:yyyy-MM-dd HH:mm} UTC because it ran out of memory. Give it a higher memory limit, or the host more memory.")));
        }

        // Only a running container's health counts: Docker marks a stopped or paused one unhealthy. An inspect that
        // timed out says nothing about health, so what was true stays true.
        DateTimeOffset? unhealthySince = !running ? null
            : container.Health == HealthState.Unhealthy ? same?.UnhealthySince ?? now
            : !container.Inspected && container.Health == HealthState.Unknown ? same?.UnhealthySince
            : null;
        if (unhealthySince is { } since && now - since >= UnhealthyFor)
        {
            problems.Add((HealthProblemKind.Unhealthy, string.Create(CultureInfo.InvariantCulture,
                $"Its health check has failed for {(int)(now - since).TotalMinutes} minutes.")));
        }

        // Docker restarts an "always" container after anything but a deliberate stop, so a stopped one was someone's
        // choice, unless Docker says it couldn't start it. Exit 137 or 143 (killed or terminated) is what a stop leaves
        // under on-failure.
        var down = container.State is ContainerState.Exited or ContainerState.Dead;
        var onFailure = container.RestartPolicy.StartsWith("on-failure", StringComparison.Ordinal);
        var notStarted = runtime is { StartFailed: true } && (down || container.State == ContainerState.Created)
            && (onFailure || container.RestartPolicy is "always" or "unless-stopped");
        var failed = down && onFailure && container.ExitCode is { } code && code is not (0 or 137 or 143);
        var stoppedRuns = carried ? same?.StoppedRuns ?? 0
            : notStarted || failed ? (same?.StoppedRuns ?? 0) + 1
            : 0;
        if (stoppedRuns >= 2)
        {
            problems.Add((HealthProblemKind.Stopped, notStarted
                ? "Docker couldn't start it, often because of a missing folder or a port already taken. docker inspect says why."
                : failed
                    ? string.Create(CultureInfo.InvariantCulture, $"It stopped (exit code {container.ExitCode}) and Docker didn't start it again, though its restart policy is on-failure.")
                    : "It stopped and Docker didn't start it again."));
        }

        var track = new Track(restarts, restartingRuns, unhealthySince, stoppedRuns, finished ?? same?.LastFinished,
            [.. problems.Select(p => p.Item1)],
            (before?.Raised ?? []).Where(r => now - r.Value < RaiseEvery).ToDictionary(r => r.Key, r => r.Value), container.Id);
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
