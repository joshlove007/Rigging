using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Apps;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.HomePort;
using Rigging.Web.Settings;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Status;

/// <summary>The checks that leave the control plane, as delegates so tests can replace them.</summary>
public sealed class StatusProbes
{
    /// <summary>Resolves a public host name; throws <see cref="SocketException"/> when it doesn't resolve.</summary>
    public required Func<string, CancellationToken, Task<IPAddress[]>> ResolveAsync { get; init; }

    /// <summary>Asks the agent on a host (by host id) for the certificate served at a host name, port 443.</summary>
    public required Func<string, string, CancellationToken, Task<CertificateStatus?>> CertificateAsync { get; init; }

    public required Func<string, bool> IsConnected { get; init; }

    /// <summary>Asks the agent on a host (by host id) to check apps' published ports (<c>probe.http</c>).</summary>
    public Func<string, ProbeHttpArgs, CancellationToken, Task<HttpProbeReport?>>? HttpAsync { get; init; }

    public static StatusProbes For(AgentConnections connections)
    {
        ArgumentNullException.ThrowIfNull(connections);
        return new StatusProbes
        {
            ResolveAsync = (name, ct) => Dns.GetHostAddressesAsync(name, ct),
            CertificateAsync = async (hostId, name, ct) =>
                await connections.CallAsync<CertificateStatus?>(hostId, AgentOps.CertStatus, new CertStatusArgs(name, 443), ct),
            IsConnected = connections.IsConnected,
            HttpAsync = async (hostId, args, ct) =>
                await connections.CallAsync<HttpProbeReport?>(hostId, AgentOps.ProbeHttp, args, TimeSpan.FromSeconds(15), ct),
        };
    }
}

/// <summary>
/// Works out the status of every app on every paired host (docs/design.md §6.2): the stored inventories, HomePort's
/// gate apps and tabs, DNS for the apps' addresses and their certificates, asked through a connected agent (the edge
/// host's when it's connected). The result is cached for <see cref="Interval"/> and refreshed on that timer while
/// someone looks at it; an idle Rigging doesn't probe anything.
/// </summary>
public sealed partial class StatusService(
    IServiceScopeFactory scopes,
    StatusProbes probes,
    TimeProvider time,
    ILogger<StatusService> log) : BackgroundService, IAppStatusSource
{
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(60);

    private const int DnsParallelism = 8;
    private const int CertificateParallelism = 4;

    /// <summary>
    /// The least time between two timer rounds that compute. A little under <see cref="Interval"/>, so a round that fires
    /// on time still runs after one that started a moment late.
    /// </summary>
    internal static readonly TimeSpan AutomaticSpacing = Interval - (Interval / 10);

    /// <summary>A timer round never recomputes a report that finished less than this long ago, whoever asked for it.</summary>
    internal static readonly TimeSpan AutomaticGap = Interval / 2;

    private readonly Lock _lock = new();
    private readonly CancellationTokenSource _stop = new();
    private Task<StatusReport>? _running;
    private long _runningChanges;
    private bool _runningRequested;
    private Task<StatusReport>? _next;
    private bool _nextRequested;
    private Computed? _latest;
    private long _changes;
    private long _lastAskedTicks;
    private long _lastAutomaticStartTicks;

    internal TimeSpan DnsTimeout { get; init; } = TimeSpan.FromSeconds(3);

    internal TimeSpan CertificateTimeout { get; init; } = TimeSpan.FromSeconds(10);

    // Above the agent's own limit for a whole round, so its partial answer still arrives.
    internal TimeSpan HttpCheckTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>The timer stops refreshing when nobody has asked for this long.</summary>
    internal TimeSpan IdleAfter { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>The last report, or null before the first one.</summary>
    public StatusReport? Latest => Volatile.Read(ref _latest)?.Report;

    /// <summary>The cached report when it's fresh, otherwise a new one. Counts as someone looking.</summary>
    public async Task<StatusReport> GetAsync(CancellationToken ct)
    {
        MarkAsked();
        return IsFresh(Interval) is { } latest ? latest : await StartOrJoin(requested: true).WaitAsync(ct);
    }

    /// <summary>Something the status depends on changed (a host, its wiring, HomePort's settings): the next ask recomputes.</summary>
    public void MarkStale() => Interlocked.Increment(ref _changes);

    /// <summary>A new report, sharing one that's already being worked out. Counts as someone looking.</summary>
    public Task<StatusReport> RefreshAsync(CancellationToken ct)
    {
        MarkAsked();
        return StartOrJoin(requested: true).WaitAsync(ct);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval, time);
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            await TickAsync(stoppingToken);
        }
    }

    /// <summary>
    /// One timer round. It isn't someone looking: it does nothing once nobody has asked for <see cref="IdleAfter"/>.
    /// Otherwise it computes only when all of these hold, whoever made the latest report:
    /// <list type="bullet">
    /// <item>the last round that computed started at least <see cref="AutomaticSpacing"/> ago;</item>
    /// <item>the latest report finished at least <see cref="AutomaticGap"/> ago, so a round that fires right after a slow
    /// computation (the timer coalesces missed ticks) doesn't redo it, even when something changed meanwhile;</item>
    /// <item>a report someone asked for (even if a round joined that work) is at least an <see cref="Interval"/> old,
    /// unless something it depends on changed.</item>
    /// </list>
    /// It shares work already running. Whatever goes wrong is logged and the next round tries again; only shutdown
    /// stops it.
    /// </summary>
    internal async Task TickAsync(CancellationToken stoppingToken)
    {
        var now = time.GetUtcNow();
        if (now.UtcTicks - Interlocked.Read(ref _lastAskedTicks) > IdleAfter.Ticks
            || now.UtcTicks - Interlocked.Read(ref _lastAutomaticStartTicks) < AutomaticSpacing.Ticks)
        {
            return;
        }

        // The completion gap holds even when something changed meanwhile: a change marked during a slow computation
        // waits for the next round, not the very next tick. (Someone asking still recomputes at once.)
        if (Volatile.Read(ref _latest) is { } latest
            && (now - latest.Report.ComputedAt < AutomaticGap
                || (latest.Changes == Interlocked.Read(ref _changes) && latest.Requested
                    && now - latest.Report.ComputedAt < Interval)))
        {
            return;
        }

        Interlocked.Exchange(ref _lastAutomaticStartTicks, now.UtcTicks);
        try
        {
            await StartOrJoin(requested: false).WaitAsync(stoppingToken);
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && stoppingToken.IsCancellationRequested))
        {
            LogFailed(ex.GetType().Name);
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _stop.CancelAsync();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed: nothing is running any more.
        }

        await base.StopAsync(cancellationToken);
    }

    public override void Dispose()
    {
        _stop.Dispose();
        base.Dispose();
    }

    private void MarkAsked() => Interlocked.Exchange(ref _lastAskedTicks, time.GetUtcNow().UtcTicks);

    /// <summary>The latest report when it's younger than <paramref name="maxAge"/> and nothing it depends on changed.</summary>
    private StatusReport? IsFresh(TimeSpan maxAge) =>
        Volatile.Read(ref _latest) is { } latest && latest.Changes == Interlocked.Read(ref _changes)
            && time.GetUtcNow() - latest.Report.ComputedAt < maxAge
            ? latest.Report
            : null;

    /// <summary>
    /// The report being worked out when nothing changed since it started; otherwise one started after it, shared by
    /// everyone who asks until it starts. A run reads the change counter when it starts, so a change made while it
    /// works always gets a later run. <paramref name="requested"/>: someone asked for it, so the report counts as
    /// requested even when a timer round started the work.
    /// </summary>
    private Task<StatusReport> StartOrJoin(bool requested)
    {
        lock (_lock)
        {
            if (_next is not null)
            {
                _nextRequested |= requested;
                return _next;
            }

            if (_running is null)
            {
                return StartLocked(requested);
            }

            if (_runningChanges == Interlocked.Read(ref _changes))
            {
                _runningRequested |= requested;
                return _running;
            }

            _nextRequested = requested;
            return _next = RunAfterAsync(_running);
        }
    }

    private Task<StatusReport> StartLocked(bool requested)
    {
        var changes = Interlocked.Read(ref _changes);
        _runningChanges = changes;
        _runningRequested = requested;
        // Started on the pool, so its finally (which takes the lock) can't run before this assignment.
        return _running = Task.Run(() => RunAsync(changes), CancellationToken.None);
    }

    private async Task<StatusReport> RunAfterAsync(Task previous)
    {
        // The previous run's failure belongs to its own callers.
        await previous.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        Task<StatusReport> run;
        lock (_lock)
        {
            // Nothing else starts a run while _next is set, and the previous run has cleared _running.
            _next = null;
            run = StartLocked(_nextRequested);
            _nextRequested = false;
        }

        return await run;
    }

    private async Task<StatusReport> RunAsync(long changes)
    {
        StatusReport? report = null;
        try
        {
            report = await ComputeAsync(_stop.Token);
            return report;
        }
        finally
        {
            lock (_lock)
            {
                if (report is not null)
                {
                    Volatile.Write(ref _latest, new Computed(report, changes, _runningRequested));
                }

                _running = null;
                _runningRequested = false;
            }
        }
    }

    internal async Task<StatusReport> ComputeAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var (hosts, inventories, readNotes) = await ReadInventoriesAsync(db, ct);
        var hostIds = hosts.Select(h => h.Id).ToList();
        var expected = await PublicAddressSettings.GetAsync(db, ct);
        var notes = new List<string>(readNotes);

        var (homePort, homePortState) = await ReadHomePortAsync(scope.ServiceProvider, db, ct);
        var wirings = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith("wiring:"))
            .Select(s => new { s.Key, s.Value }).ToListAsync(ct);
        var wiringByKey = wirings.ToDictionary(s => s.Key, s => s.Value, StringComparer.Ordinal);
        // What the inventories and HomePort say on their own: which names to look up, and which apps to check.
        var draft = AppStatusEngine.Compute(inventories, homePort, new Dictionary<string, IReadOnlyList<IPAddress>>(),
            new Dictionary<string, CertificateStatus>(), new StatusOptions(time.GetUtcNow()));
        var names = AppStatusEngine.HostNames(draft);
        var riggedApps = draft
            .Select(a => (a.HostId, a.AppId, Key: Wiring.WiringStore.Key(a.HostId, a.AppId)))
            .Where(a => wiringByKey.ContainsKey(a.Key))
            .DistinctBy(a => (a.HostId, a.AppId))
            .ToDictionary(a => (a.HostId, a.AppId), a => Rigged(wiringByKey[a.Key]));
        var checksTask = CheckAppsAsync(AppChecks.Targets(inventories, draft, homePort, riggedApps, KnownAppIndex.Default), ct);

        var prober = Prober(inventories, hostIds, probes.IsConnected);
        if (names.Count > 0 && prober is null)
        {
            notes.Add("No agent is connected, so certificates weren't checked.");
        }

        var dnsTask = ResolveAllAsync(names, ct);
        var certificatesTask = prober is null
            ? Task.FromResult<IReadOnlyDictionary<string, CertificateStatus>>(new Dictionary<string, CertificateStatus>())
            : ProbeAllAsync(prober, names, ct);
        var dns = await dnsTask;
        var certificates = await certificatesTask;
        var checks = await checksTask;

        var now = time.GetUtcNow();
        var statuses = AppStatusEngine.Compute(
            inventories, homePort, dns, certificates, new StatusOptions(now) { ExpectedPublicAddresses = expected },
            await BackupCoverage.ReadAllAsync(db, ct), checks);
        // First one wins: SnapshotCheck already refuses snapshots whose apps would clash, and one host's odd data must
        // never stop the status of every host.
        var containers = new Dictionary<(string HostId, string AppId), IReadOnlyList<ContainerInfo>>();
        foreach (var inventory in inventories)
        {
            foreach (var app in AppGrouping.Group(inventory.Snapshot))
            {
                containers.TryAdd((inventory.HostId, app.Id), app.Containers);
            }
        }

        var hostNames = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var host in hosts)
        {
            hostNames.TryAdd(host.Id, host.Name);
        }

        var quiet = await QuietApps.ListAsync(db, ct);
        var forCheck = await QuietApps.ForCheckAsync(db, ct);
        var listed = new List<AppRow>();
        foreach (var status in statuses)
        {
            var name = hostNames.GetValueOrDefault(status.HostId, status.HostId);
            var muted = quiet.TryGetValue((status.HostId, status.AppId), out var down);
            // Quieted for the gate or Rigging's check alone, which answers again, so it's listed again next time. HealthWatch
            // sees the containers. One for the check needs an answer, from it or the gate: a round that doesn't ask, or gets
            // nothing back, says nothing.
            if (muted && down!.Count == 0 && homePort is not { GateApps: null }
                && status.Health.Overall is HealthVerdict.Healthy or HealthVerdict.NoCheck
                && (!forCheck.Contains((status.HostId, status.AppId))
                    || status.Health.Gate == GateHealth.Healthy
                    || status.Health.Check is { Outcome: HttpProbeOutcome.Answered, StatusCode: < 500 }))
            {
                await QuietApps.ShowAsync(db, status.HostId, status.AppId, $"{status.Name} on {name} is running again",
                    "system (status)", null, ct);
                muted = false;
            }

            listed.Add(new AppRow(
                status with
                {
                    HostName = name,
                    Quiet = muted,
                    // A rigged app is meant to be up.
                    StoppedOnPurpose = status.StoppedOnPurpose && !wiringByKey.ContainsKey(Wiring.WiringStore.Key(status.HostId, status.AppId)),
                },
                name, containers.GetValueOrDefault((status.HostId, status.AppId)) ?? []));
        }

        var rows = listed
            .OrderBy(r => r.Status.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.HostName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        var gateRoutes = homePort?.GateApps?.Select(g => (g.Host, g.PathPrefix)).Distinct().Count();
        return new StatusReport(now, rows, hosts.Count, homePortState, notes, gateRoutes);
    }

    /// <summary>
    /// The host whose agent checks certificates: the edge host when it's connected (it sees what the gate serves),
    /// otherwise any connected host; null when none is.
    /// </summary>
    internal static string? Prober(IEnumerable<HostInventory> inventories, IEnumerable<string> hostIds, Func<string, bool> isConnected) =>
        inventories.Where(i => i.IsEdgeHost).Select(i => i.HostId).Concat(hostIds).FirstOrDefault(isConnected);

    /// <summary>The paired hosts (by name), the inventories that could be read, and a note for each one that couldn't.</summary>
    internal static async Task<(IReadOnlyList<(string Id, string Name)> Hosts, IReadOnlyList<HostInventory> Inventories, IReadOnlyList<string> Notes)>
        ReadInventoriesAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var hosts = (await db.Hosts.AsNoTracking().Where(h => !h.Removed).OrderBy(h => h.Name)
            .Select(h => new { h.Id, h.Name }).ToListAsync(ct)).Select(h => (h.Id, h.Name)).ToList();
        var hostIds = hosts.Select(h => h.Id).ToList();
        var records = await db.Inventories.AsNoTracking().Where(i => hostIds.Contains(i.HostId))
            .ToDictionaryAsync(i => i.HostId, StringComparer.Ordinal, ct);
        var wirings = await HostWirings.GetAllAsync(db, ct);

        var notes = new List<string>();
        var inventories = new List<HostInventory>();
        foreach (var host in hosts)
        {
            if (!records.TryGetValue(host.Id, out var record))
            {
                notes.Add($"{host.Name} hasn't reported its containers yet.");
                continue;
            }

            if (ReadSnapshot(record.SnapshotJson) is not { } snapshot)
            {
                notes.Add($"Rigging couldn't read the containers {host.Name} reported last.");
                continue;
            }

            var wiring = wirings.GetValueOrDefault(host.Id) ?? HostWiring.None;
            inventories.Add(new HostInventory(host.Id, snapshot, wiring.Addresses, wiring.RunsEdge, wiring.EdgeContainer));

            // A network in public space with no container on it shows on no app, so it's said here.
            var attached = snapshot.Containers.SelectMany(c => c.Networks).Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
            notes.AddRange(PublicSubnets.Find(snapshot.Networks, wiring.Addresses)
                .Where(p => !attached.Contains(p.Network))
                .Select(p => $"On {host.Name}, Docker network {p.Network} uses {p.Subnet}, which is public internet address space. " +
                    $"{PublicSubnets.Impact(p)}."));
        }

        return (hosts, inventories, notes);
    }

    /// <summary>The stored snapshot, or null when it isn't JSON or lacks a field the status needs.</summary>
    internal static InventorySnapshot? ReadSnapshot(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<InventorySnapshot>(json, RiggingJson.Options) is { } snapshot
                && SnapshotCheck.IsComplete(snapshot)
                ? snapshot
                : null;
        }
        catch (Exception e) when (e is JsonException or NotSupportedException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>Every portal's gate apps and tabs together. Ids from the second portal on are offset so they stay unique.</summary>
    internal static async Task<(HomePortSnapshot?, HomePortState)> ReadHomePortAsync(
        IServiceProvider services, RiggingDb db, CancellationToken ct)
    {
        var portals = (await Portals.ListAsync(db, services.GetRequiredService<IDataProtectionProvider>(), ct))
            .Where(p => p.Url is not null).ToList();
        if (portals.Count == 0)
        {
            return (null, HomePortState.NotConfigured);
        }

        // An empty token makes the client answer "No HomePort token is set." without sending anything.
        var client = services.GetRequiredService<HomePortClient>();
        var snapshots = new List<HomePortSnapshot>();
        foreach (var portal in portals)
        {
            snapshots.Add(await client.FetchAsync(portal.Url!, portal.Token ?? "", ct));
        }

        var snapshot = Merge(portals, snapshots);
        return (snapshot, new HomePortState(true, HomePortCheck.Problem(snapshot)));
    }

    private const int PortalIdSpace = 10_000_000;

    internal static HomePortSnapshot Merge(IReadOnlyList<Portal> portals, IReadOnlyList<HomePortSnapshot> snapshots)
    {
        if (snapshots.Count == 1)
        {
            return snapshots[0];
        }

        var bad = snapshots.Select((s, i) => (s, i)).FirstOrDefault(p => p.s.Problem is not null);
        // A portal that couldn't be read leaves the whole list unknown, so nothing is wrongly shown as unrouted.
        return new(
            snapshots.All(s => s.GateApps is not null)
                ? [.. snapshots.SelectMany((s, i) => s.GateApps!.Select(a => a with { Id = a.Id + (i * PortalIdSpace), OtherPortal = i > 0 }))]
                : null,
            snapshots.All(s => s.Tabs is not null)
                ? [.. snapshots.SelectMany((s, i) => s.Tabs!.Select(t => t with
                {
                    Id = t.Id + (i * PortalIdSpace),
                    GatedAppId = t.GatedAppId + (i * PortalIdSpace),
                }))]
                : null,
            snapshots[0].FetchedAt,
            bad.s is null ? null : $"{portals[bad.i].Name}: {bad.s.Problem}",
            bad.s?.ProblemCode,
            snapshots.All(s => s.TabsNotOffered));
    }

    private static RiggedApp Rigged(string? wiring)
    {
        try
        {
            var record = wiring is null ? null : JsonSerializer.Deserialize<Wiring.WiringRecord>(wiring);
            return new(record?.HealthPath, record?.Upstream);
        }
        catch (JsonException)
        {
            return new(null);
        }
    }

    // One request per connected host. An older agent, a slow one or a failed call leaves its apps unchecked.
    private async Task<IReadOnlyDictionary<(string HostId, string AppId), AppCheck>> CheckAppsAsync(
        IReadOnlyList<AppCheckTarget> targets, CancellationToken ct)
    {
        var result = new ConcurrentDictionary<(string HostId, string AppId), AppCheck>();
        if (probes.HttpAsync is not { } ask)
        {
            return result;
        }

        await Task.WhenAll(targets.GroupBy(t => t.HostId).Where(g => probes.IsConnected(g.Key)).Select(async host =>
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(HttpCheckTimeout);
            try
            {
                var args = new ProbeHttpArgs([.. host.Select(t => t.Target)]);
                var report = await ask(host.Key, args, timeout.Token).WaitAsync(timeout.Token);
                // Only answers to what was asked count, whatever the agent sent.
                foreach (var answer in report?.Answers ?? [])
                {
                    if (answer is { Target: not null } && answer.Outcome != HttpProbeOutcome.NotPublished
                        && (answer.Outcome != HttpProbeOutcome.Answered || answer.StatusCode is >= 100 and <= 599)
                        && host.FirstOrDefault(t => t.Target == answer.Target) is { } asked)
                    {
                        result[(asked.HostId, asked.AppId)] = new AppCheck(answer.Target.Port, answer.Target.Path, answer.Outcome,
                            answer.StatusCode, answer.Milliseconds);
                    }
                }
            }
            catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                // Not checked.
            }
        }));
        return result;
    }

    private async Task<IReadOnlyDictionary<string, IReadOnlyList<IPAddress>>> ResolveAllAsync(IReadOnlyList<string> names, CancellationToken ct)
    {
        var result = new ConcurrentDictionary<string, IReadOnlyList<IPAddress>>(StringComparer.Ordinal);
        await Parallel.ForEachAsync(names, new ParallelOptions { MaxDegreeOfParallelism = DnsParallelism, CancellationToken = ct },
            async (name, token) =>
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(DnsTimeout);
                try
                {
                    result[name] = await probes.ResolveAsync(name, timeout.Token).WaitAsync(timeout.Token);
                }
                catch (SocketException e) when (e.SocketErrorCode is SocketError.HostNotFound or SocketError.NoData)
                {
                    result[name] = [];
                }
                catch (Exception e) when (e is not OperationCanceledException || !token.IsCancellationRequested)
                {
                    // Timed out or failed for another reason: "not checked" rather than a guess.
                }
            });
        return result;
    }

    private async Task<IReadOnlyDictionary<string, CertificateStatus>> ProbeAllAsync(
        string prober, IReadOnlyList<string> names, CancellationToken ct)
    {
        var result = new ConcurrentDictionary<string, CertificateStatus>(StringComparer.Ordinal);
        await Parallel.ForEachAsync(names, new ParallelOptions { MaxDegreeOfParallelism = CertificateParallelism, CancellationToken = ct },
            async (name, token) =>
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeout.CancelAfter(CertificateTimeout);
                try
                {
                    if (await probes.CertificateAsync(prober, name, timeout.Token).WaitAsync(timeout.Token) is { } certificate)
                    {
                        result[name] = certificate;
                    }
                }
                catch (Exception e) when (e is not OperationCanceledException || !token.IsCancellationRequested)
                {
                    // The agent couldn't answer in time, or failed: "not checked".
                }
            });
        return result;
    }

    [LoggerMessage(LogLevel.Warning, "Working out the app status failed: {Error}")]
    private partial void LogFailed(string error);

    /// <summary>A report, the change count it was computed from, and whether someone asked for it.</summary>
    private sealed record Computed(StatusReport Report, long Changes, bool Requested);
}
