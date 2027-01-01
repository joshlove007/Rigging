using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Components.Parts;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Framing;
using Rigging.Web.Settings;

namespace Rigging.Web.Vpn;

public enum VpnProblemKind
{
    /// <summary>The VPN container goes out from this network's own address.</summary>
    ExitAtHome,

    /// <summary>An app that used a VPN's network now has its own.</summary>
    Bypass,

    /// <summary>An app has no network: its VPN container restarted, stopped or was recreated.</summary>
    LostNetwork,
}

/// <param name="Container">The app's container, or the VPN's for <see cref="VpnProblemKind.ExitAtHome"/>.</param>
public sealed record VpnProblem(VpnProblemKind Kind, string Container, string Detail)
{
    public bool Leak => Kind is VpnProblemKind.ExitAtHome or VpnProblemKind.Bypass;

    internal string Key => $"{Kind}:{Container}";
}

/// <summary>One host's VPN containers as the page shows them.</summary>
/// <param name="Report">The agent's reading, or null when there's none that still says something.</param>
/// <param name="ReadAt">When <paramref name="Report"/> arrived.</param>
/// <param name="Note">Why the control servers weren't read at all; null otherwise.</param>
public sealed record VpnHost(
    string HostId, string HostName, bool Connected, IReadOnlyList<VpnContainer> Vpns, IReadOnlyList<ContainerInfo> Orphans,
    VpnReport? Report, DateTimeOffset? ReadAt, IReadOnlyList<VpnProblem> Problems, IReadOnlyList<IPAddress> TypedAddresses,
    string? Note);

/// <summary>
/// The VPN containers on every host. Each stored inventory is looked at for who rides which VPN (kept by container name
/// in the settings table, so an app that stops using its VPN is noticed, and a restart of Rigging doesn't forget), for
/// apps left without a network, and, from the agent's reading of gluetun's control server, for a VPN that goes out from
/// this network's own address. New problems are audited, which alerts: a leak always, the rest with the container
/// switch.
/// </summary>
public sealed partial class VpnWatch(
    IServiceScopeFactory scopes, AgentConnections agents, TimeProvider time, ILogger<VpnWatch> log) : IDisposable
{
    public const string LeakAction = "vpn.leak";
    public const string ProblemAction = "vpn.problem";
    public const string ForgottenAction = "vpn.rider.forgotten";
    public const string Actor = "system (VPN)";
    public const string KeyPrefix = "vpn.watch.";

    /// <summary>How old a control server reading may get while nothing about the VPN containers changed.</summary>
    public static readonly TimeSpan ReadEvery = TimeSpan.FromMinutes(5);

    /// <summary>A reading older than this says nothing about now: it's shown as not checked.</summary>
    public static readonly TimeSpan StaleAfter = ReadEvery * 3;

    /// <summary>An app without a network for this long is said; a restart in progress passes first.</summary>
    public static readonly TimeSpan LostFor = TimeSpan.FromMinutes(2);

    /// <summary>The same problem is audited, and alerted, at most once in this long.</summary>
    public static readonly TimeSpan RaiseEvery = TimeSpan.FromHours(1);

    private const int MaxRiders = 100;
    private const int MaxNameLength = 60;

    private readonly SemaphoreSlim _one = new(1, 1);
    private readonly ConcurrentDictionary<string, Live> _hosts = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Task> _reading = new(StringComparer.Ordinal);

    /// <param name="Signature">The gluetun containers as the latest inventory has them.</param>
    /// <param name="ReadFor">The <paramref name="Signature"/> the report was read for; null when one is wanted.</param>
    private sealed record Live(
        InventorySnapshot Snapshot, string Signature, VpnReport? Report = null, string? ReadFor = null,
        DateTimeOffset ReadAt = default, string? Note = null, IReadOnlyList<VpnProblem>? Problems = null);

    internal sealed record Open(DateTimeOffset Since, bool Announced = false);

    /// <param name="Riders">App container name to the name of the VPN container it was last seen using.</param>
    internal sealed record Watch(
        Dictionary<string, string>? Riders = null, Dictionary<string, Open>? Problems = null,
        Dictionary<string, DateTimeOffset>? Raised = null)
    {
        public Dictionary<string, string> Riders { get; init; } = Riders ?? new(StringComparer.Ordinal);

        public Dictionary<string, Open> Problems { get; init; } = Problems ?? new(StringComparer.Ordinal);

        public Dictionary<string, DateTimeOffset> Raised { get; init; } = Raised ?? new(StringComparer.Ordinal);
    }

    public IReadOnlyList<VpnProblem> Problems(string hostId) => _hosts.GetValueOrDefault(hostId)?.Problems ?? [];

    /// <summary>Attention items for a host's VPN problems.</summary>
    public IEnumerable<Issue> Issues(string hostId, string hostName) => Problems(hostId).Select(p => new Issue(
        p.Leak ? Tone.Bad : Tone.Warn,
        $"{hostName}: {Clean(p.Container)} {Words(p.Kind)}", p.Detail, "/vpn", "Open VPN"));

    public static string Words(VpnProblemKind kind) => kind switch
    {
        VpnProblemKind.ExitAtHome => "goes out from your home address",
        VpnProblemKind.Bypass => "no longer goes through its VPN",
        _ => "has no network",
    };

    /// <summary>
    /// Looks at a freshly stored inventory. When a control server reading is due, it's asked for in the background and
    /// looked at again when it arrives.
    /// </summary>
    public async Task ObserveAsync(string hostId, InventorySnapshot snapshot, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var now = time.GetUtcNow();
        var gluetun = VpnContainers.Find(snapshot).Where(c => VpnContainers.IsGluetun(c.Image.Reference)).ToList();
        var signature = string.Join('|', gluetun.Select(c => $"{c.Name}:{c.Id}:{c.State}:{c.Runtime?.StartedAt:O}"));
        var live = _hosts.AddOrUpdate(hostId, _ => new Live(snapshot, signature),
            (_, old) => old.Signature == signature
                ? old with { Snapshot = snapshot }
                // A reading of containers that changed since says nothing about them now.
                : old with { Snapshot = snapshot, Signature = signature, Report = null, ReadFor = null, Note = null });
        await EvaluateAsync(hostId, ct);

        if (gluetun.Count > 0 && (live.ReadFor != signature || now - live.ReadAt >= ReadEvery))
        {
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            if (_reading.TryAdd(hostId, done.Task))
            {
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await ReadAsync(hostId, signature);
                    }
#pragma warning disable CA1031 // Background work: the next inventory tries again.
                    catch (Exception e)
#pragma warning restore CA1031
                    {
                        LogFailed(hostId, e.GetType().Name);
                    }
                    finally
                    {
                        _reading.TryRemove(hostId, out _);
                        done.SetResult();
                    }
                }, CancellationToken.None);
            }
        }
    }

    /// <summary>Ends when the reading under way for the host, if any, has been looked at.</summary>
    internal Task SettledAsync(string hostId) => _reading.GetValueOrDefault(hostId) ?? Task.CompletedTask;

    /// <summary>Makes the next inventory ask for a fresh reading, waiting out one under way.</summary>
    public async Task ForgetReadingAsync(string hostId, CancellationToken ct)
    {
        await SettledAsync(hostId).WaitAsync(ct);
        Change(hostId, live => live with { ReadFor = null });
    }

    // Changes a host's entry without undoing what another thread put there meanwhile. False when it has none, or
    // <paramref name="change"/> gives null.
    private bool Change(string hostId, Func<Live, Live?> change)
    {
        while (_hosts.TryGetValue(hostId, out var live))
        {
            if (change(live) is not { } next)
            {
                return false;
            }

            if (_hosts.TryUpdate(hostId, next, live))
            {
                return true;
            }
        }

        return false;
    }

    // The reading that still says something: recent, from an agent that's connected.
    private VpnReport? Current(string hostId, Live? live) =>
        live?.Report is { } report && agents.IsConnected(hostId) && time.GetUtcNow() - live.ReadAt < StaleAfter ? report : null;

    private async Task ReadAsync(string hostId, string signature)
    {
        VpnReport? report = null;
        string? note = null;
        try
        {
            report = await agents.CallAsync<VpnReport?>(hostId, AgentOps.VpnStatus, null, TimeSpan.FromSeconds(60), CancellationToken.None);
        }
        catch (AgentCallException e)
        {
            note = e.Code == ChannelErrors.OpNotAllowed
                ? "Update this host's agent to see exit countries and check for leaks."
                : AgentMessages.Describe(e.Code);
        }

        // The agent's word: nothing here may be null.
        report = report is { Vpns: { } vpns } ? report with { Vpns = [.. vpns.OfType<VpnReading>()] } : null;

        // Dropped when the containers changed while it was read: the next inventory asks again.
        var at = time.GetUtcNow();
        if (Change(hostId, live => live.Signature == signature
            ? live with { Report = report, ReadFor = signature, ReadAt = at, Note = note }
            : null))
        {
            await EvaluateAsync(hostId, CancellationToken.None);
        }
    }

    // Compares the latest inventory and reading with what was remembered, and audits what started.
    private async Task EvaluateAsync(string hostId, CancellationToken ct)
    {
        await _one.WaitAsync(ct);
        try
        {
            if (!_hosts.TryGetValue(hostId, out var live))
            {
                return;
            }

            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var key = KeyPrefix + hostId;
            // The write lock is taken before the row is read (SQLite's BEGIN IMMEDIATE). _one only holds back this
            // instance, and removing a host doesn't take it: without this the row could be inserted twice, or written
            // back for a host just removed.
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == key, ct);
            var watch = Read(row?.Value);
            var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId).Select(h => new { h.Name, h.Removed }).FirstOrDefaultAsync(ct);
            if (host is null or { Removed: true })
            {
                _hosts.TryRemove(hostId, out _);
                return;
            }

            var typed = await PublicAddressSettings.GetAsync(db, ct);
            var report = Current(hostId, live);
            var vpns = VpnRules.Read(live.Snapshot, report);
            if (row is null && vpns.Count == 0)
            {
                Change(hostId, l => l with { Problems = [] });
                return;
            }

            var now = time.GetUtcNow();
            var found = Find(watch, vpns, live.Snapshot, report, typed);
            Remember(watch, vpns, live.Snapshot);

            var open = new Dictionary<string, Open>(StringComparer.Ordinal);
            var leaks = new List<VpnProblem>();
            var others = new List<VpnProblem>();
            foreach (var problem in found)
            {
                var state = watch.Problems.GetValueOrDefault(problem.Key) ?? new Open(now);
                if (!state.Announced && (problem.Leak || now - state.Since >= LostFor)
                    && !(watch.Raised.TryGetValue(problem.Key, out var raised) && now - raised < RaiseEvery && raised <= now))
                {
                    state = state with { Announced = true };
                    watch.Raised[problem.Key] = now;
                    (problem.Leak ? leaks : others).Add(problem);
                }

                open[problem.Key] = state;
            }

            // With no reading just now, a leak already said stays open rather than being said again when it's read.
            foreach (var (name, state) in watch.Problems)
            {
                if (name.StartsWith($"{VpnProblemKind.ExitAtHome}:", StringComparison.Ordinal) && !open.ContainsKey(name)
                    && vpns.FirstOrDefault(v => $"{VpnProblemKind.ExitAtHome}:{v.Container.Name}" == name) is { } unread
                    && VpnRules.Exit(VpnRules.Reading(report, unread.Container.Name), report, typed).Check == ExitCheck.NotChecked)
                {
                    open[name] = state;
                }
            }

            if (leaks.Count > 0)
            {
                AgentAudit.Add(db, time, Actor, LeakAction, Sentence(host.Name, leaks), null);
            }

            if (others.Count > 0)
            {
                AgentAudit.Add(db, time, Actor, ProblemAction, Sentence(host.Name, others), null);
            }

            foreach (var old in watch.Raised.Where(r => now - r.Value >= RaiseEvery).Select(r => r.Key).ToList())
            {
                watch.Raised.Remove(old);
            }

            if (row is null)
            {
                row = new Setting { Key = key };
                db.Settings.Add(row);
            }

            row.Value = JsonSerializer.Serialize(watch with { Problems = open });
            row.UpdatedAt = now;
            await db.SaveChangesAsync(CancellationToken.None);
            await transaction.CommitAsync(CancellationToken.None);
            Change(hostId, l => l with { Problems = found });
        }
        finally
        {
            _one.Release();
        }
    }

    internal static List<VpnProblem> Find(
        Watch watch, IReadOnlyList<VpnContainer> vpns, InventorySnapshot snapshot, VpnReport? report, IReadOnlyList<IPAddress> typed)
    {
        var found = new List<VpnProblem>();
        foreach (var vpn in vpns)
        {
            var name = vpn.Container.Name;
            var exit = VpnRules.Exit(VpnRules.Reading(report, name), report, typed);
            if (exit.Check == ExitCheck.Home)
            {
                var riding = vpn.Riders.Count == 0 ? ""
                    : $" Apps using its network go out there too: {string.Join(", ", vpn.Riders.Select(r => Clean(r.Name)))}.";
                found.Add(new(VpnProblemKind.ExitAtHome, name, exit.Why + riding));
            }

            found.AddRange(vpn.Riders.Where(r => r.LostNetwork).Select(r => new VpnProblem(VpnProblemKind.LostNetwork, r.Name,
                $"{Clean(name)} restarted or stopped since {Clean(r.Name)} started. Restart the VPN and its apps.")));
        }

        foreach (var (rider, vpn) in watch.Riders)
        {
            if (snapshot.Containers.FirstOrDefault(c => c.Name == rider) is not { State: ContainerState.Running or ContainerState.Restarting, Inspected: true } now)
            {
                continue;
            }

            if (now.Risk.NetworkContainer is null)
            {
                // Became the VPN itself: nothing to say.
                if (vpns.All(v => v.Container.Name != rider))
                {
                    found.Add(new(VpnProblemKind.Bypass, rider,
                        $"It used {Clean(vpn)}'s network and now has its own, so its traffic doesn't go through the VPN."));
                }
            }
            else if (!snapshot.Containers.Any(o => VpnContainers.Joins(now, o)))
            {
                found.Add(new(VpnProblemKind.LostNetwork, rider,
                    $"The container whose network it used ({Clean(vpn)}) was replaced or removed. Redeploy {Clean(rider)}; a restart can't fix this."));
            }
        }

        return found;
    }

    private static void Remember(Watch watch, IReadOnlyList<VpnContainer> vpns, InventorySnapshot snapshot)
    {
        foreach (var vpn in vpns)
        {
            foreach (var rider in vpn.Riders)
            {
                if (watch.Riders.ContainsKey(rider.Name) || watch.Riders.Count < MaxRiders)
                {
                    watch.Riders[rider.Name] = vpn.Container.Name;
                }
            }
        }

        // One that now joins something that isn't a VPN was moved on purpose, not left without one.
        foreach (var c in snapshot.Containers.Where(c => c.Risk.NetworkContainer is not null && watch.Riders.ContainsKey(c.Name)))
        {
            // A joined container that couldn't be inspected might be the VPN, so that says nothing.
            if (snapshot.Containers.Any(o => o.Inspected && VpnContainers.Joins(c, o)) && !vpns.Any(v => v.Riders.Any(r => r.Id == c.Id)))
            {
                watch.Riders.Remove(c.Name);
            }
        }
    }

    /// <summary>Stops expecting <paramref name="rider"/> to use a VPN, when leaving it was meant.</summary>
    public async Task ForgetAsync(string hostId, string rider, Actor actor, CancellationToken ct)
    {
        FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(actor);
        await _one.WaitAsync(ct);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var key = KeyPrefix + hostId;
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == key, ct);
            var watch = Read(row?.Value);
            if (row is null || !watch.Riders.Remove(rider))
            {
                return;
            }

            row.Value = JsonSerializer.Serialize(watch);
            row.UpdatedAt = time.GetUtcNow();
            var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId).Select(h => h.Name).FirstOrDefaultAsync(ct);
            AgentAudit.Add(db, time, actor.Name, ForgottenAction, $"{Clean(rider)} on {host}: no longer expected to use a VPN", actor.Address);
            await db.SaveChangesAsync(CancellationToken.None);
            await transaction.CommitAsync(CancellationToken.None);
        }
        finally
        {
            _one.Release();
        }

        await EvaluateAsync(hostId, ct);
    }

    /// <summary>Every host that has a VPN container, or an app Rigging remembers using one.</summary>
    public async Task<IReadOnlyList<VpnHost>> ListAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var hosts = await db.Hosts.AsNoTracking().Where(h => !h.Removed).ToListAsync(ct);
        var records = await db.Inventories.AsNoTracking().ToDictionaryAsync(r => r.HostId, ct);
        var watches = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(KeyPrefix)).ToDictionaryAsync(s => s.Key, ct);
        var typed = await PublicAddressSettings.GetAsync(db, ct);
        var list = new List<VpnHost>();
        foreach (var host in hosts.OrderBy(h => h.Name, StringComparer.OrdinalIgnoreCase))
        {
            if (!records.TryGetValue(host.Id, out var record) || Snapshot(record.SnapshotJson) is not { } snapshot)
            {
                continue;
            }

            var live = _hosts.GetValueOrDefault(host.Id);
            var report = Current(host.Id, live);
            var vpns = VpnRules.Read(snapshot, report);
            var watch = Read(watches.GetValueOrDefault(KeyPrefix + host.Id)?.Value);
            var problems = Find(watch, vpns, snapshot, report, typed);
            var orphans = VpnRules.Orphans(snapshot);
            if (vpns.Count == 0 && problems.Count == 0 && orphans.Count == 0)
            {
                continue;
            }

            list.Add(new(host.Id, host.Name, agents.IsConnected(host.Id), vpns, orphans, report, report is null ? null : live!.ReadAt,
                problems, typed, live?.Note));
        }

        return list;
    }

    private static InventorySnapshot? Snapshot(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<InventorySnapshot>(json, RiggingJson.Options) is { Containers: not null } s
                && Status.SnapshotCheck.IsComplete(s) ? s : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Sentence(string host, List<VpnProblem> problems) =>
        $"{host}: {string.Join(" ", problems.Take(20).Select(p => $"{Clean(p.Container)} {Words(p.Kind)}. {p.Detail}"))}";

    // Only what Docker allows in a name: a compromised agent isn't Docker, and these go into email and webhooks.
    internal static string Clean(string name)
    {
        var kept = new string([.. name.Where(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-').Take(MaxNameLength)]);
        return kept.Length == 0 ? "a container" : kept;
    }

    private static Watch Read(string? json)
    {
        try
        {
            return json is null ? new() : JsonSerializer.Deserialize<Watch>(json) ?? new();
        }
        catch (JsonException)
        {
            return new();
        }
    }

    public void Dispose() => _one.Dispose();

    [LoggerMessage(LogLevel.Warning, "Reading VPN status from host {HostId} failed: {Error}")]
    private partial void LogFailed(string hostId, string error);
}
