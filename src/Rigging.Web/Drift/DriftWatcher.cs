using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.DnsRecords;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Network;
using Rigging.Web.ReverseProxies;
using Rigging.Web.Settings;
using Rigging.Web.Wiring;

namespace Rigging.Web.Drift;

/// <summary>
/// Drift (FEAT-011): every <see cref="Interval"/>, reads back what Rigging set up (each wiring's DNS record, reverse
/// proxy rule and HomePort route and tab, the DNS records Rigging made and its port forwards) and says what isn't as it
/// left it. It only reads: nothing is changed unless an admin presses "Put it back", which makes the missing thing again
/// with the same guarded write that made it, or "Keep the change", which only stops listing it. What can't be read says
/// nothing either way. A change that lasts <see cref="DriftRules.AlertAfter"/> is audited and alerted once.
/// </summary>
public sealed partial class DriftWatcher : BackgroundService
{
    public const string StateKey = "drift.state";
    public const string FoundAction = "drift.found";
    public const string ClearedAction = "drift.cleared";
    public const string KeptAction = "drift.kept";
    public const string PutBackAction = "drift.putback";
    public const string Actor = "system (drift)";
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(15);

    /// <summary>Reading DSM's rules signs in there, and DSM logs each sign-in, so the schedule does that less often.</summary>
    public static readonly TimeSpan ProxyInterval = TimeSpan.FromHours(1);

    private const int MaxListed = 20;
    private const string RiggedForward = "router.forward.saved.result";
    private static readonly TimeSpan AgentTimeout = TimeSpan.FromSeconds(60);

    private readonly IServiceScopeFactory _scopes;
    private readonly AgentConnections _agents;
    private readonly Hosts _hosts;
    private readonly DnsService _dns;
    private readonly RoutesService _routes;
    private readonly NetworkService _network;
    private readonly WirePipeline _pipeline;
    private readonly IDataProtectionProvider _protection;
    private readonly TimeProvider _time;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<DriftWatcher> _log;

    private readonly SemaphoreSlim _checking = new(1, 1);
    private readonly SemaphoreSlim _state = new(1, 1);
    private readonly SemaphoreSlim _acting = new(1, 1);
    private readonly HashSet<string> _gone = new(StringComparer.Ordinal);
    private readonly HashSet<string> _relearn = new(StringComparer.Ordinal);
    private readonly HashSet<string> _deleted = new(StringComparer.Ordinal);
    private DateTimeOffset? _proxiesReadAt;

    public DriftWatcher(
        IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, DnsService dns, RoutesService routes,
        NetworkService network, WirePipeline pipeline, IDataProtectionProvider protection, TimeProvider time,
        IHostApplicationLifetime lifetime, ILogger<DriftWatcher> log)
    {
        ArgumentNullException.ThrowIfNull(pipeline);
        ArgumentNullException.ThrowIfNull(network);
        (_scopes, _agents, _hosts, _dns, _routes, _network) = (scopes, agents, hosts, dns, routes, network);
        (_pipeline, _protection, _time, _lifetime, _log) = (pipeline, protection, time, lifetime, log);
        pipeline.Changed += OnRun;
        network.ForwardDeleted += OnForwardDeleted;
        dns.RecordDeleted += OnRecordDeleted;
        routes.RuleDeleted += OnRuleDeleted;
    }

    internal TimeSpan FirstDelay { get; init; } = TimeSpan.FromMinutes(1);

    internal sealed record State(DateTimeOffset? CheckedAt, Dictionary<string, Tracked> Items);

    private sealed record Wired(string Key, string HostId, string AppId, string Json, WiringRecord Record);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(FirstDelay, _time, stoppingToken);
            while (!stoppingToken.IsCancellationRequested)
            {
                await CheckQuietlyAsync(stoppingToken);
                await Task.Delay(Interval, _time, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>What isn't as Rigging left it, as of the last check, the serious ones first.</summary>
    public async Task<IReadOnlyList<DriftFinding>> ListAsync(CancellationToken ct)
    {
        await using var scope = _scopes.CreateAsyncScope();
        var state = await ReadAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), ct);
        return [.. state.Items.Values.Where(t => t.Listed).Select(t => t.Finding!)
            .OrderByDescending(f => f.Serious).ThenBy(f => f.Title, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>One check, now, of everything.</summary>
    public Task CheckAsync(CancellationToken ct) => CheckAsync(scheduled: false, ct);

    /// <param name="scheduled">A check nobody asked for leaves DSM alone if it was read within <see cref="ProxyInterval"/>.</param>
    internal async Task CheckAsync(bool scheduled, CancellationToken ct)
    {
        await _checking.WaitAsync(ct);
        try
        {
            HashSet<string> gone;
            lock (_gone)
            {
                gone = new(_gone, StringComparer.Ordinal);
            }

            HashSet<string> deleted;
            lock (_deleted)
            {
                deleted = new(_deleted, StringComparer.Ordinal);
            }

            await using var scope = _scopes.CreateAsyncScope();
            var services = scope.ServiceProvider;
            var db = services.GetRequiredService<RiggingDb>();
            var wired = await WiringsAsync(db, ct);
            HashSet<string> relearn;
            lock (_relearn)
            {
                relearn = new(_relearn, StringComparer.Ordinal);
            }

            var before = (await ReadAsync(db, ct)).Items;
            Relearn(before, relearn);
            foreach (var key in gone)
            {
                before.Remove(key);
            }

            var observed = new List<Observation>();
            var read = new HashSet<string>(StringComparer.Ordinal);
            var now = _time.GetUtcNow();

            await ReadDnsAsync(wired, before, observed, read, now, ct);
            // Rules that aren't read are carried over as they were.
            if (!scheduled || _proxiesReadAt is not { } last || now - last >= ProxyInterval)
            {
                await ReadProxiesAsync(wired, before, observed, read, now, ct);
                _proxiesReadAt = now;
            }

            await ReadHomePortAsync(services, db, wired, before, observed, read, now, ct);
            await ReadForwardsAsync(db, before, observed, read, now, ct);
            await StoreAsync(db, wired, observed, read, relearn, deleted, now, ct);
            lock (_relearn)
            {
                _relearn.ExceptWith(relearn);
            }

            lock (_gone)
            {
                _gone.ExceptWith(gone);
            }
        }
        finally
        {
            _checking.Release();
        }
    }

    /// <summary>
    /// "Keep the change": stops listing it until it changes once more. A changed gate route or tab is remembered as it is
    /// now.
    /// </summary>
    public async Task<bool> KeepAsync(string key, Actor actor, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(actor);
        // Never while something is being put back, so a kept change can't be undone by a press already on its way.
        await _acting.WaitAsync(ct);
        try
        {
            return await KeepListedAsync(key, actor, ct);
        }
        finally
        {
            _acting.Release();
        }
    }

    private async Task<bool> KeepListedAsync(string key, Actor actor, CancellationToken ct)
    {
        await _state.WaitAsync(ct);
        try
        {
            await using var scope = _scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var state = await ReadAsync(db, ct);
            if (state.Items.GetValueOrDefault(key) is not { Listed: true } item)
            {
                return false;
            }

            state.Items[key] = item with { Kept = item.Print, Seen = item.Now ?? item.Seen, Announced = null };
            AgentAudit.Add(db, _time, actor.Name, KeptAction, $"Kept: {item.Finding!.Title}.", actor.Address);
            await WriteAsync(db, state, ct);
            return true;
        }
        finally
        {
            _state.Release();
        }
    }

    /// <summary>
    /// "Put it back": makes a missing DNS record, reverse proxy rule or port forward again, as it was when Rigging last saw
    /// it. It looks again first, so nothing is made over something that came back or took its place, and only what's still
    /// listed is made: a page opened before "Keep the change" can't undo it.
    /// </summary>
    public async Task<(bool Ok, string Message)> PutBackAsync(string key, Actor actor, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(actor);
        await _acting.WaitAsync(ct);
        try
        {
            await CheckAsync(ct);
            await using var scope = _scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var state = await ReadAsync(db, ct);
            if (state.Items.GetValueOrDefault(key) is not { Listed: true, Print: "gone", Finding: { CanPutBack: true } finding } item
                // DSM's rule in front of Caddy is made from Caddy's route as it is now; the rest as they were last seen.
                || (key.StartsWith("front|", StringComparison.Ordinal) ? item.Now : item.Seen) is not { } seen)
            {
                return (false, "It isn't missing any more, or Rigging can't make it again. Look at the list again.");
            }

            // Never into an unrig: it would make again what's just being taken away.
            var record = item.Owner is { } owner ? await WiringStore.GetAsync(db, owner, ct) : null;
            if (item.Owner is not null && (record is null || record.Unwire is not null
                || _pipeline.Get(finding.HostId!, finding.AppId!) is { Finished: false }))
            {
                return (false, "This app is being rigged or unrigged. Try again once that's finished.");
            }

            var (ok, message) = key[..key.IndexOf('|', StringComparison.Ordinal)] switch
            {
                "dns" when record?.Dns is { } dns => await PutBackDnsAsync(dns, seen, actor, ct),
                "proxy" or "front" when record?.Proxy is not null => await PutBackProxyAsync(db, item.Owner!, record, seen, actor, ct),
                "forward" => await PutBackForwardAsync(finding.HostId!, seen, actor, ct),
                _ => (false, "Rigging can't make that again."),
            };
            AgentAudit.Add(db, _time, actor.Name, PutBackAction, $"Put back asked: {finding.Title}. {message}", actor.Address);
            await db.SaveChangesAsync(CancellationToken.None);
            if (ok)
            {
                // A forward made again has a new id, so the old one is only forgotten.
                if (key.StartsWith("forward|", StringComparison.Ordinal))
                {
                    await ForgetAsync(key, CancellationToken.None);
                }

                await CheckAsync(ct);
            }

            return (ok, message);
        }
        finally
        {
            _acting.Release();
        }
    }

    private async Task<(bool Ok, string Message)> PutBackDnsAsync(WiringDns made, Seen seen, Actor actor, CancellationToken ct)
    {
        var change = await _dns.CreateAsync(made.HostId, made.Name, seen.Target!, actor, ct);
        return change.State is DnsStates.Applied or DnsStates.Unchanged
            ? (true, $"Made {made.Name} again, pointing at {seen.Target}.")
            : (false, change.Message ?? "The record couldn't be made.");
    }

    private async Task<(bool Ok, string Message)> PutBackProxyAsync(
        RiggingDb db, string owner, WiringRecord record, Seen seen, Actor actor, CancellationToken ct)
    {
        var made = record.Proxy!;
        var name = seen.Name ?? record.AppName;
        name = name.EndsWith(" (Rigging)", StringComparison.Ordinal) ? name[..^" (Rigging)".Length] : name;
        var change = await _routes.SaveRuleAsync(made.HostId,
            new ProxySaveArgs(seen.Connection, record.Address, seen.Scheme!, seen.Host!, seen.Port, name,
                Front: seen.Connection == EdgeNames.ConnectionId ? true : null), actor, CancellationToken.None);
        if (!change.Ok)
        {
            return (false, change.Message);
        }

        if (await WiringStore.GetAsync(db, owner, ct) is { Proxy: { } still } latest && still == made)
        {
            await WiringStore.SaveAsync(db, owner, latest with { Proxy = made with { ConnectionId = change.ConnectionId, RuleId = change.Id } },
                isNew: false, actor.Name, actor.Address, "wiring.wire", CancellationToken.None);
        }

        return (true, change.Message);
    }

    private async Task<(bool Ok, string Message)> PutBackForwardAsync(string hostId, Seen seen, Actor actor, CancellationToken ct)
    {
        await using var scope = _scopes.CreateAsyncScope();
        var host = await _hosts.GetAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), hostId, ct);
        if (host is null || seen is not { Forward: { } forward, Connection: { } connection })
        {
            return (false, "That router connection is gone.");
        }

        var router = new RouterChoice(hostId, host.Name, connection, seen.ConnectionName ?? "router");
        var change = await _network.SaveAsync(router, null, forward, confirmed: false, actor, CancellationToken.None);
        return change.State is RouterStates.Applied or RouterStates.Unchanged
            ? (true, change.Message ?? $"Made \"{forward.Name}\" again.")
            : (false, change.Message ?? "The router didn't take it.");
    }

    private async Task<List<Wired>> WiringsAsync(RiggingDb db, CancellationToken ct)
    {
        var hosts = (await _hosts.ListAsync(db, ct)).Select(h => h.Id).ToHashSet(StringComparer.Ordinal);
        var settings = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith("wiring:"))
            .Select(s => new { s.Key, s.Value }).ToListAsync(ct);
        var wired = new List<Wired>();
        foreach (var setting in settings)
        {
            // wiring:<host id>:<app id>; app ids have colons of their own.
            if (setting.Key.Split(':', 3) is [_, var hostId, var appId] && hosts.Contains(hostId)
                && setting.Value is { } json && ReadRecord(json) is { } record)
            {
                wired.Add(new(setting.Key, hostId, appId, json, record));
            }
        }

        return wired;

        static WiringRecord? ReadRecord(string json)
        {
            try
            {
                return JsonSerializer.Deserialize<WiringRecord>(json);
            }
            catch (JsonException)
            {
                return null;
            }
        }
    }

    private async Task ReadDnsAsync(
        List<Wired> wired, Dictionary<string, Tracked> before, List<Observation> observed, HashSet<string> read, DateTimeOffset now,
        CancellationToken ct)
    {
        var zones = (await _dns.ZonesAsync(ct)).Where(z => !z.Zone.EndsWith(".duckdns.org", StringComparison.OrdinalIgnoreCase)).ToList();
        var records = new Dictionary<string, IReadOnlyList<DnsRecordInfo>>(StringComparer.Ordinal);
        foreach (var zone in zones)
        {
            var view = await _dns.ListAsync(zone.Host.Id, zone.Zone, ct);
            if (view.Problem is null)
            {
                records[zone.Zone] = view.Records;
                read.Add(DriftRules.DnsSource(zone.Zone));
            }
        }

        var made = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in wired)
        {
            if (item.Record.Dns is not { } dns)
            {
                continue;
            }

            var key = DriftRules.DnsKey(dns.Name, dns.Type);
            made.Add(key);
            var zone = dns.Zone ?? zones.Where(z => dns.Name.EndsWith("." + z.Zone, StringComparison.Ordinal))
                .MaxBy(z => z.Zone.Length)?.Zone;
            if (zone is not null && records.TryGetValue(zone, out var listed))
            {
                observed.Add(DriftRules.Dns(dns, zone, listed, before.GetValueOrDefault(key)?.Seen, item.Key, item.HostId, item.AppId, now));
            }
        }

        foreach (var (zone, listed) in records)
        {
            foreach (var record in listed.Where(r => r.Owner == DnsRecordOwner.RiggingChangedElsewhere))
            {
                if (!made.Contains(DriftRules.DnsKey(record.FullName, record.Type)))
                {
                    observed.Add(DriftRules.ChangedRecord(zone, record, now));
                }
            }
        }
    }

    private async Task ReadProxiesAsync(
        List<Wired> wired, Dictionary<string, Tracked> before, List<Observation> observed, HashSet<string> read, DateTimeOffset now,
        CancellationToken ct)
    {
        // DSM is only signed in to on hosts where a wiring has a rule there.
        foreach (var onHost in wired.Where(w => w.Record.Proxy is { RuleId: not null }).GroupBy(w => w.Record.Proxy!.HostId))
        {
            if (!_agents.IsConnected(onHost.Key))
            {
                continue;
            }

            ProxyRuleList reply;
            try
            {
                reply = await _agents.AskAsync<ProxyRuleList>(onHost.Key, AgentOps.ProxyRules, null, ct, AgentTimeout);
            }
            catch (AgentCallException)
            {
                continue;
            }

            // A proxy that couldn't be read would look like one with no rules.
            if (reply.Problems.Count > 0)
            {
                continue;
            }

            read.Add(DriftRules.ProxySource(onHost.Key, null));
            read.UnionWith(reply.Addresses.Keys.Select(id => DriftRules.ProxySource(onHost.Key, id)));
            foreach (var item in onHost)
            {
                var made = item.Record.Proxy!;
                if (made.ConnectionId is null || reply.Addresses.ContainsKey(made.ConnectionId))
                {
                    var seen = before.GetValueOrDefault(DriftRules.ProxyKey(made.HostId, item.Record.Address))?.Seen;
                    observed.Add(DriftRules.Proxy(made, item.Record.Address, reply.Rules, seen, item.Key, item.AppId, now));
                    if (DriftRules.Front(made, item.Record.Address, reply, item.Key, item.AppId, now) is { } front)
                    {
                        observed.Add(front);
                    }
                }
            }
        }
    }

    private async Task ReadHomePortAsync(
        IServiceProvider services, RiggingDb db, List<Wired> wired, Dictionary<string, Tracked> before, List<Observation> observed,
        HashSet<string> read, DateTimeOffset now, CancellationToken ct)
    {
        var rigged = wired.Where(w => !w.Record.OwnerRef.StartsWith(WirePipeline.DnsOnlyRef, StringComparison.Ordinal)
            && w.Record.Unwire is null);
        foreach (var onPortal in rigged.GroupBy(w => w.Record.Portal))
        {
            var connection = onPortal.Key is null or Portals.DefaultId ? await HomePortSettings.GetAsync(db, _protection, ct)
                : await Portals.GetAsync(db, _protection, onPortal.Key, ct) is { } other ? new HomePortConnection(other.Url, other.Token)
                : new HomePortConnection(null, null);
            if (connection is not { Url: { } url, Token: { } token })
            {
                continue;
            }

            var snapshot = await services.GetRequiredService<HomePortClient>().FetchAsync(url, token, ct);
            if (snapshot.GateApps is { } gateApps)
            {
                read.Add(DriftRules.GateSource(onPortal.Key));
                foreach (var item in onPortal.Where(w => w.Record.Gated))
                {
                    var was = before.GetValueOrDefault(DriftRules.GateKey(item.Record.OwnerRef));
                    if (DriftRules.Gate(item.Record, gateApps, was, item.Key, item.HostId, item.AppId, now) is { } found)
                    {
                        observed.Add(found);
                    }
                }
            }

            if (snapshot.Tabs is { } tabs)
            {
                read.Add(DriftRules.TabSource(onPortal.Key));
                foreach (var item in onPortal)
                {
                    var was = before.GetValueOrDefault(DriftRules.TabKey(item.Record.OwnerRef));
                    if (DriftRules.Tab(item.Record, tabs, was, item.Key, item.HostId, item.AppId, now) is { } found)
                    {
                        observed.Add(found);
                    }
                }
            }
        }
    }

    private async Task ReadForwardsAsync(
        RiggingDb db, Dictionary<string, Tracked> before, List<Observation> observed, HashSet<string> read, DateTimeOffset now,
        CancellationToken ct)
    {
        // The router is only asked once Rigging has made a forward.
        if (!before.Values.Any(t => t.Source.StartsWith("forward:", StringComparison.Ordinal))
            && !await db.Audit.AnyAsync(a => a.Action == RiggedForward, ct))
        {
            return;
        }

        foreach (var host in (await _hosts.ListAsync(db, ct)).Where(h => h.Connected))
        {
            try
            {
                var found = await _agents.AskAsync<RouterOverview>(host.Id, AgentOps.RouterOverview, new RouterArgs(ListOnly: true), ct);
                // What was on a router connection that's since been removed is forgotten.
                var prefix = DriftRules.ForwardSource(host.Id, "");
                read.UnionWith(before.Values.Select(t => t.Source)
                    .Where(s => s.StartsWith(prefix, StringComparison.Ordinal) && !found.Connections.Any(c => s == prefix + c.Id)));
                foreach (var router in found.Connections)
                {
                    var overview = await _agents.AskAsync<RouterOverview>(
                        host.Id, AgentOps.RouterOverview, new RouterArgs(router.Id), ct, AgentTimeout);
                    if (overview.Problem is null)
                    {
                        read.Add(DriftRules.ForwardSource(host.Id, router.Id));
                        observed.AddRange(DriftRules.Forwards(host.Id, router.Id, router.Name, overview.Forwards, before, now));
                    }
                }
            }
            catch (AgentCallException)
            {
                // An old or busy agent can't say right now.
            }
        }
    }

    private async Task StoreAsync(
        RiggingDb db, List<Wired> wired, List<Observation> observed, HashSet<string> read, HashSet<string> relearn,
        HashSet<string> deleted, DateTimeOffset now, CancellationToken ct)
    {
        await _state.WaitAsync(ct);
        try
        {
            // A wiring that changed while it was read, or is being rigged or unrigged, says nothing this time.
            var latest = (await WiringsAsync(db, ct)).ToDictionary(w => w.Key, StringComparer.Ordinal);
            var busy = latest.Values
                .Where(w => _pipeline.Get(w.HostId, w.AppId) is { Finished: false } || w.Record.Unwire is not null
                    || !wired.Any(b => b.Key == w.Key && b.Json == w.Json))
                .Select(w => w.Key).ToHashSet(StringComparer.Ordinal);
            var owners = latest.Keys.ToHashSet(StringComparer.Ordinal);
            var state = await ReadAsync(db, ct);
            Relearn(state.Items, relearn);
            lock (_gone)
            {
                observed.RemoveAll(o => _gone.Contains(o.Key));
                foreach (var key in _gone)
                {
                    state.Items.Remove(key);
                }
            }

            observed.RemoveAll(o => o.Owner is { } owner && (busy.Contains(owner) || !owners.Contains(owner)));
            var (items, started, ended) = DriftRules.Merge(state.Items, observed, read, owners, busy, now);
            KeepDeleted(items, observed, deleted);
            if (started.Count > 0)
            {
                AgentAudit.Add(db, _time, Actor, FoundAction, Sentence(started), null);
            }

            foreach (var title in ended.Take(MaxListed))
            {
                AgentAudit.Add(db, _time, Actor, ClearedAction, $"Over: {title}.", null);
            }

            await WriteAsync(db, new(now, items), CancellationToken.None);
        }
        finally
        {
            _state.Release();
        }
    }

    // Missing because it was deleted on Rigging's own pages: kept like that, so it isn't listed. One deleted before
    // this check started, and looked at by it, is done with either way.
    private void KeepDeleted(Dictionary<string, Tracked> items, List<Observation> observed, HashSet<string> deleted)
    {
        lock (_deleted)
        {
            foreach (var key in _deleted)
            {
                if (items.GetValueOrDefault(key) is { Print: "gone" } item)
                {
                    items[key] = item with { Kept = item.Print, Announced = null };
                }
            }

            _deleted.ExceptWith(observed.Select(o => o.Key).Where(deleted.Contains));
        }
    }

    // Rigging's own words and names; the alert quotes them.
    private static string Sentence(IReadOnlyList<DriftFinding> started) =>
        string.Join("; ", started.Take(MaxListed).Select(f => f.Title))
        + (started.Count > MaxListed ? $"; and {started.Count - MaxListed} more." : ".");

    private async Task ForgetAsync(string key, CancellationToken ct)
    {
        lock (_gone)
        {
            _gone.Add(key);
        }

        await _state.WaitAsync(ct);
        try
        {
            await using var scope = _scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var state = await ReadAsync(db, ct);
            if (state.Items.Remove(key))
            {
                await WriteAsync(db, state, ct);
            }
        }
        finally
        {
            _state.Release();
        }
    }

    private static async Task<State> ReadAsync(RiggingDb db, CancellationToken ct)
    {
        var stored = await db.Settings.AsNoTracking().Where(s => s.Key == StateKey).Select(s => s.Value).FirstOrDefaultAsync(ct);
        try
        {
            return stored is null || JsonSerializer.Deserialize<State>(stored) is not { Items: { } items } state
                ? new(null, new(StringComparer.Ordinal))
                : state with { Items = new(items, StringComparer.Ordinal) };
        }
        catch (JsonException)
        {
            return new(null, new(StringComparer.Ordinal));
        }
    }

    // Saves the audit entries added before it too.
    private async Task WriteAsync(RiggingDb db, State state, CancellationToken ct)
    {
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == StateKey, ct);
        if (row is null)
        {
            row = new Setting { Key = StateKey };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize(state);
        row.UpdatedAt = _time.GetUtcNow();
        await db.SaveChangesAsync(ct);
    }

    private async Task CheckQuietlyAsync(CancellationToken ct)
    {
        try
        {
            await CheckAsync(scheduled: true, ct);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            LogFailed(_log, exception.GetType().Name);
        }
    }

    // Rigging changing its own gate route or tab isn't drift, so after a run the next check learns them afresh. One
    // already listed keeps what it was, so a run that didn't touch it can't hide it; the app is then looked at again.
    private void OnRun(WireRun run)
    {
        if (!run.Finished || _lifetime.ApplicationStopping.IsCancellationRequested)
        {
            return;
        }

        lock (_relearn)
        {
            _relearn.Add(WiringStore.Key(run.HostId, run.AppId));
        }

        var stopping = _lifetime.ApplicationStopping;
        _ = Task.Run(async () =>
        {
            try
            {
                if ((await ListAsync(stopping)).Any(f => f.HostId == run.HostId && f.AppId == run.AppId))
                {
                    await CheckAsync(stopping);
                }
            }
            catch (Exception exception) when (exception is OperationCanceledException or ObjectDisposedException)
            {
                // Rigging is stopping.
            }
            catch (Exception exception)
            {
                LogFailed(_log, exception.GetType().Name);
            }
        }, CancellationToken.None);
    }

    private static void Relearn(Dictionary<string, Tracked> items, HashSet<string> owners)
    {
        foreach (var (key, item) in items.ToList())
        {
            if (item is { Owner: { } owner, Finding: null, Seen: not null } && owners.Contains(owner)
                && (key.StartsWith("gate|", StringComparison.Ordinal) || key.StartsWith("tab|", StringComparison.Ordinal)))
            {
                items[key] = item with { Seen = null };
            }
        }
    }

    // A forward deleted from Rigging's own page isn't drift.
    private void OnForwardDeleted(string hostId, string connectionId, string id)
    {
        var key = DriftRules.ForwardKey(hostId, connectionId, id);
        lock (_gone)
        {
            _gone.Add(key);
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await ForgetAsync(key, CancellationToken.None);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                LogFailed(_log, exception.GetType().Name);
            }
        }, CancellationToken.None);
    }

    private void OnRecordDeleted(string name, string type) => Deleted(DriftRules.DnsKey(name, type));

    private void OnRuleDeleted(string hostId, string address)
    {
        Deleted(DriftRules.ProxyKey(hostId, address));
        Deleted(DriftRules.FrontKey(hostId, address));
    }

    private void Deleted(string key)
    {
        lock (_deleted)
        {
            _deleted.Add(key);
        }
    }

    public override void Dispose()
    {
        _pipeline.Changed -= OnRun;
        _network.ForwardDeleted -= OnForwardDeleted;
        _dns.RecordDeleted -= OnRecordDeleted;
        _routes.RuleDeleted -= OnRuleDeleted;
        _checking.Dispose();
        _state.Dispose();
        _acting.Dispose();
        base.Dispose();
    }

    [LoggerMessage(LogLevel.Warning, "The drift check failed: {Error}")]
    private static partial void LogFailed(ILogger logger, string error);
}
