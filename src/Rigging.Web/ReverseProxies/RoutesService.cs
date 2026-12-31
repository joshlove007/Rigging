using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Auth;
using Rigging.Web.Agents;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.DnsRecords;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.ReverseProxies;

/// <summary>A reverse proxy rule and the host whose agent reaches that proxy.</summary>
public sealed record HostProxyRule(string HostId, string HostName, ProxyRule Rule);

public sealed record ProxyRulesView(IReadOnlyList<HostProxyRule> Rules, IReadOnlyList<string> Problems);

/// <summary>Rigging's own Caddy on a connected host.</summary>
public sealed record HostEdge(string HostId, string HostName, EdgeStatus Status);

/// <summary>One step a request takes. <see cref="Kind"/> is <c>dns</c>, <c>proxy</c> or <c>container</c>.</summary>
/// <param name="Via">Who does it: the DNS provider, the proxy, or the host.</param>
public sealed record RouteHop(string Kind, string Via, string Label, string? Target);

/// <summary>A name and the chain behind it; <see cref="AppId"/> is the app it ends at, when Rigging can tell.</summary>
public sealed record NameRoute(string Name, IReadOnlyList<RouteHop> Hops, string? HostId, string? AppId, string? AppName);

public sealed record RouteList(IReadOnlyList<NameRoute> Routes, IReadOnlyList<string> Notes);

/// <summary>
/// The reverse proxy rules (Synology DSM and Rigging's own Caddy, through the agents) and each name's chain: DNS record,
/// proxies and container.
/// Rigging only changes rules it made, and every change is audited.
/// </summary>
public sealed class RoutesService(
    IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, DnsService dns, StatusService status,
    TimeProvider time)
{
    private static readonly TimeSpan ProxyTimeout = TimeSpan.FromSeconds(60);

    /// <summary>A rule an admin removed on the Reverse proxy page: its host id and the name it was for.</summary>
    public event Action<string, string>? RuleDeleted;

    public async Task<ProxyRulesView> ListRulesAsync(CancellationToken ct)
    {
        var (rules, problems, _) = await ReadRulesAsync(ct);
        return new(rules, problems);
    }

    /// <summary>Adds an HTTPS rule for a name on a host's reverse proxy, or changes the one Rigging made for it.</summary>
    public Task<ProxyChange> SaveRuleAsync(string hostId, ProxySaveArgs rule, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(rule);
        return ChangeAsync(hostId, AgentOps.ProxySave, rule, "proxy.rule.saved",
            $"{rule.SourceHost} to {rule.DestinationScheme}://{rule.DestinationHost}:{rule.DestinationPort}", actor, ct);
    }

    /// <summary>Removes a listed rule Rigging made, as asked for on the Reverse proxy page.</summary>
    public async Task<ProxyChange> DeleteRuleAsync(HostProxyRule listed, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(listed);
        var change = await DeleteRuleAsync(listed.HostId, listed.Rule.ConnectionId, listed.Rule.Id, actor, ct);
        if (change.Ok)
        {
            RuleDeleted?.Invoke(listed.HostId, listed.Rule.SourceHost);
        }

        return change;
    }

    /// <summary>Removes a rule Rigging made, by id or else by the name it's for.</summary>
    public Task<ProxyChange> DeleteRuleAsync(
        string hostId, string? connectionId, string? id, Actor actor, CancellationToken ct, string? sourceHost = null) =>
        ChangeAsync(hostId, AgentOps.ProxyDelete, new ProxyDeleteArgs(connectionId, id, sourceHost), "proxy.rule.removed",
            id ?? sourceHost ?? "", actor, ct);

    /// <summary>Rigging's own Caddy on each connected host whose agent knows it.</summary>
    public async Task<IReadOnlyList<HostEdge>> ListEdgesAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var edges = await Task.WhenAll((await hosts.ListAsync(db, ct)).Where(h => h.Connected).Select(async host =>
        {
            try
            {
                return new HostEdge(host.Id, host.Name,
                    await agents.AskAsync<EdgeStatus>(host.Id, AgentOps.EdgeStatus, null, ct, ProxyTimeout));
            }
            catch (AgentCallException)
            {
                // An older agent has no Caddy, and one that can't answer is said elsewhere.
                return null;
            }
        }));
        return [.. edges.OfType<HostEdge>()];
    }

    /// <summary>Starts setting up Rigging's Caddy on a host, or updating it.</summary>
    public async Task<EdgeStatus> DeployEdgeAsync(string hostId, Actor actor, string? sessionId, CancellationToken ct)
    {
        // Setting it up, or starting a stopped one again, opens a way into the host: Sensitive installs. Updating a running
        // one keeps the same ports. Asked of the agent now, not taken from the page.
        await using (var scope = scopes.CreateAsyncScope())
        {
            var confirm = scope.ServiceProvider.GetRequiredService<IConfirmCheck>();
            if (!await IsEdgeRunningAsync(hostId, ct) && !await confirm.AllowsAsync(sessionId, ConfirmGroup.Installs, ct))
            {
                return Failed("Confirm it's you first: setting up Caddy opens a way into this host.");
            }
        }

        return await ChangeEdgeAsync(hostId, AgentOps.EdgeDeploy, "proxy.caddy.deploy", actor, ct);
    }

    private static EdgeStatus Failed(string why) => new(EdgeStates.Failed, why, 443, null, null, null, [], false, []);

    private async Task<bool> IsEdgeRunningAsync(string hostId, CancellationToken ct)
    {
        try
        {
            return (await agents.AskAsync<EdgeStatus>(hostId, AgentOps.EdgeStatus, null, ct, ProxyTimeout)).State == EdgeStates.Running;
        }
        catch (AgentCallException)
        {
            return false;
        }
    }

    /// <summary>Starts removing Rigging's Caddy, with its routes and certificates.</summary>
    public Task<EdgeStatus> RemoveEdgeAsync(string hostId, Actor actor, CancellationToken ct) =>
        ChangeEdgeAsync(hostId, AgentOps.EdgeRemove, "proxy.caddy.remove", actor, ct);

    private async Task<EdgeStatus> ChangeEdgeAsync(string hostId, string op, string action, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await hosts.GetAsync(db, hostId, ct) is not { } host)
        {
            return Failed("There's no such host.");
        }

        var on = AgentAudit.Agent(host.Name, host.Id);
        // Recorded before it's sent: the agent finishes a change even if this request is cancelled.
        AgentAudit.Add(db, time, actor.Name, action, $"asked on {on}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        EdgeStatus result;
        try
        {
            result = await agents.AskAsync<EdgeStatus>(host.Id, op, null, ct, ProxyTimeout);
        }
        catch (AgentCallException e)
        {
            result = Failed(e.Code == ChannelErrors.OpNotAllowed
                ? "Update this host's agent to use Rigging's Caddy."
                : AgentMessages.Describe(e.Code));
        }

        var refused = result.Problem ?? (result.State == EdgeStates.Failed ? result.Message : null);
        AgentAudit.Add(db, time, actor.Name, refused is null ? $"{action}.result" : $"{action}.failed",
            $"{refused ?? result.State} on {on}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        status.MarkStale();
        return result;
    }

    /// <summary>Every name Rigging can see and what's behind it.</summary>
    public async Task<RouteList> ListRoutesAsync(CancellationToken ct)
    {
        var notes = new List<string>();
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var list = await hosts.ListAsync(db, ct);
        var hostNames = list.ToDictionary(h => h.Id, h => h.Name, StringComparer.Ordinal);
        var records = await db.Inventories.AsNoTracking().ToDictionaryAsync(i => i.HostId, StringComparer.Ordinal, ct);
        var wirings = await HostWirings.GetAllAsync(db, ct);
        var inventories = new List<HostInventory>();
        foreach (var host in list)
        {
            if (records.TryGetValue(host.Id, out var record) && StatusService.ReadSnapshot(record.SnapshotJson) is { } snapshot)
            {
                var wiring = wirings.GetValueOrDefault(host.Id) ?? HostWiring.None;
                inventories.Add(new(host.Id, snapshot, wiring.Addresses, wiring.RunsEdge, wiring.EdgeContainer));
            }
        }

        var apps = inventories.SelectMany(h => AppGrouping.Group(h.Snapshot).Select(a => new HostedApp(h, a))).ToList();
        var index = new StatusOptions(time.GetUtcNow()).Index;

        var (homePort, state) = await StatusService.ReadHomePortAsync(scope.ServiceProvider, db, ct);
        if (state.Problem is { } problem)
        {
            notes.Add(problem);
        }

        var gates = homePort?.GateApps ?? [];
        var gateApps = Matched(EndpointMatcher.Match(apps, gates, index));

        var (rules, ruleProblems, addresses) = await ReadRulesAsync(ct);
        notes.AddRange(ruleProblems);
        // A proxy's destination is matched like a route: by host address and published port. Its localhost is itself.
        var portalUrls = (await Portals.ListAsync(db, scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>(), ct))
            .Select(p => p.Url).OfType<Uri>().ToList();
        var proxyApps = DestinationApps(rules, addresses, apps, index);
        bool IsPortal(HostedApp app) => app.App.Containers.Any(c => index.Match(c.Image.Reference)?.Id == "homeport");
        static bool IsEdge(HostedApp app) => app.App.Containers.Any(c => c.Compose?.Project == EdgeNames.Project);

        // A rule leads to HomePort when it ends at HomePort, or goes where the portal's own name goes.
        bool ReachesPortal(int i)
        {
            var rule = rules[i].Rule;
            return (proxyApps.TryGetValue(i, out var app) && IsPortal(app))
                || portalUrls.Any(url => url.IdnHost.Equals(rule.SourceHost, StringComparison.OrdinalIgnoreCase)
                    || (url.DnsSafeHost.Equals(rule.DestinationHost, StringComparison.OrdinalIgnoreCase) && url.Port == rule.DestinationPort)
                    || rules.Any(other => other.HostId == rules[i].HostId && other.Rule.ConnectionId == rule.ConnectionId
                        && other.Rule.SourceHost.Equals(url.IdnHost, StringComparison.OrdinalIgnoreCase)
                        && other.Rule.DestinationHost.Equals(rule.DestinationHost, StringComparison.OrdinalIgnoreCase)
                        && other.Rule.DestinationPort == rule.DestinationPort));
        }

        var dnsRecords = new Dictionary<string, List<DnsRecordInfo>>(StringComparer.OrdinalIgnoreCase);
        foreach (var zone in await dns.ZonesAsync(ct))
        {
            var view = await dns.ListAsync(zone.Host.Id, zone.Zone, ct);
            if (view.Problem is { } failed)
            {
                notes.Add($"{zone.Zone}: {failed}");
            }

            foreach (var record in view.Records.Where(r => r.Type is "A" or "AAAA" or "CNAME"))
            {
                if (!dnsRecords.TryGetValue(record.FullName, out var sets))
                {
                    dnsRecords[record.FullName] = sets = [];
                }

                sets.Add(record);
            }
        }

        var names = gates.Select(g => g.Host).Concat(rules.Select(r => r.Rule.SourceHost))
            .Concat(dnsRecords.Values.SelectMany(s => s).Where(r => r.Owner == DnsRecordOwner.Rigging).Select(r => r.FullName))
            .Where(n => n.Length > 0)
            .Select(n => n.ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal);
        var routes = new List<NameRoute>();
        foreach (var name in names)
        {
            var hops = new List<RouteHop>();
            // A wildcard record covers the names below it, as every DuckDNS name's does.
            // A DuckDNS name's wildcard covers every depth below it.
            var labels = name.Split('.');
            var covering = name.EndsWith(".duckdns.org", StringComparison.Ordinal) && labels.Length > 3
                ? "*." + string.Join('.', labels[^3..])
                : labels.Length > 1 ? "*." + string.Join('.', labels[1..]) : name;
            var sets = dnsRecords.GetValueOrDefault(name) ?? dnsRecords.GetValueOrDefault(covering) ?? [];
            foreach (var record in sets)
            {
                hops.Add(new("dns", name.EndsWith(".duckdns.org", StringComparison.Ordinal) ? "DuckDNS" : "Azure DNS", name,
                    $"{record.Type} {string.Join(", ", record.Values)}"));
            }

            HostedApp? end = null;
            bool? behindGate = null;
            for (var i = 0; i < rules.Count; i++)
            {
                var rule = rules[i].Rule;
                if (!rule.SourceHost.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var to = rule.DestinationHost.Contains(':', StringComparison.Ordinal)
                    ? $"[{rule.DestinationHost.Trim('[', ']')}]"
                    : rule.DestinationHost;
                hops.Add(new("proxy", rule.ConnectionName, $"{rule.SourceScheme}://{rule.SourceHost}:{rule.SourcePort}",
                    $"{rule.DestinationScheme}://{to}:{rule.DestinationPort}"));
                var reaches = ReachesPortal(i);
                behindGate = reaches || behindGate == true;
                // A rule that leads to Rigging's Caddy isn't the end: Caddy's own rule for the name says where it goes.
                if (!reaches && proxyApps.TryGetValue(i, out var app) && !IsEdge(app))
                {
                    end ??= app;
                }
            }

            // Without a rule the name goes to the gate; with one, only when the rule leads there.
            if (behindGate != false)
            {
                var routed = gates.Where(g => g.Host.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
                hops.AddRange(routed.Select(g => new RouteHop("proxy", "HomePort gate", g.Host + g.PathPrefix, g.Upstream)));
                // Paths, or two portals, that reach different apps leave no single end.
                var reached = routed.Select(g => gateApps.GetValueOrDefault((g.Host, g.Upstream))).Distinct().ToList();
                end ??= reached is [var one] ? one : null;
            }

            if (end is not null)
            {
                hops.Add(new("container", hostNames.GetValueOrDefault(end.Host.HostId, end.Host.HostId), end.App.Name,
                    end.App.Containers is [var single] ? single.Image.Reference : null));
            }

            routes.Add(new(name, hops, end?.Host.HostId, end?.App.Id, end?.App.Name));
        }

        return new(routes, notes);
    }

    private static Dictionary<(string Host, string Upstream), HostedApp> Matched(Dictionary<HostedApp, List<GateMatch>> matches)
    {
        var result = new Dictionary<(string, string), HostedApp>();
        foreach (var (app, found) in matches)
        {
            foreach (var match in found.Where(m => m.Kind == GateMatchKind.Exact))
            {
                result.TryAdd((match.Gate.Host, match.Gate.Upstream), app);
            }
        }

        return result;
    }

    /// <summary>
    /// Which app each rule's destination is, when that's certain: by host address and published port, or for the
    /// proxy's own loopback by the ports published on the host that is the proxy.
    /// </summary>
    private static Dictionary<int, HostedApp> DestinationApps(
        IReadOnlyList<HostProxyRule> rules, IReadOnlyDictionary<(string, string), string> addresses,
        IReadOnlyList<HostedApp> apps, KnownAppIndex index)
    {
        var result = new Dictionary<int, HostedApp>();
        var remote = new List<GateApp>();
        for (var i = 0; i < rules.Count; i++)
        {
            var rule = rules[i].Rule;
            var host = rule.DestinationHost.Trim('[', ']');
            if (host is not ("localhost" or "127.0.0.1" or "::1"))
            {
                var target = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host;
                remote.Add(new GateApp(rule.SourceHost, $"{rule.DestinationScheme}://{target}:{rule.DestinationPort}", null, null,
                    GateHealth.Unknown, Id: i) { OtherPortal = true });
                continue;
            }

            if (!addresses.TryGetValue((rules[i].HostId, rule.ConnectionId), out var url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
            {
                continue;
            }

            var proxy = EndpointMatcher.NormalizeAddress(uri.DnsSafeHost);
            // A binding only receives its own address family's loopback; "localhost" may be either.
            bool Receives(string bound) =>
                (host != "::1" && bound is "" or "0.0.0.0" or "127.0.0.1") || (host != "127.0.0.1" && bound is "::" or "::1");
            var local = apps.Where(a => (uri.IsLoopback ? a.Host.HostId == rules[i].HostId
                        : a.Host.Addresses.Any(x => EndpointMatcher.NormalizeAddress(x) == proxy))
                    && a.App.Containers.Any(c => c.Ports.Any(p => p.HostPort == rule.DestinationPort
                        && string.Equals(p.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) && Receives(p.HostIp))))
                .ToList();
            if (local is [var only])
            {
                result[i] = only;
            }
        }

        foreach (var (app, found) in EndpointMatcher.Match(apps, remote, index))
        {
            foreach (var match in found.Where(m => m.Kind == GateMatchKind.Exact))
            {
                result[match.Gate.Id!.Value] = app;
            }
        }

        return result;
    }

    private async Task<(IReadOnlyList<HostProxyRule> Rules, IReadOnlyList<string> Problems, IReadOnlyDictionary<(string, string), string> Addresses)>
        ReadRulesAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var rules = new List<HostProxyRule>();
        var problems = new List<string>();
        var addresses = new Dictionary<(string, string), string>();
        foreach (var host in (await hosts.ListAsync(db, ct)).Where(h => h.Connected))
        {
            try
            {
                var reply = await agents.AskAsync<ProxyRuleList>(host.Id, AgentOps.ProxyRules, null, ct, ProxyTimeout);
                rules.AddRange(reply.Rules.Select(r => new HostProxyRule(host.Id, host.Name, r)));
                problems.AddRange(reply.Problems);
                foreach (var (id, url) in reply.Addresses)
                {
                    addresses[(host.Id, id)] = url;
                }
            }
            catch (AgentCallException e)
            {
                // An older agent has no reverse proxies.
                if (e.Code != ChannelErrors.OpNotAllowed)
                {
                    problems.Add($"{host.Name}: {AgentMessages.Describe(e.Code)}");
                }
            }
        }

        return (rules, problems, addresses);
    }

    private async Task<ProxyChange> ChangeAsync(
        string hostId, string op, object args, string action, string what, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await hosts.GetAsync(db, hostId, ct) is not { } host)
        {
            return new(false, "There's no such host.", Kept: true);
        }

        // Recorded before it's sent: the agent finishes a change even if this request is cancelled.
        AgentAudit.Add(db, time, actor.Name, action, $"asked: {what} on {AgentAudit.Agent(host.Name, host.Id)}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        ProxyChange change;
        try
        {
            change = await agents.AskAsync<ProxyChange>(host.Id, op, args, ct, ProxyTimeout);
        }
        catch (AgentCallException e)
        {
            change = new(false, e.Code == ChannelErrors.OpNotAllowed
                ? "Update this host's agent to manage reverse proxies."
                : AgentMessages.Describe(e.Code));
        }

        AgentAudit.Add(db, time, actor.Name, change.Ok ? $"{action}.result" : $"{action}.failed",
            $"{what} on {AgentAudit.Agent(host.Name, host.Id)}: {change.Message}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        status.MarkStale();
        return change;
    }
}
