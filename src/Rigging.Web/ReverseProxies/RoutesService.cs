using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.DnsRecords;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Status;

namespace Rigging.Web.ReverseProxies;

/// <summary>A reverse proxy rule and the host whose agent reaches that proxy.</summary>
public sealed record HostProxyRule(string HostId, string HostName, ProxyRule Rule);

public sealed record ProxyRulesView(IReadOnlyList<HostProxyRule> Rules, IReadOnlyList<string> Problems);

/// <summary>One step a request takes. <see cref="Kind"/> is <c>dns</c>, <c>proxy</c> or <c>container</c>.</summary>
/// <param name="Via">Who does it: the DNS provider, the proxy, or the host.</param>
public sealed record RouteHop(string Kind, string Via, string Label, string? Target);

/// <summary>A name and the chain behind it; <see cref="AppId"/> is the app it ends at, when Rigging can tell.</summary>
public sealed record NameRoute(string Name, IReadOnlyList<RouteHop> Hops, string? HostId, string? AppId, string? AppName);

public sealed record RouteList(IReadOnlyList<NameRoute> Routes, IReadOnlyList<string> Notes);

/// <summary>
/// The reverse proxy rules (Synology DSM, through the agents) and each name's chain: DNS record, proxies and container.
/// Rigging only changes rules it made, and every change is audited.
/// </summary>
public sealed class RoutesService(
    IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, DnsService dns, StatusService status,
    TimeProvider time)
{
    private static readonly TimeSpan ProxyTimeout = TimeSpan.FromSeconds(60);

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

    /// <summary>Removes a rule Rigging made.</summary>
    public Task<ProxyChange> DeleteRuleAsync(string hostId, string connectionId, string id, Actor actor, CancellationToken ct) =>
        ChangeAsync(hostId, AgentOps.ProxyDelete, new ProxyDeleteArgs(connectionId, id), "proxy.rule.removed", id, actor, ct);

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
        var destinations = rules.Select((r, i) => new GateApp(r.Rule.SourceHost, Destination(r, addresses), null, null,
            GateHealth.Unknown, Id: i) { OtherPortal = true }).ToList();
        var proxyApps = EndpointMatcher.Match(apps, destinations, index)
            .SelectMany(m => m.Value.Where(g => g.Kind == GateMatchKind.Exact).Select(g => (Rule: g.Gate.Id!.Value, App: m.Key)))
            .ToDictionary(m => m.Rule, m => m.App);

        var dnsRecords = new Dictionary<string, DnsRecordInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var zone in await dns.ZonesAsync(ct))
        {
            var view = await dns.ListAsync(zone.Host.Id, zone.Zone, ct);
            if (view.Problem is { } failed)
            {
                notes.Add($"{zone.Zone}: {failed}");
            }

            foreach (var record in view.Records.Where(r => r.Type is "A" or "AAAA" or "CNAME"))
            {
                dnsRecords.TryAdd(record.FullName, record);
            }
        }

        var names = gates.Select(g => g.Host).Concat(rules.Select(r => r.Rule.SourceHost))
            .Concat(dnsRecords.Values.Where(r => r.Owner == DnsRecordOwner.Rigging).Select(r => r.FullName))
            .Where(n => n.Length > 0)
            .Select(n => n.ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal);
        var routes = new List<NameRoute>();
        foreach (var name in names)
        {
            var hops = new List<RouteHop>();
            if (dnsRecords.TryGetValue(name, out var record))
            {
                hops.Add(new("dns", "Azure DNS", name, $"{record.Type} {string.Join(", ", record.Values)}"));
            }

            HostedApp? end = null;
            var behindGate = true;
            for (var i = 0; i < rules.Count; i++)
            {
                var rule = rules[i].Rule;
                if (!rule.SourceHost.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                hops.Add(new("proxy", rule.ConnectionName, $"{rule.SourceScheme}://{rule.SourceHost}:{rule.SourcePort}",
                    $"{rule.DestinationScheme}://{rule.DestinationHost}:{rule.DestinationPort}"));
                if (proxyApps.TryGetValue(i, out var app) && app.App.Containers.All(c => index.Match(c.Image.Reference)?.Id != "homeport"))
                {
                    // A rule straight to an app skips the gate.
                    (behindGate, end) = (false, app);
                }
            }

            if (behindGate)
            {
                foreach (var gate in gates.Where(g => g.Host.Equals(name, StringComparison.OrdinalIgnoreCase)))
                {
                    hops.Add(new("proxy", "HomePort gate", gate.Host + gate.PathPrefix, gate.Upstream));
                    end ??= gateApps.GetValueOrDefault((gate.Host, gate.Upstream));
                }
            }

            if (end is not null)
            {
                hops.Add(new("container", hostNames.GetValueOrDefault(end.Host.HostId, end.Host.HostId), end.App.Name,
                    end.App.Containers[0].Image.Reference));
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

    private static string Destination(HostProxyRule r, IReadOnlyDictionary<(string, string), string> addresses)
    {
        var host = r.Rule.DestinationHost;
        if (host is "localhost" or "127.0.0.1" or "::1"
            && addresses.TryGetValue((r.HostId, r.Rule.ConnectionId), out var url)
            && Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            host = uri.Host;
        }

        return $"{r.Rule.DestinationScheme}://{(host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host)}:{r.Rule.DestinationPort}";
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
            return new(false, "There's no such host.");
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
