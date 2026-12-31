using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Status;

namespace Rigging.Web.DnsRecords;

/// <summary>The zone's records as one host's agent reads them; <see cref="Problem"/> says why there are none.</summary>
public sealed record DnsView(
    string? HostId, string? HostName, string? Zone, IReadOnlyList<DnsRecordInfo> Records, string? Problem = null,
    IReadOnlyList<string>? Zones = null);

/// <summary>A zone Rigging manages records in, and the host whose agent does it.</summary>
public sealed record ManagedZone(HostSummary Host, string Zone);

/// <summary>
/// The DNS zone, through the agent that has Azure DNS set up. Creates, updates and deletes only Rigging's own records;
/// every change is audited.
/// </summary>
public sealed class DnsService(
    IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, StatusService status, TimeProvider time)
{
    public const string NotSetUp = "DNS isn't set up on a connected host. Set it up under Connections.";

    /// <summary>A record Rigging deleted: its full name and type.</summary>
    public event Action<string, string>? RecordDeleted;

    /// <summary>Every zone a connected host's agent manages, hosts by name; a zone on two hosts is listed once.</summary>
    public async Task<IReadOnlyList<ManagedZone>> ZonesAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var zones = new List<ManagedZone>();
        foreach (var host in (await hosts.ListAsync(db, ct)).Where(h => h.Connected))
        {
            try
            {
                var reply = await agents.AskAsync<DnsZone>(host.Id, AgentOps.DnsList, new DnsListArgs(ZonesOnly: true), ct);
                // An older agent answers with its one zone.
                var names = reply.Zones ?? (reply is { Problem: null, Zone: { } only } ? [only] : []);
                zones.AddRange(names.Select(z => new ManagedZone(host, z)));
            }
            catch (AgentCallException)
            {
                // An old or busy agent can't be the DNS host right now.
            }
        }

        return [.. zones.DistinctBy(z => z.Zone)];
    }

    /// <summary>The first connected host, by name, whose agent has Azure DNS set up, and its first zone.</summary>
    public async Task<(HostSummary Host, string Zone)?> FindHostAsync(CancellationToken ct) =>
        await ZonesAsync(ct) is [var first, ..] ? (first.Host, first.Zone) : null;

    /// <summary>The managed zone <paramref name="name"/> is in (the longest that fits), or null.</summary>
    public async Task<(HostSummary Host, string Zone)?> FindZoneAsync(string name, CancellationToken ct) =>
        Match(await ZonesAsync(ct), name) is { } zone ? (zone.Host, zone.Zone) : null;

    private static ManagedZone? Match(IReadOnlyList<ManagedZone> zones, string name)
    {
        var value = name.Trim().TrimEnd('.').ToLowerInvariant();
        return zones.Where(z => value == z.Zone || value.EndsWith("." + z.Zone, StringComparison.Ordinal))
            .MaxBy(z => z.Zone.Length);
    }

    /// <summary>The records, from <paramref name="hostId"/> or, when null, the host with Azure DNS set up.</summary>
    public Task<DnsView> ListAsync(string? hostId, CancellationToken ct) => ListAsync(hostId, null, ct);

    /// <param name="zone">One of <see cref="ZonesAsync"/>; null for the first.</param>
    public async Task<DnsView> ListAsync(string? hostId, string? zone, CancellationToken ct)
    {
        var target = hostId is null && zone is not null
            ? (await ZonesAsync(ct)).FirstOrDefault(z => z.Zone == zone)?.Host
            : await HostAsync(hostId, null, ct);
        if (target is not { } host)
        {
            return new(null, null, null, [], NotSetUp);
        }

        try
        {
            var reply = await agents.AskAsync<DnsZone>(host.Id, AgentOps.DnsList, new DnsListArgs(zone), ct, TimeSpan.FromSeconds(60));
            return new(host.Id, host.Name, reply.Zone, reply.Records, reply.Problem, reply.Zones);
        }
        catch (AgentCallException e)
        {
            return new(host.Id, host.Name, null, [], AgentMessages.Describe(e.Code));
        }
    }

    /// <summary>Creates the record, or updates Rigging's own.</summary>
    public Task<DnsChange> SaveAsync(string? hostId, string name, string target, Actor actor, CancellationToken ct) =>
        ChangeAsync(hostId, AgentOps.DnsUpsert, new DnsUpsertArgs(name, target), name, target, "dns.record.saved", actor, ct);

    /// <summary>Creates the record, and leaves one that's already there alone.</summary>
    public Task<DnsChange> CreateAsync(string? hostId, string name, string target, Actor actor, CancellationToken ct) =>
        ChangeAsync(hostId, AgentOps.DnsUpsert, new DnsUpsertArgs(name, target, CreateOnly: true), name, target,
            "dns.record.saved", actor, ct);

    /// <summary>Dynamic DNS: moves one A record from <paramref name="from"/> to <paramref name="to"/>, only while it's exactly <paramref name="from"/>.</summary>
    public Task<DnsChange> FollowAsync(string hostId, string zone, string name, string from, string to, Actor actor, CancellationToken ct) =>
        ChangeAsync(hostId, AgentOps.DnsFollow, new DnsFollowArgs(zone, name, from, to), name, $"{from} -> {to}", "dns.record.followed", actor, ct);

    /// <summary>Dynamic DNS: the host agent's follow list and the keeps still waiting; null when it can't say.</summary>
    public async Task<DnsFollowList?> FollowListAsync(string hostId, CancellationToken ct)
    {
        try
        {
            return await agents.AskAsync<DnsFollowList>(hostId, AgentOps.DnsFollowList, null, ct);
        }
        catch (AgentCallException)
        {
            return null;
        }
    }

    /// <summary>Dynamic DNS: puts a record Rigging didn't make on the host agent's follow list, or takes it off.</summary>
    public Task<DnsChange> KeepAsync(string hostId, string zone, string name, bool keep, Actor actor, CancellationToken ct) =>
        ChangeAsync(hostId, AgentOps.DnsKeep, new DnsKeepArgs(zone, name, keep), name, keep ? "follow the public IP" : "stop following",
            "dns.record.keep", actor, ct);

    /// <summary>Sets, or with null clears, the TXT record of a DuckDNS name such as <c>myhome.duckdns.org</c>.</summary>
    public async Task<DnsChange> SetTxtAsync(string zone, string? value, Actor actor, CancellationToken ct) =>
        await FindZoneAsync(zone, ct) is var (host, _)
            ? await ChangeAsync(host.Id, AgentOps.DnsTxt, new DnsTxtArgs(zone, value), zone, value ?? "(cleared)",
                "dns.txt.saved", actor, ct)
            : new(DnsStates.Refused, zone, "TXT", value ?? "", NotSetUp);

    /// <summary>Deletes one of Rigging's own records; <paramref name="name"/> is its <see cref="DnsRecordInfo.FullName"/>.</summary>
    public Task<DnsChange> DeleteAsync(string? hostId, string name, string type, Actor actor, CancellationToken ct) =>
        DeleteAsync(hostId, null, name, type, actor, ct);

    /// <param name="zone">The zone it's listed in; null picks the one the name ends in.</param>
    public async Task<DnsChange> DeleteAsync(string? hostId, string? zone, string name, string type, Actor actor, CancellationToken ct)
    {
        var change = await ChangeAsync(
            hostId, AgentOps.DnsDelete, new DnsDeleteArgs(name, type, zone), name, type, "dns.record.deleted", actor, ct);
        if (change.State is DnsStates.Applied or DnsStates.Unchanged)
        {
            RecordDeleted?.Invoke(name, type);
        }

        return change;
    }

    private async Task<HostSummary?> HostAsync(string? hostId, string? name, CancellationToken ct)
    {
        if (hostId is null)
        {
            var zones = await ZonesAsync(ct);
            return ((name is null ? null : Match(zones, name)) ?? (zones.Count > 0 ? zones[0] : null))?.Host;
        }

        await using var scope = scopes.CreateAsyncScope();
        return await hosts.GetAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), hostId, ct);
    }

    private async Task<DnsChange> ChangeAsync(
        string? hostId, string op, object args, string name, string detail, string action, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(detail))
        {
            return new(DnsStates.Refused, name, "", detail, "Enter a name and a target.");
        }

        if (await HostAsync(hostId, name, ct) is not { } host)
        {
            return new(DnsStates.Refused, name, "", detail, NotSetUp);
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        // Recorded before it's sent: the agent finishes a write even if this request is cancelled.
        await AuditAsync(db, actor, action, $"asked: {name} {detail} on {AgentAudit.Agent(host.Name, host.Id)}");
        DnsChange change;
        try
        {
            change = await agents.AskAsync<DnsChange>(host.Id, op, args, ct, TimeSpan.FromSeconds(60));
        }
        catch (AgentCallException e)
        {
            // Refused before it was tried, or the answer was lost and the agent may have done it.
            var state = e.Code is ChannelErrors.NotConnected or ChannelErrors.OpNotAllowed or ChannelErrors.BadArgs
                or ChannelErrors.Busy
                    ? DnsStates.Refused
                    : DnsStates.Unknown;
            change = new(state, name, "", detail, AgentMessages.Describe(e.Code));
        }

        await AuditAsync(db, actor, change.State == DnsStates.Refused ? $"{action}.refused" : $"{action}.result",
            $"{change.Name} {change.Type} {change.Target} on {AgentAudit.Agent(host.Name, host.Id)}: {change.Message}");
        status.MarkStale();
        return change;
    }

    private async Task AuditAsync(RiggingDb db, Actor actor, string action, string details)
    {
        AgentAudit.Add(db, time, actor.Name, action, details, actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
    }
}
