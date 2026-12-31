using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Status;

namespace Rigging.Web.Network;

/// <summary>A router connection on one host's agent.</summary>
public sealed record RouterChoice(string HostId, string HostName, string ConnectionId, string Name)
{
    public string Key => $"{HostId}/{ConnectionId}";
}

/// <summary>The router as it is now, or <see cref="Problem"/> saying why there's none to show.</summary>
public sealed record NetworkView(
    RouterChoice? Selected, IReadOnlyList<RouterChoice> Choices, RouterOverview? Overview, IReadOnlyList<LanHost> Hosts,
    string? Problem = null);

/// <summary>
/// The router, through the agent that has it connected. Changes go straight to the router; each one is audited.
/// </summary>
public sealed class NetworkService(IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, TimeProvider time)
{
    public const string NotSetUp = "No router is connected yet. Connect your UniFi console to see it here.";

    private static readonly TimeSpan CallLimit = TimeSpan.FromSeconds(60);

    /// <summary>The router connection with <paramref name="key"/> (<see cref="RouterChoice.Key"/>), or the first.</summary>
    public async Task<NetworkView> GetAsync(string? key, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var list = await hosts.ListAsync(db, ct);
        var choices = new List<RouterChoice>();
        var outdated = new List<string>();
        foreach (var host in list.Where(h => h.Connected))
        {
            try
            {
                var found = await agents.AskAsync<RouterOverview>(host.Id, AgentOps.RouterOverview, new RouterArgs(ListOnly: true), ct);
                choices.AddRange(found.Connections.Select(c => new RouterChoice(host.Id, host.Name, c.Id, c.Name)));
            }
            catch (AgentCallException e) when (e.Code is ChannelErrors.OpNotAllowed)
            {
                outdated.Add(host.Name);
            }
            catch (AgentCallException)
            {
                // A busy agent can't offer its router right now.
            }
        }

        var selected = choices.FirstOrDefault(c => c.Key == key) ?? choices.FirstOrDefault();
        var lan = await LanHostsAsync(db, list, ct);
        if (selected is null)
        {
            return new(null, choices, null, lan, outdated.Count > 0
                ? $"Update the Rigging agent on {string.Join(", ", outdated)} to connect a router."
                : NotSetUp);
        }

        try
        {
            var overview = await agents.AskAsync<RouterOverview>(
                selected.HostId, AgentOps.RouterOverview, new RouterArgs(selected.ConnectionId), ct, CallLimit);
            return new(selected, choices, overview, AddClientAddresses(lan, overview.Clients), overview.Problem);
        }
        catch (AgentCallException e)
        {
            return new(selected, choices, null, lan, AgentMessages.Describe(e.Code));
        }
    }

    /// <summary>Adds a forward, or with <paramref name="current"/> changes it.</summary>
    /// <param name="confirmed">The admin confirmed changing a forward Rigging didn't make.</param>
    public Task<ForwardChange> SaveAsync(
        RouterChoice router, PortForwardInfo? current, PortForwardSpec forward, bool confirmed, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(router);
        ArgumentNullException.ThrowIfNull(forward);
        var detail = current is null ? Describe(forward) : $"{Describe(current.Forward)} -> {Describe(forward)}";
        return ChangeAsync(router, AgentOps.RouterForwardSave,
            new ForwardSaveArgs(router.ConnectionId, current?.Id, forward, current?.Revision, confirmed), current?.Id,
            "router.forward.saved", Detail(detail, current, confirmed), actor, ct);
    }

    /// <summary>Raised with the host, connection and id of a forward deleted from here.</summary>
    public event Action<string, string, string>? ForwardDeleted;

    public async Task<ForwardChange> DeleteAsync(
        RouterChoice router, PortForwardInfo current, bool confirmed, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(router);
        ArgumentNullException.ThrowIfNull(current);
        var change = await ChangeAsync(router, AgentOps.RouterForwardDelete,
            new ForwardDeleteArgs(router.ConnectionId, current.Id, current.Revision, confirmed), current.Id,
            "router.forward.deleted", Detail(Describe(current.Forward), current, confirmed), actor, ct);
        if (change.State is RouterStates.Applied or RouterStates.Unchanged)
        {
            ForwardDeleted?.Invoke(router.HostId, router.ConnectionId, current.Id);
        }

        return change;
    }

    internal static string Describe(PortForwardSpec f) => string.Create(CultureInfo.InvariantCulture,
        $"\"{f.Name}\" {f.Protocol} {f.ExternalPort} to {f.ForwardIp}:{f.ForwardPort}{(f.Source == "any" ? "" : $" from {f.Source}")}{(f.Enabled ? "" : " (off)")}");

    private static string Detail(string detail, PortForwardInfo? current, bool confirmed) =>
        confirmed && current is { Owner: not ForwardOwner.Rigging }
            ? $"{detail}, confirmed although Rigging didn't make it"
            : detail;

    private async Task<ForwardChange> ChangeAsync(
        RouterChoice router, string op, object args, string? id, string action, string detail, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var where = $"on router {router.Name} via {AgentAudit.Agent(router.HostName, router.HostId)}";
        // Recorded before it's sent: the agent finishes a write even if this request is cancelled.
        await AuditAsync(db, actor, action, $"asked: {detail} {where}");
        ForwardChange change;
        try
        {
            change = await agents.AskAsync<ForwardChange>(router.HostId, op, args, ct, CallLimit);
        }
        catch (AgentCallException e)
        {
            var state = e.Code is ChannelErrors.NotConnected or ChannelErrors.OpNotAllowed or ChannelErrors.BadArgs
                or ChannelErrors.Busy
                    ? RouterStates.Refused
                    : RouterStates.Unknown;
            change = new(state, id, AgentMessages.Describe(e.Code));
        }

        await AuditAsync(db, actor, change.State == RouterStates.Refused ? $"{action}.refused" : $"{action}.result",
            $"{detail} {where}: {change.Message}");
        return change;
    }

    private async Task AuditAsync(RiggingDb db, Actor actor, string action, string details)
    {
        AgentAudit.Add(db, time, actor.Name, action, details, actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
    }

    private static async Task<IReadOnlyList<LanHost>> LanHostsAsync(
        RiggingDb db, IReadOnlyList<HostSummary> list, CancellationToken ct)
    {
        var ids = list.Select(h => h.Id).ToList();
        var records = await db.Inventories.AsNoTracking().Where(i => ids.Contains(i.HostId))
            .ToDictionaryAsync(i => i.HostId, i => i.SnapshotJson, StringComparer.Ordinal, ct);
        var wirings = await HostWirings.GetAllAsync(db, ct);
        return [.. list.Select(h =>
        {
            var wiring = wirings.GetValueOrDefault(h.Id) ?? HostWiring.None;
            return new LanHost(h.Id, h.Name, wiring.Addresses,
                records.TryGetValue(h.Id, out var json) ? Containers(json) : [], wiring.EdgeContainer);
        })];
    }

    // A host often has no address typed in; the router may know it under the same name. Only an unambiguous name counts.
    private static IReadOnlyList<LanHost> AddClientAddresses(IReadOnlyList<LanHost> lan, IReadOnlyList<RouterClient> clients) =>
        [.. lan.Select(h =>
        {
            var named = clients.Where(c => c.Ip is not null && string.Equals(c.Name, h.Name, StringComparison.OrdinalIgnoreCase))
                .Take(2).ToList();
            return named.Count == 1 ? h with { Guessed = named[0].Ip } : h;
        })];

    private static IReadOnlyList<ContainerInfo> Containers(string json)
    {
        try
        {
            var snapshot = JsonSerializer.Deserialize<InventorySnapshot>(json, RiggingJson.Options);
            return snapshot is not null && SnapshotCheck.IsComplete(snapshot) ? snapshot.Containers : [];
        }
        catch (Exception e) when (e is JsonException or NotSupportedException or ArgumentException or InvalidOperationException)
        {
            return [];
        }
    }
}
