using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Settings;

namespace Rigging.Web.Connections;

/// <summary>One connection of any kind.</summary>
/// <param name="Key">Says which one for saving, testing and deleting.</param>
/// <param name="HostId">The host whose agent keeps it; null when Rigging itself does (portals).</param>
/// <param name="Values">Secrets are only <see cref="SettingValue.Masked"/>.</param>
public sealed record ConnectionInfo(
    string Key, ConnectionKind Kind, string Provider, string Name, string? HostId, string? HostName,
    bool Configured, string? Problem, IReadOnlyDictionary<string, SettingValue> Values)
{
    /// <summary>Comes with another connection, so it isn't edited or deleted on its own.</summary>
    public bool Derived => ProviderCatalog.Find(Provider)?.Derived == true;
}

/// <summary>A host that connections can be added to.</summary>
public sealed record ConnectionHost(string HostId, string Name, bool Connected, bool CanReceiveSecrets, string? Problem);

public sealed record ConnectionsList(IReadOnlyList<ConnectionInfo> Connections, IReadOnlyList<ConnectionHost> Hosts);

/// <summary>What the UI sends to save or test a connection.</summary>
/// <param name="Values">Non-secret fields, by <see cref="ProviderField.Key"/>.</param>
/// <param name="Secrets">Only secrets typed just now; fields left out keep what's saved.</param>
/// <param name="HostId">For a new connection kept by an agent.</param>
/// <param name="Key">The connection to change; null adds one.</param>
public sealed record ConnectionDraft(
    string Provider, string Name, IReadOnlyDictionary<string, string> Values,
    IReadOnlyDictionary<string, string>? Secrets = null, IReadOnlyList<string>? ClearSecrets = null,
    string? HostId = null, string? Key = null)
{
    public override string ToString() => $"ConnectionDraft {{ {Provider} {Key} }}";
}

public sealed partial class ConnectionsService
{
    private const string Local = "cp";
    private const string GateSuffix = "/gate";
    private const string UpdateAgent = "Update this host's agent to manage more connections.";

    public static IReadOnlyList<ProviderType> Providers => ProviderCatalog.All;

    public async Task<ConnectionsList> ListConnectionsAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var connections = new List<ConnectionInfo>();
        foreach (var portal in await Portals.ListAsync(db, protection, ct))
        {
            var problem = portal.Url is null ? "Enter HomePort's address."
                : !portal.TokenSet ? "Enter the service token."
                : portal.Token is null ? "Enter the token again: it can't be decrypted any more."
                : null;
            var values = new Dictionary<string, SettingValue> { ["url"] = new(portal.Url?.AbsoluteUri, SettingSource.Ui) };
            if (portal.TokenSet)
            {
                values["token"] = new(SettingValue.Masked, SettingSource.Ui);
            }

            connections.Add(new($"{Local}/{portal.Id}", ConnectionKind.Portal, ProviderCatalog.HomePort, portal.Name, null, null,
                problem is null, problem, values));
            connections.Add(new($"{Local}/{portal.Id}{GateSuffix}", ConnectionKind.ReverseProxy, ProviderCatalog.HomePortGate,
                $"{portal.Name} gate", null, null, problem is null, problem,
                new Dictionary<string, SettingValue> { ["url"] = values["url"] }));
        }

        var list = await hosts.ListAsync(db, ct);
        var read = await Task.WhenAll(list.Select(h => ReadListAsync(h, ct)));
        connections.AddRange(read.SelectMany(r => r.Connections));
        return new(connections, [.. read.Select(r => r.Host)]);
    }

    /// <summary>Adds or changes a connection. The reply's <see cref="ConnectionReply.Id"/> is its key.</summary>
    public async Task<ConnectionReply> SaveConnectionAsync(ConnectionDraft draft, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(draft);
        ArgumentNullException.ThrowIfNull(actor);
        if (ProviderCatalog.Find(draft.Provider) is not { Derived: false } type)
        {
            return new(false, "That kind of connection can't be added.");
        }

        if (!type.OnAgent)
        {
            return await SavePortalAsync(draft, actor, ct);
        }

        var (hostId, id) = Split(draft.Key);
        hostId ??= draft.HostId;
        if (hostId is null || hostId == Local)
        {
            return new(false, "Choose the host that keeps this connection.");
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var (args, host, problem) = await SealConnectionAsync(db, hostId, id, draft, ct);
        if (problem is not null)
        {
            return new(false, problem);
        }

        var secrets = draft.Secrets?.Where(s => s.Value.Length > 0).Select(s => s.Key).ToList() ?? [];
        var note = (secrets.Count > 0 ? $", {string.Join(", ", secrets)} replaced" : "")
            + (draft.ClearSecrets is { Count: > 0 } cleared ? $", {string.Join(", ", cleared)} removed" : "");
        var what = $"{type.Id} \"{Short(draft.Name)}\"{(draft.Values.TryGetValue("url", out var url) ? $" at {Loggable(url)}" : "")}";
        AgentAudit.Add(db, time, actor.Name, "connections.save", $"{what}{note} on {AgentAudit.Agent(host!, hostId)}", actor.Address);
        await db.SaveChangesAsync(ct);
        var reply = await AskConnectionAsync(hostId, AgentOps.ConnectionsSave, args!, ct);
        if (!reply.Ok)
        {
            AgentAudit.Add(db, time, actor.Name, "connections.save.refused", AgentAudit.Agent(host!, hostId), actor.Address);
            await db.SaveChangesAsync(ct);
        }

        status.MarkStale();
        return reply with { Id = reply.Id is { } saved ? $"{hostId}/{saved}" : null };
    }

    /// <summary>Tries the connection with what was typed, plus saved secrets where nothing was typed.</summary>
    public async Task<ConnectionReply> TestConnectionAsync(ConnectionDraft draft, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(draft);
        var (hostId, id) = Split(draft.Key);
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (draft.Provider is ProviderCatalog.HomePort or ProviderCatalog.HomePortGate)
        {
            var portal = id is null ? null : await Portals.GetAsync(db, protection, id.Replace(GateSuffix, "", StringComparison.Ordinal), ct);
            var (ok, message) = await TestPortalAsync(scope.ServiceProvider, portal,
                draft.Values.GetValueOrDefault("url"), draft.Secrets?.GetValueOrDefault("token"), ct,
                draft.ClearSecrets?.Contains("token") == true);
            return new(ok, message);
        }

        hostId ??= draft.HostId;
        if (hostId is null)
        {
            return new(false, "Choose the host that keeps this connection.");
        }

        var (args, _, problem) = await SealConnectionAsync(db, hostId, id, draft, ct);
        return problem is not null ? new(false, problem)
            : await AskConnectionAsync(hostId, AgentOps.ConnectionsTest, args!, ct, TestTimeout);
    }

    public async Task<ConnectionReply> DeleteConnectionAsync(string key, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(actor);
        var (hostId, id) = Split(key);
        if (hostId is null || id is null || id.EndsWith(GateSuffix, StringComparison.Ordinal))
        {
            return new(false, "That connection can't be removed on its own.");
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (hostId == Local)
        {
            if (id == Portals.DefaultId)
            {
                await HomePortSettings.SetUrlAsync(db, null, actor.Name, actor.Address, ct);
                await HomePortSettings.SetTokenAsync(db, protection, null, actor.Name, actor.Address, ct);
            }
            else if (!await Portals.DeleteAsync(db, id, actor.Name, actor.Address, ct))
            {
                return new(false, "There's no such connection.");
            }

            status.MarkStale();
            return new(true, "Removed.");
        }

        if (await hosts.GetAsync(db, hostId, ct) is not { } host)
        {
            return new(false, "There's no such host.");
        }

        AgentAudit.Add(db, time, actor.Name, "connections.delete", $"{Short(id)} on {AgentAudit.Agent(host.Name, hostId)}", actor.Address);
        await db.SaveChangesAsync(ct);
        var reply = await AskConnectionAsync(hostId, AgentOps.ConnectionsDelete, new ConnectionIdArgs(id), ct);
        status.MarkStale();
        return reply;
    }

    private async Task<ConnectionReply> SavePortalAsync(ConnectionDraft draft, Actor actor, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var portals = await Portals.ListAsync(db, protection, ct);
        var (_, id) = Split(draft.Key);
        id ??= portals.Any(p => p.Id == Portals.DefaultId) ? Portals.NewId() : Portals.DefaultId;
        var token = draft.Secrets?.GetValueOrDefault("token");
        var clear = draft.ClearSecrets?.Contains("token") == true;
        var text = draft.Values.GetValueOrDefault("url");
        if (id == Portals.DefaultId)
        {
            var saved = await SaveHomePortAsync(text, token, clear, actor, ct);
            return new(saved.Ok, saved.Message, $"{Local}/{id}");
        }

        var previous = portals.FirstOrDefault(p => p.Id == id);
        if (draft.Key is not null && previous is null)
        {
            return new(false, "There's no such connection.");
        }

        var name = draft.Name.Trim();
        if (name.Length is 0 or > 60)
        {
            return new(false, "Name the connection (up to 60 characters).");
        }

        if (!HomePortSettings.TryParseUrl(text, out var url))
        {
            return new(false, "HomePort's address must be an http or https address.");
        }

        if (!await Portals.SaveAsync(db, protection, id, name, url!, token, clear, actor.Name, actor.Address, ct))
        {
            return new(false, "Enter the HomePort token again: it's only sent to the address it was saved with.");
        }

        status.MarkStale();
        return new(true, "Saved.", $"{Local}/{id}");
    }

    private static async Task<(bool Ok, string Message)> TestPortalAsync(
        IServiceProvider services, Portal? saved, string? url, string? token, CancellationToken ct, bool withoutSaved = false)
    {
        if (withoutSaved && saved is not null)
        {
            saved = saved with { Token = null };
        }

        var target = saved?.Url;
        if (!string.IsNullOrWhiteSpace(url))
        {
            if (!HomePortSettings.TryParseUrl(url, out target))
            {
                return (false, "HomePort's address must be an http or https address.");
            }

            // The saved token only goes to the saved address.
            if (string.IsNullOrWhiteSpace(token)
                && target!.GetLeftPart(UriPartial.Authority) != saved?.Url?.GetLeftPart(UriPartial.Authority))
            {
                return (false, "Enter the token to test this address.");
            }
        }

        if (target is null)
        {
            return (false, "Enter HomePort's address.");
        }

        var client = services.GetRequiredService<HomePortClient>();
        var snapshot = await client.FetchAsync(target, string.IsNullOrWhiteSpace(token) ? saved?.Token ?? "" : token.Trim(), ct);
        return HomePortCheck.Describe(snapshot);
    }

    private async Task<(ConnectionHost Host, IReadOnlyList<ConnectionInfo> Connections)> ReadListAsync(
        HostSummary host, CancellationToken ct)
    {
        if (!agents.IsConnected(host.Id))
        {
            return (new(host.Id, host.Name, false, false, AgentMessages.Describe(ChannelErrors.NotConnected)), []);
        }

        try
        {
            var list = await agents.AskAsync<AgentConnectionList>(host.Id, AgentOps.ConnectionsList, null, ct);
            return (new(host.Id, host.Name, true, list.CanReceiveSecrets, null),
                [.. list.Connections.Where(c => ProviderCatalog.Find(c.Provider) is not null).Select(c => new ConnectionInfo(
                    $"{host.Id}/{c.Id}", ProviderCatalog.Find(c.Provider)!.Kind, c.Provider, c.Name, host.Id, host.Name,
                    c.Configured, c.Problem, c.Values))]);
        }
        catch (AgentCallException e)
        {
            return (new(host.Id, host.Name, true, false,
                e.Code == ChannelErrors.OpNotAllowed ? UpdateAgent : AgentMessages.Describe(e.Code)), []);
        }
    }

    private static async Task<(ConnectionArgs? Args, string? Host, string? Problem)> SealConnectionAsync(
        RiggingDb db, string hostId, string? id, ConnectionDraft draft, CancellationToken ct)
    {
        var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId && !h.Removed)
            .Select(h => new { h.Name, h.AgentSealingKey }).FirstOrDefaultAsync(ct);
        if (host is null)
        {
            return (null, null, "There's no such host.");
        }

        var boxes = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (field, secret) in draft.Secrets ?? new Dictionary<string, string>())
        {
            var exact = ProviderCatalog.Find(draft.Provider)?.Fields.Any(f => f.Key == field && f.Password) == true;
            if (string.IsNullOrEmpty(secret) || (!exact && string.IsNullOrWhiteSpace(secret)))
            {
                continue;
            }


            const string cantSeal = "This host's agent can't receive secrets from the UI. Update it and pair it again.";
            if (host.AgentSealingKey is not { } key || !SealedSecrets.IsSupported)
            {
                return (null, host.Name, cantSeal);
            }

            try
            {
                boxes[field] = SealedSecrets.Seal(key, exact ? secret : secret.Trim(),
                    ConnectionArgs.SecretContext(hostId, draft.Provider, field));
            }
            catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
            {
                return (null, host.Name, cantSeal);
            }
        }

        var values = draft.Values.ToDictionary(v => v.Key, v => v.Value ?? "", StringComparer.Ordinal);
        return (new(id, draft.Provider, draft.Name, values, boxes, draft.ClearSecrets), host.Name, null);
    }

    private async Task<ConnectionReply> AskConnectionAsync(
        string hostId, string op, object args, CancellationToken ct, TimeSpan? timeout = null)
    {
        try
        {
            return timeout is { } limit
                ? await agents.AskAsync<ConnectionReply>(hostId, op, args, ct, limit)
                : await agents.AskAsync<ConnectionReply>(hostId, op, args, ct);
        }
        catch (AgentCallException e)
        {
            return new(false, e.Code == ChannelErrors.OpNotAllowed ? UpdateAgent : AgentMessages.Describe(e.Code));
        }
    }

    // "cp/homeport-ab12/gate" is ("cp", "homeport-ab12/gate").
    private static (string? Host, string? Id) Split(string? key)
    {
        var slash = key?.IndexOf('/', StringComparison.Ordinal) ?? -1;
        return slash > 0 ? (key![..slash], key[(slash + 1)..]) : (null, null);
    }

    private static string Short(string text) => text.Length <= 60 ? text : text[..60];
}
