using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Expiry;
using Rigging.Web.HomePort;
using Rigging.Web.Settings;

namespace Rigging.Web.Connections;

/// <summary>One connection of any kind.</summary>
/// <param name="Key">Says which one for saving, testing and deleting.</param>
/// <param name="HostId">The host whose agent keeps it; null when Rigging itself does (portals).</param>
/// <param name="Values">Secrets are only <see cref="SettingValue.Masked"/>.</param>
/// <param name="Check">The last time Rigging tried it, since Rigging started or it was last saved; null when it hasn't.</param>
/// <param name="Store">
/// The state of the secret store on the agent that keeps it, when that store is locked or damaged and this connection
/// has a secret the agent can't read because of it; null otherwise.
/// </param>
public sealed record ConnectionInfo(
    string Key, ConnectionKind Kind, string Provider, string Name, string? HostId, string? HostName,
    bool Configured, string? Problem, IReadOnlyDictionary<string, SettingValue> Values,
    ConnectionCheck? Check = null, string? Store = null)
{
    /// <summary>Comes with another connection, so it isn't edited or deleted on its own.</summary>
    public bool Derived => ProviderCatalog.Find(Provider)?.Derived == true;

    /// <summary>Its secrets can't be used until the host's secret store is unlocked or restored.</summary>
    public bool Locked => Store is not null;

    /// <summary>Set up and not known to fail: what the setup checklist and the settings overview count.</summary>
    public bool Works => Configured && !Locked && Check is not { Ok: false };

    /// <summary>What to do about a locked or damaged store, in a sentence, or null.</summary>
    public string? StoreProblem => Store switch
    {
        null => null,
        SecretStoreStates.Damaged =>
            $"The secret store on {HostName} is damaged, so this connection's secrets can't be read. Restore it on the host page.",
        _ => $"The secret store on {HostName} is locked, so this connection's secrets can't be read. Unlock it on the host page.",
    };
}

/// <summary>What happened when Rigging last tried a saved connection.</summary>
public sealed record ConnectionCheck(bool Ok, string Message, DateTimeOffset At)
{
    /// <summary>How long a try speaks for a connection before a page that shows it tries again.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(30);

    public bool Stale(DateTimeOffset now) => now - At > MaxAge;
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

    // The last try of each saved connection, by key, and the tries running now. Kept in memory: after a restart a
    // connection is "not checked" until it's tried again.
    private readonly ConcurrentDictionary<string, ConnectionCheck> _checks = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Lazy<Task<ConnectionCheck>>> _checking = new(StringComparer.Ordinal);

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
        var (stores, _) = await StoreExpirySource.ReadStoresAsync(db, ct);
        var shut = stores.Where(s => s.Store.State is SecretStoreStates.Locked or SecretStoreStates.Damaged)
            .ToDictionary(s => s.HostId, s => s.Store.State, StringComparer.Ordinal);
        connections.AddRange(read.SelectMany(r => r.Connections).Select(c => WithStore(c, shut)));
        return new([.. connections.Select(WithCheck)], [.. read.Select(r => r.Host)]);
    }

    // A secret the agent reports as not set may only be out of reach in a locked store, so it isn't "missing" then.
    private static ConnectionInfo WithStore(ConnectionInfo connection, Dictionary<string, string> shut) =>
        connection.HostId is { } hostId && shut.TryGetValue(hostId, out var state)
            && ProviderCatalog.Find(connection.Provider)?.Fields.Any(f => f.Secret && connection.Values.GetValueOrDefault(f.Key)?.Value is null) == true
            ? connection with { Store = state }
            : connection;

    // The gate comes with its portal, so the portal's try speaks for it.
    private ConnectionInfo WithCheck(ConnectionInfo connection) =>
        _checks.TryGetValue(CheckKey(connection.Key), out var check) ? connection with { Check = check } : connection;

    private static string CheckKey(string key) =>
        key.StartsWith($"{Local}/", StringComparison.Ordinal) && key.EndsWith(GateSuffix, StringComparison.Ordinal) ? key[..^GateSuffix.Length] : key;

    /// <summary>
    /// Tries a saved connection as it's saved (what's in effect, compose file included) and remembers the result for
    /// the pages. A try of the same connection that's already running is shared.
    /// </summary>
    public async Task<ConnectionCheck> CheckAsync(ConnectionInfo connection, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(connection);
        var key = CheckKey(connection.Key);
        var provider = connection.Provider == ProviderCatalog.HomePortGate ? ProviderCatalog.HomePort : connection.Provider;
        Lazy<Task<ConnectionCheck>>? mine = null;
        mine = new(() => Task.Run(async () =>
        {
            try
            {
                // Its own time limit, not the page's: a page that closes mustn't leave the try half done.
                var reply = await TestConnectionAsync(
                    new ConnectionDraft(provider, connection.Name, new Dictionary<string, string>(), Key: key), CancellationToken.None);
                var check = new ConnectionCheck(reply.Ok, reply.Message, time.GetUtcNow());
                // Saved or removed meanwhile: this try was of what was there before, so it isn't kept.
                if (_checking.TryGetValue(key, out var current) && ReferenceEquals(current, mine))
                {
                    _checks[key] = check;
                }

                return check;
            }
            finally
            {
                _checking.TryRemove(new KeyValuePair<string, Lazy<Task<ConnectionCheck>>>(key, mine!));
            }
        }));
        return await _checking.GetOrAdd(key, mine).Value.WaitAsync(ct);
    }

    // After a save or a removal, what was tried before says nothing about the connection now.
    private void Forget(string? key)
    {
        if (key is not null)
        {
            _checking.TryRemove(key, out _);
            _checks.TryRemove(key, out _);
        }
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
            + (draft.ClearSecrets is { Count: > 0 } cleared ? $", {string.Join(", ", cleared)} removed" : "")
            // Not a secret, and which certificate is trusted from now on is worth a record (95 characters as SHA-256).
            + (draft.Values.GetValueOrDefault("fingerprint") is { Length: > 0 } pin ? $", certificate {pin[..Math.Min(pin.Length, 100)]} pinned" : "");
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
        var savedKey = reply.Id is { } saved ? $"{hostId}/{saved}" : null;
        Forget(savedKey);
        return reply with { Id = savedKey };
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
            Forget(key);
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
        Forget(key);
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
            if (saved.Ok)
            {
                Forget($"{Local}/{id}");
            }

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
        Forget($"{Local}/{id}");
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
