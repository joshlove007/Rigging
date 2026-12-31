using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Rigging.Agent.Edge;
using Rigging.Agent.Settings;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Proxy;

/// <summary>
/// The reverse proxy ops. Rigging remembers each rule it made (in the state folder) with a mark of what it wrote, and
/// only changes or removes a rule that still matches its mark. Rigging's own Caddy (<see cref="Edge"/>) is one of them;
/// its routes are all Rigging's.
/// </summary>
internal sealed partial class ProxyOperations(
    ConnectionStore store, string stateDirectory, Func<string?, HttpMessageHandler> handlers) : IProviderTest, IDisposable
{
    private static readonly TimeSpan WriteLimit = TimeSpan.FromSeconds(45);

    private readonly string _ledger = Path.Combine(stateDirectory, AgentSettings.Folder, "proxy-rules.json");
    private readonly SemaphoreSlim _lock = new(1, 1);

    public string Provider => ProviderCatalog.SynologyProxy;

    public EdgeOperations? Edge { get; set; }

    public void Dispose() => _lock.Dispose();

    public async Task<(bool Ok, string Message)> TestAsync(ConnectionValues connection, CancellationToken ct)
    {
        try
        {
            var count = await WithSessionAsync(connection, async (dsm, token) => (await dsm.ListAsync(token)).Count, ct);
            return (true, $"Connected to DSM: {count} reverse proxy rules.");
        }
        catch (Exception e) when (IsFailure(e, ct))
        {
            return (false, Describe(e));
        }
    }

    public async Task<ProxyRuleList> RulesAsync(CancellationToken ct)
    {
        var rules = new List<ProxyRule>();
        var problems = new List<string>();
        var addresses = new Dictionary<string, string>(StringComparer.Ordinal);
        var marks = Marks();
        foreach (var connection in Proxies())
        {
            if (connection.Value("url") is { } url)
            {
                addresses[connection.Id] = url;
            }

            try
            {
                var entries = await WithSessionAsync(connection, (dsm, token) => dsm.ListAsync(token), ct);
                rules.AddRange(entries.Select(e => Read(connection, e, marks)).OfType<ProxyRule>());
            }
            catch (Exception e) when (IsFailure(e, ct))
            {
                problems.Add($"{connection.Name}: {Describe(e)}");
            }
        }

        if (Edge is { IsSetUp: true })
        {
            // A certificate that didn't come isn't a proxy that couldn't be read, so it's said by the edge status only:
            // drift checks skip a host whose rules have a problem.
            rules.AddRange(Edge.Rules());
            // Its localhost is this computer.
            addresses[EdgeNames.ConnectionId] = "http://localhost";
        }

        return new(rules, problems, addresses);
    }

    public Task<ProxyChange> SaveAsync(ProxySaveArgs args, CancellationToken ct) =>
        ForEdge(args.ConnectionId) ? SaveEdgeAsync(Edge!, args, ct) : SaveDsmAsync(args, ct);

    public async Task<ProxyChange> DeleteAsync(ProxyDeleteArgs args, CancellationToken ct)
    {
        if (!ForEdge(args.ConnectionId))
        {
            return await DeleteDsmAsync(args, ct);
        }

        var name = (args.Id ?? args.SourceHost ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        string? note = null;
        // DSM's rule goes first: were the route gone first, a rule left behind would send the name to a port that
        // whatever takes it next is then published under, with nothing here to try again from.
        if (Edge!.IsFront(name) && Edge.BackPort is { } back)
        {
            (var gone, note) = await FrontOffAsync(name, back, ct);
            if (!gone)
            {
                return new(false, $"Nothing was removed, because DSM may still send {name} to Caddy. {note}", EdgeNames.ConnectionId, name);
            }
        }

        var change = await Edge.DeleteRouteAsync(name, ct);
        return change with { Message = $"{change.Message} {note}".TrimEnd() };
    }

    // Asked for by name, or the only reverse proxy there is.
    private bool ForEdge(string? connectionId) =>
        Edge is not null && (connectionId == EdgeNames.ConnectionId || (connectionId is null && Proxies().Count == 0 && Edge.IsSetUp));

    private async Task<ProxyChange> SaveEdgeAsync(EdgeOperations edge, ProxySaveArgs args, CancellationToken ct)
    {
        var name = args.SourceHost.Trim().TrimEnd('.').ToLowerInvariant();
        var was = edge.IsFront(name);
        // Only asked of a DSM that's there: a route marked as sent by one that never was couldn't be checked later.
        var noDsm = args.Front == true && Proxies().Count == 0;
        if (noDsm)
        {
            args = args with { Front = null };
        }

        // Turned off: the route stays marked until DSM is seen to have stopped sending the name, so a request that ends
        // here (the channel dropping) leaves a route that still asks DSM when it's turned off again or removed.
        var off = was && args.Front == false;
        var change = await edge.SaveRouteAsync(args, ct, stillSent: off);
        if (!change.Ok || edge.BackPort is not { } back)
        {
            return change;
        }

        // Asked to serve https://name and can't: that isn't done, though Caddy took the route.
        var unsent = $"{change.Message} https://{name} itself doesn't reach it";
        if (noDsm)
        {
            return change with
            {
                Ok = false,
                Message = $"{unsent}: there's no DSM connection here to send the name on. Add DSM in Settings, or use the address with the port.",
            };
        }

        if (off)
        {
            var (gone, note) = await FrontOffAsync(name, back, ct);
            if (!gone)
            {
                return change with { Ok = false, Message = $"{change.Message} But DSM may still send {name} to it. {note}" };
            }

            await edge.SetFrontAsync(name, false, CancellationToken.None);
            return change with { Message = $"{change.Message} {note}".TrimEnd() };
        }

        if (args.Front != true)
        {
            return change;
        }

        // Only a new rule, or one Rigging made: DSM's other rules are left as they are.
        var rule = await SaveDsmAsync(new ProxySaveArgs(null, name, "http", "localhost", back, args.Description), ct);
        // The route stays marked either way: DSM may have taken a rule whose answer got lost.
        return rule.Ok
            ? change with { Message = $"{change.Message} DSM sends https://{name} to it." }
            : change with { Ok = false, Message = $"{unsent}: the DSM rule wasn't made. {rule.Message}" };
    }

    /// <summary>Removes the rules Rigging made in DSM that send a name on to Caddy, and no other.</summary>
    /// <returns>
    /// <c>Gone</c> when DSM was seen to send the name there no more. Without a DSM connection that can't be seen, so it's
    /// taken as gone and <c>Note</c> says to look; otherwise <c>Note</c> says why a rule may be left.
    /// </returns>
    public async Task<(bool Gone, string? Note)> FrontOffAsync(string name, int backPort, CancellationToken ct)
    {
        if (Proxies() is not { Count: > 0 } connections)
        {
            return (true, $"There's no DSM connection here any more, so look in DSM for a rule that sends {name} to port {backPort}.");
        }

        foreach (var connection in connections)
        {
            List<ProxyRule> rules;
            try
            {
                var marks = Marks();
                var entries = await WithSessionAsync(connection, (dsm, token) => dsm.ListAsync(token), ct);
                rules = [.. entries.Select(e => Read(connection, e, marks)).OfType<ProxyRule>().Where(r =>
                    r.SourceHost.Equals(name, StringComparison.OrdinalIgnoreCase) && r.SourcePort == 443
                    && EdgeConfig.IsThisComputer(r.DestinationHost) && r.DestinationPort == backPort)];
            }
            catch (Exception e) when (IsFailure(e, ct))
            {
                return (false, $"{connection.Name}: {Describe(e)}");
            }

            foreach (var rule in rules.Where(r => r.Owned))
            {
                var removed = await DeleteDsmAsync(new ProxyDeleteArgs(connection.Id, rule.Id, name), ct);
                if (!removed.Ok)
                {
                    return (false, $"{connection.Name}: {removed.Message}");
                }
            }

            if (rules.Exists(r => !r.Owned))
            {
                return (false, $"Its rule in DSM was changed since Rigging made it, so it's left alone. Remove it in DSM, then try again.");
            }
        }

        return (true, null);
    }

    private async Task<ProxyChange> SaveDsmAsync(ProxySaveArgs args, CancellationToken ct)
    {
        if (Find(args.ConnectionId) is not { } connection)
        {
            return new(false, "No reverse proxy is set up on this host's agent.");
        }

        var source = args.SourceHost.Trim().TrimEnd('.').ToLowerInvariant();
        var destination = args.DestinationHost.Trim().Trim('[', ']').ToLowerInvariant();
        if (!HostName().IsMatch(source) || !source.Contains('.', StringComparison.Ordinal)
            || !(IPAddress.TryParse(destination, out _) || HostName().IsMatch(destination))
            || args.DestinationScheme is not ("http" or "https")
            || args.SourcePort is < 1 or > 65535 || args.DestinationPort is < 1 or > 65535)
        {
            return new(false, "Give a full host name, and a destination of http or https with a host and port.");
        }

        await _lock.WaitAsync(ct);
        try
        {
            return await WithSessionAsync(connection, async (dsm, token) =>
            {
                var marks = Marks();
                bool IsFor(ProxyRule r) =>
                    r.SourceHost.Equals(source, StringComparison.OrdinalIgnoreCase) && r.SourcePort == args.SourcePort;
                var existing = (await dsm.ListAsync(token))
                    .Select(e => (Entry: e, Rule: Read(connection, e, marks)))
                    .FirstOrDefault(p => p.Rule is not null && IsFor(p.Rule));
                if (existing.Rule is { Owned: false })
                {
                    return new ProxyChange(false, $"DSM already has a rule for {source} that Rigging didn't make, so it's left alone.");
                }

                // What DSM holds is kept, so fields Rigging doesn't know about survive an update.
                var entry = existing.Entry is null ? NewEntry() : (JsonObject)existing.Entry.DeepClone();
                entry["description"] = $"{args.Description.Trim()} (Rigging)";
                Set(Child(entry, "frontend"), source, args.SourcePort, "https");
                Set(Child(entry, "backend"), destination, args.DestinationPort, args.DestinationScheme);

                // A rule known only by its pending note gets its own mark first, so a refused change doesn't lose it.
                var pending = PendingKey(connection, source, args.SourcePort);
                if (existing.Rule is { } held && existing.Entry is not null)
                {
                    marks[Key(connection, held.Id)] = Mark(existing.Entry);
                }

                // Noted before DSM is asked, so a rule it takes is still Rigging's if the answer gets lost. Once asked,
                // the change is seen through even if the request goes away.
                marks[pending] = entry.ToJsonString();
                Save(marks);
                using var writing = new CancellationTokenSource(WriteLimit);
                try
                {
                    if (existing.Entry is null)
                    {
                        await dsm.CreateAsync(entry, writing.Token);
                    }
                    else
                    {
                        await dsm.UpdateAsync(entry, writing.Token);
                    }
                }
                catch (SynologyException e) when (e.Rejected)
                {
                    marks.Remove(pending);
                    Save(marks);
                    throw;
                }

                // DSM doesn't say what it made, so it's read back, and only taken as Rigging's if it's what was sent.
                var made = (await dsm.ListAsync(writing.Token))
                    .Select(e => (Entry: e, Rule: Read(connection, e, marks)))
                    .FirstOrDefault(p => p.Rule is not null && IsFor(p.Rule));
                if (made.Rule is null)
                {
                    return new ProxyChange(false, "DSM took the rule but doesn't list it.");
                }

                if (!Holds(made.Entry, entry) || (existing.Rule is { } previous && previous.Id != made.Rule.Id))
                {
                    return new ProxyChange(false, $"The rule for {source} isn't what Rigging sent; check it in DSM.");
                }

                marks.Remove(pending);
                marks[Key(connection, made.Rule.Id)] = Mark(made.Entry);
                Save(marks);
                return new ProxyChange(true,
                    $"{source} goes to {args.DestinationScheme}://{destination}:{args.DestinationPort} on {connection.Name}.",
                    connection.Id, made.Rule.Id, existing.Entry is null);
            }, ct);
        }
        catch (Exception e) when (IsFailure(e, ct))
        {
            return new(false, Describe(e));
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<ProxyChange> DeleteDsmAsync(ProxyDeleteArgs args, CancellationToken ct)
    {
        if (Find(args.ConnectionId) is not { } connection)
        {
            return new(false, "That reverse proxy isn't set up on this host's agent any more.", Kept: true);
        }

        var source = args.SourceHost?.Trim().TrimEnd('.').ToLowerInvariant();
        await _lock.WaitAsync(ct);
        try
        {
            return await WithSessionAsync(connection, async (dsm, token) =>
            {
                var marks = Marks();
                var found = (await dsm.ListAsync(token)).Select(e => Read(connection, e, marks)).OfType<ProxyRule>().ToList();
                // By id, or, when there's none or it's gone (made again with the reply lost), by name and port.
                List<ProxyRule> ByName() => [.. found.Where(r => r.SourceHost.Equals(source, StringComparison.OrdinalIgnoreCase)
                    && r.SourcePort == args.SourcePort)];
                found = found.Exists(r => r.Id == args.Id) ? [.. found.Where(r => r.Id == args.Id)] : ByName();
                if (found.Count == 0)
                {
                    return new ProxyChange(true, "Already gone.", connection.Id, args.Id);
                }

                var owned = found.Where(r => r.Owned).ToList();
                if (owned.Count == 0)
                {
                    return new ProxyChange(false,
                        $"The rule for {found[0].SourceHost} wasn't made by Rigging or was changed since, so it's left alone.",
                        connection.Id, args.Id, Kept: true);
                }

                using var writing = new CancellationTokenSource(WriteLimit);
                foreach (var rule in owned)
                {
                    await dsm.DeleteAsync(rule.Id, writing.Token);
                    marks.Remove(Key(connection, rule.Id));
                    marks.Remove(PendingKey(connection, rule.SourceHost, rule.SourcePort));
                    Save(marks);
                }

                return new ProxyChange(true, $"Removed the rule for {owned[0].SourceHost}.", connection.Id, args.Id);
            }, ct);
        }
        catch (Exception e) when (IsFailure(e, ct))
        {
            return new(false, Describe(e));
        }
        finally
        {
            _lock.Release();
        }
    }

    private IReadOnlyList<ConnectionValues> Proxies() =>
        [.. store.List(ConnectionKind.ReverseProxy).Where(c => c.Provider == ProviderCatalog.SynologyProxy)];

    private ConnectionValues? Find(string? id) => Proxies().FirstOrDefault(c => id is null || c.Id == id);

    private async Task<T> WithSessionAsync<T>(
        ConnectionValues connection, Func<SynologyClient, CancellationToken, Task<T>> work, CancellationToken ct)
    {
        var account = connection.Value("account");
        var password = connection.Secret("password");
        if (!Uri.TryCreate(connection.Value("url"), UriKind.Absolute, out var address) || account is null || password is null)
        {
            throw new SynologyException("Enter the DSM address, account and password.");
        }

        // The DSM password goes with the sign-in, so only over TLS.
        if (address.Scheme != Uri.UriSchemeHttps)
        {
            throw new SynologyException("Use DSM's https address (port 5001), so the password isn't sent in the clear.");
        }

        using var handler = handlers(connection.Value("fingerprint"));
        using var dsm = new SynologyClient(
            new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) }, address);
        await dsm.LoginAsync(account, password, ct);
        try
        {
            return await work(dsm, ct);
        }
        finally
        {
            // With its own time, so a request that went away can't turn a finished change into a failure.
            using var leaving = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try
            {
                await dsm.LogoutAsync(leaving.Token);
            }
            catch (Exception e) when (IsFailure(e, CancellationToken.None) || e is OperationCanceledException)
            {
                // The session times out by itself.
            }
        }
    }

    private static JsonObject NewEntry() => new()
    {
        ["frontend"] = new JsonObject { ["acl"] = null, ["https"] = new JsonObject { ["hsts"] = false } },
        ["backend"] = new JsonObject(),
        ["proxy_connect_timeout"] = 60,
        ["proxy_read_timeout"] = 60,
        ["proxy_send_timeout"] = 60,
        ["proxy_http_version"] = 1,
        ["proxy_intercept_errors"] = false,
        // DSM's "WebSocket" preset.
        ["customize_headers"] = new JsonArray(
            new JsonObject { ["name"] = "Upgrade", ["value"] = "$http_upgrade" },
            new JsonObject { ["name"] = "Connection", ["value"] = "$connection_upgrade" }),
    };

    private static JsonObject Child(JsonObject parent, string name)
    {
        if (parent[name] is not JsonObject child)
        {
            child = [];
            parent[name] = child;
        }

        return child;
    }

    private static void Set(JsonObject endpoint, string host, int port, string scheme)
    {
        endpoint["fqdn"] = host;
        endpoint["port"] = port;
        endpoint["protocol"] = scheme == "https" ? 1 : 0;
    }

    private static ProxyRule? Read(ConnectionValues connection, JsonObject entry, Dictionary<string, string> marks)
    {
        try
        {
            if ((entry["UUID"] ?? entry["uuid"])?.ToString() is not { } id
                || entry["frontend"] is not JsonObject front || entry["backend"] is not JsonObject back)
            {
                return null;
            }

            var rule = new ProxyRule(connection.Id, connection.Name, id, entry["description"]?.ToString() ?? "",
                (int?)front["protocol"] == 1 ? "https" : "http", front["fqdn"]?.ToString() ?? "", (int?)front["port"] ?? 0,
                (int?)back["protocol"] == 1 ? "https" : "http", back["fqdn"]?.ToString() ?? "", (int?)back["port"] ?? 0, false);
            return rule with
            {
                Owned = marks.GetValueOrDefault(Key(connection, id)) == Mark(entry)
                    || (marks.GetValueOrDefault(PendingKey(connection, rule.SourceHost, rule.SourcePort)) is { } sent
                        && JsonNode.Parse(sent) is JsonObject asked && Holds(entry, asked)),
            };
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or JsonException)
        {
            return null;
        }
    }

    // Tied to the DSM address too: a connection pointed at another NAS owns nothing there.
    private static string Key(ConnectionValues connection, string id) => $"{Scope(connection)}/{id}";

    private static string PendingKey(ConnectionValues connection, string source, int port) =>
        $"pending:{Scope(connection)}/{source.ToLowerInvariant()}:{port}";

    private static string Scope(ConnectionValues connection) =>
        Uri.TryCreate(connection.Value("url"), UriKind.Absolute, out var uri)
            ? $"{connection.Id}@{uri.Authority.ToLowerInvariant()}"
            : connection.Id;

    // The whole entry, so any edit in DSM (access control, headers, description) makes it no longer Rigging's.
    private static string Mark(JsonObject entry) => Hash(Canonical(entry));

    // Everything that was sent is there unchanged; DSM may have added fields of its own.
    private static bool Holds(JsonNode? actual, JsonNode? sent) => sent switch
    {
        JsonObject o => actual is JsonObject a
            && o.Where(p => p.Key is not ("UUID" or "uuid" or "_key")).All(p => Holds(a[p.Key], p.Value)),
        _ => Canonical(actual) == Canonical(sent),
    };

    private static string Hash(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..32];

    private static string Canonical(JsonNode? node) => node switch
    {
        JsonObject o => "{" + string.Join(',', o.Where(p => p.Key is not ("UUID" or "uuid" or "_key"))
            .OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => $"{p.Key}:{Canonical(p.Value)}")) + "}",
        JsonArray a => "[" + string.Join(',', a.Select(Canonical)) + "]",
        null => "null",
        _ => node.ToJsonString(),
    };

    private Dictionary<string, string> Marks()
    {
        try
        {
            return File.Exists(_ledger)
                ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(_ledger), RiggingJson.Options) ?? []
                : [];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return [];
        }
    }

    private void Save(Dictionary<string, string> marks)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_ledger)!);
        KeyFiles.WriteOwnerOnly(_ledger, JsonSerializer.Serialize(marks, RiggingJson.Options));
    }

    private static bool IsFailure(Exception e, CancellationToken ct) =>
        e is SynologyException or HttpRequestException or IOException or UnauthorizedAccessException
        || (e is OperationCanceledException && !ct.IsCancellationRequested);

    private static string Describe(Exception e) =>
        e is SynologyException ? e.Message
        : e is UnauthorizedAccessException ? "The agent couldn't write its state folder."
        : "The agent couldn't reach DSM at that address (for a self-signed certificate, enter its fingerprint).";

    [GeneratedRegex(@"^[A-Za-z0-9_]([A-Za-z0-9_.:-]{0,251}[A-Za-z0-9])?\z")]
    private static partial Regex HostName();
}
