using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Rigging.Agent.Settings;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Proxy;

/// <summary>
/// The reverse proxy ops. Rigging remembers each rule it made (in the state folder) with a mark of what it wrote, and
/// only changes or removes a rule that still matches its mark.
/// </summary>
internal sealed partial class ProxyOperations(
    ConnectionStore store, string stateDirectory, Func<string?, HttpMessageHandler> handlers) : IProviderTest, IDisposable
{
    private readonly string _ledger = Path.Combine(stateDirectory, AgentSettings.Folder, "proxy-rules.json");
    private readonly SemaphoreSlim _lock = new(1, 1);

    public string Provider => ProviderCatalog.SynologyProxy;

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

        return new(rules, problems, addresses);
    }

    public async Task<ProxyChange> SaveAsync(ProxySaveArgs args, CancellationToken ct)
    {
        if (Find(args.ConnectionId) is not { } connection)
        {
            return new(false, "No reverse proxy is set up on this host's agent.");
        }

        var source = args.SourceHost.Trim().TrimEnd('.').ToLowerInvariant();
        var destination = args.DestinationHost.Trim().ToLowerInvariant();
        if (!HostName().IsMatch(source) || !source.Contains('.', StringComparison.Ordinal) || !HostName().IsMatch(destination)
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
                if (existing.Entry is null)
                {
                    await dsm.CreateAsync(entry, token);
                }
                else
                {
                    await dsm.UpdateAsync(entry, token);
                }

                // DSM doesn't say what it made, so it's read back.
                var made = (await dsm.ListAsync(token)).Select(e => Read(connection, e, marks))
                    .FirstOrDefault(r => r is not null && IsFor(r));
                if (made is null)
                {
                    return new ProxyChange(false, "DSM took the rule but doesn't list it.");
                }

                marks[Key(connection.Id, made.Id)] = Mark(made);
                Save(marks);
                return new ProxyChange(true,
                    $"{source} goes to {args.DestinationScheme}://{destination}:{args.DestinationPort} on {connection.Name}.",
                    connection.Id, made.Id, existing.Entry is null);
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

    public async Task<ProxyChange> DeleteAsync(ProxyDeleteArgs args, CancellationToken ct)
    {
        if (Find(args.ConnectionId) is not { } connection)
        {
            return new(false, "That reverse proxy isn't set up on this host's agent any more.");
        }

        await _lock.WaitAsync(ct);
        try
        {
            return await WithSessionAsync(connection, async (dsm, token) =>
            {
                var marks = Marks();
                var rule = (await dsm.ListAsync(token)).Select(e => Read(connection, e, marks))
                    .FirstOrDefault(r => r?.Id == args.Id);
                if (rule is null)
                {
                    return new ProxyChange(true, "Already gone.", connection.Id, args.Id);
                }

                if (!rule.Owned)
                {
                    return new ProxyChange(false,
                        $"The rule for {rule.SourceHost} wasn't made by Rigging or was changed since, so it's left alone.");
                }

                await dsm.DeleteAsync(args.Id, token);
                marks.Remove(Key(connection.Id, args.Id));
                Save(marks);
                return new ProxyChange(true, $"Removed the rule for {rule.SourceHost}.", connection.Id, args.Id);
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
            try
            {
                await dsm.LogoutAsync(ct);
            }
            catch (Exception e) when (IsFailure(e, ct))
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
            return rule with { Owned = marks.GetValueOrDefault(Key(connection.Id, id)) == Mark(rule) };
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException)
        {
            return null;
        }
    }

    private static string Key(string connectionId, string id) => $"{connectionId}/{id}";

    private static string Mark(ProxyRule r) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
        $"{r.SourceScheme}|{r.SourceHost.ToLowerInvariant()}|{r.SourcePort}|{r.DestinationScheme}|{r.DestinationHost.ToLowerInvariant()}|{r.DestinationPort}")))[..32];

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
