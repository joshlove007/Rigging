using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Rigging.Agent.Settings;
using Rigging.Contracts;

namespace Rigging.Agent.Azure;

/// <summary>
/// Sets Azure DNS up by signing in: a device code sign-in, the zones the account can see, then an app registration
/// with a secret and DNS Zone Contributor on the chosen zones only. The account's tokens stay in this process's
/// memory, are dropped when the connection is made (or after 20 minutes), and never leave the agent; the new secret
/// goes straight into the agent's state folder.
/// </summary>
internal sealed partial class AzureSetup(
    HttpMessageHandler handler, ConnectionStore store, AgentSettings defaults, AzureDnsTest test,
    Func<string, string?> environment, TimeProvider time, TextWriter log) : IDisposable
{
    /// <summary>The Azure CLI's public client, which allows device code sign-in for Azure and Graph.</summary>
    public const string DefaultClientId = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";

    private const string Login = "https://login.microsoftonline.com/";
    private const string Management = "https://management.azure.com/";
    private const string Graph = "https://graph.microsoft.com/v1.0/";
    private const string ManagementScope = "https://management.azure.com/.default offline_access openid";
    private const string GraphScope = "https://graph.microsoft.com/.default offline_access";
    private const string DnsZoneContributor = "befefa01-2a29-4197-83a8-272ff33ce314";
    private const int MaxZones = 50;

    private static readonly TimeSpan SessionLife = TimeSpan.FromMinutes(20);
    private static readonly TimeSpan CreateLimit = TimeSpan.FromMinutes(3);

    private readonly HttpClient _http = new(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(30) };
    private readonly SemaphoreSlim _lock = new(1, 1);
    private Session? _session;
    private ITimer? _expiry;

    /// <summary>The wait between tries while Azure catches up with what was just made.</summary>
    internal TimeSpan RetryDelay { get; init; } = TimeSpan.FromSeconds(5);

    private sealed class Session
    {
        public required string Id { get; init; }
        public required string ClientId { get; init; }
        public required string Tenant { get; set; }
        public required string DeviceCode { get; init; }
        public required DateTimeOffset Expires { get; set; }
        public required TimeSpan Interval { get; set; }
        public DateTimeOffset NextPoll { get; set; }
        public string? AccessToken { get; set; }
        public string? RefreshToken { get; set; }
        public string? Failure { get; set; }
        public IReadOnlyList<AzureZone>? Zones { get; set; }
    }

    private sealed class AzureFailure(string message, HttpStatusCode? status = null, string? code = null) : Exception(message)
    {
        public HttpStatusCode? Status { get; } = status;

        public string? Code { get; } = code;
    }

    public void Dispose()
    {
        Forget();
        _http.Dispose();
        _lock.Dispose();
    }

    public async Task<AzureSignIn> StartAsync(AzureSignInArgs args, CancellationToken ct)
    {
        var tenant = Clean(args.Tenant) ?? "organizations";
        var clientId = Clean(args.ClientId) ?? Clean(environment("RIGGING_AZURE_CLIENT_ID")) ?? DefaultClientId;
        AzureSignIn Problem(string message) => new(null, null, null, time.GetUtcNow(), 0, message);
        if (!TenantShape().IsMatch(tenant))
        {
            return Problem("The tenant is its id or a domain, such as contoso.onmicrosoft.com.");
        }

        if (!Guid.TryParse(clientId, out _))
        {
            return Problem("The client ID is the public app's GUID.");
        }

        await _lock.WaitAsync(ct);
        try
        {
            var (status, body) = await PostFormAsync($"{Login}{tenant}/oauth2/v2.0/devicecode",
                new() { ["client_id"] = clientId, ["scope"] = ManagementScope }, ct);
            if (status != HttpStatusCode.OK || (string?)body["device_code"] is not { } deviceCode
                || (string?)body["user_code"] is not { } userCode)
            {
                return Problem($"Azure wouldn't start a sign-in ({Code(body)}). Check the tenant and client ID.");
            }

            var interval = TimeSpan.FromSeconds(Math.Clamp((int?)body["interval"] ?? 5, 1, 60));
            var expires = time.GetUtcNow() + TimeSpan.FromSeconds(Math.Clamp((int?)body["expires_in"] ?? 900, 60, 3600));
            _session = new Session
            {
                Id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(12)),
                ClientId = clientId,
                Tenant = tenant,
                DeviceCode = deviceCode,
                Expires = expires,
                Interval = interval,
            };
            ForgetAfter(_session, expires - time.GetUtcNow());
            return new(_session.Id, userCode, (string?)body["verification_uri"] ?? "https://microsoft.com/devicelogin",
                expires, (int)interval.TotalSeconds);
        }
        catch (Exception e) when (IsUnreachable(e, ct))
        {
            return Problem("The agent couldn't reach Azure.");
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>Asks Azure whether the code has been typed yet, and then which zones there are.</summary>
    public async Task<AzureSignInStatus> StatusAsync(AzureSessionArgs args, CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (Current(args.SessionId) is not { } session)
            {
                return Failed("That sign-in has ended. Start again.");
            }

            if (session.Failure is { } failure)
            {
                return Failed(failure);
            }

            if (session.AccessToken is null)
            {
                await PollAsync(session, ct);
                if (session.Failure is { } refused)
                {
                    return Failed(refused);
                }

                if (session.AccessToken is null)
                {
                    return new(AzureSignInStates.Pending, "Waiting for the code to be entered.", []);
                }
            }

            session.Zones ??= await ZonesAsync(session, ct);
            return new(AzureSignInStates.SignedIn,
                session.Zones.Count == 0 ? "This account can't see any DNS zones." : null, session.Zones);
        }
        catch (AzureFailure e)
        {
            return new(AzureSignInStates.SignedIn, e.Message, []);
        }
        catch (Exception e) when (IsUnreachable(e, ct))
        {
            return new(AzureSignInStates.Pending, "The agent couldn't reach Azure; trying again.", []);
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<bool> CancelAsync(AzureSessionArgs args, CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (Current(args.SessionId) is null)
            {
                return false;
            }

            Forget();
            return true;
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>
    /// Makes the app, its secret and role assignments, and saves them. Once started it runs to the end (or removes what
    /// it made), even if the request that asked for it goes away.
    /// </summary>
    public async Task<ConnectionReply> CreateAsync(AzureCreateArgs args, CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        // On its own, so a dropped connection neither stops it halfway nor waits for it before reconnecting.
        var work = Task.Run(async () =>
        {
            try
            {
                using var limit = new CancellationTokenSource(CreateLimit);
                var reply = await CreateLockedAsync(args, limit.Token);
                await log.WriteLineAsync(ReadCommands.TerminalSafe(
                    $"azure.create {args.Name}: {(reply.Ok ? "" : "failed: ")}{reply.Message}"));
                return reply;
            }
            finally
            {
                _lock.Release();
            }
        }, CancellationToken.None);
        return await work.WaitAsync(ct);
    }

    private async Task<ConnectionReply> CreateLockedAsync(AzureCreateArgs args, CancellationToken ct)
    {
        if (Current(args.SessionId) is not { AccessToken: not null, Zones: { } known } session)
        {
            return new(false, "Sign in to Azure first.");
        }

        var chosen = args.Zones.Select(line => known.FirstOrDefault(z => z.Line.Equals(line, StringComparison.OrdinalIgnoreCase)))
            .ToList();
        if (chosen.Count is 0 or > MaxZones || chosen.Any(z => z is null))
        {
            return new(false, "Choose one or more of the listed zones.");
        }

        if (args.Name.Trim().Length is 0 or > 60)
        {
            return new(false, "Name the connection (up to 60 characters).");
        }

        if (args.Ttl is < 1 or > 86400)
        {
            return new(false, "The TTL is 1 to 86400 seconds.");
        }

        if (string.Join('\n', chosen.Select(z => z!.Line)).Length > ConnectionStore.MaxValueLength)
        {
            return new(false, "That's more zones than one connection holds. Choose fewer and add another connection.");
        }

        if (args.ConnectionId == ProviderCatalog.AzureDns && chosen.Count > 1)
        {
            return new(false, "The first Azure DNS connection holds one zone. Choose one, or add a new connection.");
        }

        if (args.ConnectionId is { } existing && existing != ProviderCatalog.AzureDns
            && store.Get(existing) is not { Provider: ProviderCatalog.AzureDns })
        {
            return new(false, "There's no such connection.");
        }

        string? appObjectId = null;
        var assignments = new List<string>();
        string? saved = null;
        try
        {
            var management = session.AccessToken!;
            var graph = await RefreshAsync(session, GraphScope, ct);
            var app = await SendAsync(HttpMethod.Post, $"{Graph}applications", graph,
                new JsonObject
                {
                    ["displayName"] = $"Rigging DNS ({args.Name.Trim()})",
                    ["signInAudience"] = "AzureADMyOrg",
                }, ct);
            appObjectId = Required(app, "id");
            var clientId = Required(app, "appId");
            var principal = await RetryAsync(() => SendAsync(HttpMethod.Post, $"{Graph}servicePrincipals", graph,
                new JsonObject { ["appId"] = clientId }, ct), ct);
            var principalId = Required(principal, "id");
            var password = await RetryAsync(() => SendAsync(HttpMethod.Post, $"{Graph}applications/{Uri.EscapeDataString(appObjectId)}/addPassword",
                graph, new JsonObject
                {
                    ["passwordCredential"] = new JsonObject
                    {
                        ["displayName"] = "Rigging",
                        ["endDateTime"] = time.GetUtcNow().AddYears(2).ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture),
                    },
                }, ct), ct);
            var secret = Required(password, "secretText");

            foreach (var zone in chosen)
            {
                var scope = $"subscriptions/{zone!.SubscriptionId}/resourceGroups/{Uri.EscapeDataString(zone.ResourceGroup)}"
                    + $"/providers/Microsoft.Network/dnsZones/{zone.Zone}";
                var assignment = $"{Management}{scope}/providers/Microsoft.Authorization/roleAssignments/{Guid.NewGuid()}?api-version=2022-04-01";
                await RetryAsync(() => SendAsync(HttpMethod.Put, assignment, management, new JsonObject
                {
                    ["properties"] = new JsonObject
                    {
                        ["roleDefinitionId"] =
                            $"/subscriptions/{zone.SubscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{DnsZoneContributor}",
                        ["principalId"] = principalId,
                        ["principalType"] = "ServicePrincipal",
                    },
                }, ct), ct);
                assignments.Add(assignment);
            }

            saved = Save(args, session.Tenant, clientId, secret, [.. chosen.Select(z => z!)]);
            Forget();
            return await TestAsync(saved, [.. chosen.Select(z => z!)], ct);
        }
        catch (Exception e) when (e is AzureFailure or AgentRefusal or IOException or UnauthorizedAccessException
            or HttpRequestException or OperationCanceledException)
        {
            var message = e switch
            {
                AzureFailure { Status: HttpStatusCode.Forbidden } =>
                    $"{e.Message} Your account needs permission to register apps and to assign roles on the zones (Owner or User Access Administrator).",
                AzureFailure or AgentRefusal => e.Message,
                HttpRequestException or OperationCanceledException => "Azure didn't answer in time.",
                _ => "The agent couldn't write its state folder.",
            };
            if (saved is not null)
            {
                return new(true, $"Saved, but the test didn't finish: {message}", saved);
            }

            if (appObjectId is not null && !await RemoveAsync(session, appObjectId, assignments))
            {
                message += " Rigging couldn't remove the app registration it made; delete \"Rigging DNS\" in Entra.";
            }

            return new(false, message);
        }
    }

    private string Save(AzureCreateArgs args, string tenant, string clientId, string secret, IReadOnlyList<AzureZone> zones)
    {
        if (args.ConnectionId == ProviderCatalog.AzureDns)
        {
            var zone = zones[0];
            defaults.SaveDns(new(tenant, zone.SubscriptionId, zone.ResourceGroup, zone.Zone, clientId, args.Ttl), secret,
                clearSecret: false);
            return ProviderCatalog.AzureDns;
        }

        var values = new Dictionary<string, string>
        {
            ["tenantId"] = tenant,
            ["clientId"] = clientId,
            ["zones"] = string.Join('\n', zones.Select(z => z.Line)),
        };
        if (args.Ttl is { } ttl)
        {
            values["ttl"] = ttl.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        return store.Save(args.ConnectionId, ProviderCatalog.AzureDns, args.Name, values,
            new Dictionary<string, string> { ["clientSecret"] = secret }, []);
    }

    // A new secret and role take a while to reach every part of Azure.
    private async Task<ConnectionReply> TestAsync(string id, IReadOnlyList<AzureZone> zones, CancellationToken ct)
    {
        var message = "";
        for (var attempt = 0; attempt < 8; attempt++)
        {
            if (attempt > 0)
            {
                await Task.Delay(RetryDelay, time, ct);
            }

            bool ok;
            if (id == ProviderCatalog.AzureDns)
            {
                var (dns, view) = defaults.Dns();
                (ok, message) = dns is null ? (false, view.Problem ?? "") : await test.TestOneAsync(dns, ct);
            }
            else
            {
                (ok, message) = await test.TestAsync(store.Get(id)!, ct);
            }

            if (ok)
            {
                return new(true, $"Connected to {string.Join(", ", zones.Select(z => z.Zone))}.", id);
            }
        }

        return new(true, $"Saved, but the test hasn't passed yet. Azure may need a few more minutes; test it again. {message}", id);
    }

    // The app goes first, so nothing is left that could use its secret; then each role assignment on its own.
    private async Task<bool> RemoveAsync(Session session, string appObjectId, IReadOnlyList<string> assignments)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var removed = true;
        try
        {
            var graph = await RefreshAsync(session, GraphScope, limit.Token);
            await SendAsync(HttpMethod.Delete, $"{Graph}applications/{Uri.EscapeDataString(appObjectId)}", graph, null, limit.Token);
        }
        catch (Exception e) when (e is AzureFailure or HttpRequestException or OperationCanceledException)
        {
            removed = false;
        }

        foreach (var assignment in assignments)
        {
            try
            {
                await SendAsync(HttpMethod.Delete, assignment, session.AccessToken!, null, limit.Token);
            }
            catch (Exception e) when (e is AzureFailure or HttpRequestException or OperationCanceledException)
            {
                // A role held by a deleted app grants nothing.
            }
        }

        return removed;
    }

    private async Task PollAsync(Session session, CancellationToken ct)
    {
        if (time.GetUtcNow() < session.NextPoll)
        {
            return;
        }

        session.NextPoll = time.GetUtcNow() + session.Interval;
        var (status, body) = await PostFormAsync($"{Login}{session.Tenant}/oauth2/v2.0/token", new()
        {
            ["grant_type"] = "urn:ietf:params:oauth:grant-type:device_code",
            ["client_id"] = session.ClientId,
            ["device_code"] = session.DeviceCode,
        }, ct);
        if (status == HttpStatusCode.OK && (string?)body["access_token"] is { } token)
        {
            session.AccessToken = token;
            session.RefreshToken = (string?)body["refresh_token"];
            session.Tenant = TenantOf(token) ?? session.Tenant;
            session.Expires = time.GetUtcNow() + SessionLife;
            ForgetAfter(session, SessionLife);
            return;
        }

        switch ((string?)body["error"])
        {
            case "authorization_pending":
                break;
            case "slow_down":
                session.Interval += TimeSpan.FromSeconds(5);
                session.NextPoll = time.GetUtcNow() + session.Interval;
                break;
            case "expired_token":
                session.Failure = "The code expired. Start again.";
                break;
            case "authorization_declined":
                session.Failure = "The sign-in was declined.";
                break;
            default:
                session.Failure = $"Azure refused the sign-in ({Code(body)}). Conditional access may block device code sign-in.";
                break;
        }
    }

    private async Task<string> RefreshAsync(Session session, string scope, CancellationToken ct)
    {
        var (status, body) = await PostFormAsync($"{Login}{session.Tenant}/oauth2/v2.0/token", new()
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = session.ClientId,
            ["refresh_token"] = session.RefreshToken ?? "",
            ["scope"] = scope,
        }, ct);
        if (status != HttpStatusCode.OK || (string?)body["access_token"] is not { } token)
        {
            throw new AzureFailure($"Azure wouldn't allow managing app registrations ({Code(body)}).");
        }

        session.RefreshToken = (string?)body["refresh_token"] ?? session.RefreshToken;
        return token;
    }

    private async Task<IReadOnlyList<AzureZone>> ZonesAsync(Session session, CancellationToken ct)
    {
        var zones = new List<AzureZone>();
        var subscriptions = await ListAsync($"{Management}subscriptions?api-version=2022-12-01", session.AccessToken!, ct);
        foreach (var subscription in subscriptions)
        {
            if ((string?)subscription["subscriptionId"] is not { } id || !Guid.TryParse(id, out _))
            {
                continue;
            }

            var name = (string?)subscription["displayName"] ?? id;
            IReadOnlyList<JsonNode> found;
            try
            {
                found = await ListAsync(
                    $"{Management}subscriptions/{id}/providers/Microsoft.Network/dnszones?api-version=2018-05-01",
                    session.AccessToken!, ct);
            }
            catch (AzureFailure e) when (e.Status is HttpStatusCode.Forbidden or HttpStatusCode.NotFound or HttpStatusCode.Conflict)
            {
                // No access, or the subscription doesn't use DNS.
                continue;
            }

            foreach (var zone in found)
            {
                // /subscriptions/{id}/resourceGroups/{group}/providers/Microsoft.Network/dnszones/{name}
                var parts = ((string?)zone["id"])?.Split('/', StringSplitOptions.RemoveEmptyEntries);
                if (parts is [_, _, _, var group, .., var zoneName]
                    && (string?)zone["properties"]?["zoneType"] is not "Private")
                {
                    zones.Add(new(id, name, group, zoneName.ToLowerInvariant()));
                }
            }
        }

        return [.. zones.OrderBy(z => z.Zone, StringComparer.Ordinal).ThenBy(z => z.SubscriptionName, StringComparer.Ordinal)];
    }

    private async Task<IReadOnlyList<JsonNode>> ListAsync(string url, string token, CancellationToken ct)
    {
        var items = new List<JsonNode>();
        string? next = url;
        for (var page = 0; next is not null && page < 20; page++)
        {
            // Azure names the next page; the token only goes there while it's still Azure.
            if (!next.StartsWith(Management, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            var body = await SendAsync(HttpMethod.Get, next, token, null, ct);
            items.AddRange((body["value"] as JsonArray)?.OfType<JsonNode>() ?? []);
            next = (string?)body["nextLink"];
        }

        return items;
    }

    private async Task<JsonNode> SendAsync(HttpMethod method, string url, string token, JsonNode? content, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (content is not null)
        {
            request.Content = JsonContent.Create(content);
        }

        using var response = await _http.SendAsync(request, ct);
        var body = await ReadJsonAsync(response, ct);
        if (response.IsSuccessStatusCode)
        {
            return body;
        }

        var code = body["error"]?["code"]?.ToString();
        if (code == "RoleAssignmentExists")
        {
            return body;
        }

        var what = url.StartsWith(Graph, StringComparison.Ordinal) ? "Entra" : "Azure";
        throw new AzureFailure(
            $"{what} refused {(method == HttpMethod.Get ? "a lookup" : "a change")} ({Safe(code) ?? ((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture)}).",
            response.StatusCode, code);
    }

    // Something just created isn't visible everywhere at once.
    private async Task<JsonNode> RetryAsync(Func<Task<JsonNode>> send, CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return await send();
            }
            catch (AzureFailure e) when (attempt < 8 && (e.Status == HttpStatusCode.NotFound
                || e.Code is "PrincipalNotFound" or "Request_ResourceNotFound" or "NoBackingApplicationObject"
                || (e.Status == HttpStatusCode.BadRequest && e.Code == "Request_BadRequest")))
            {
                await Task.Delay(RetryDelay, time, ct);
            }
        }
    }

    private async Task<(HttpStatusCode Status, JsonNode Body)> PostFormAsync(
        string url, Dictionary<string, string> form, CancellationToken ct)
    {
        using var content = new FormUrlEncodedContent(form);
        using var response = await _http.PostAsync(new Uri(url), content, ct);
        return (response.StatusCode, await ReadJsonAsync(response, ct));
    }

    private static async Task<JsonNode> ReadJsonAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            return JsonNode.Parse(await response.Content.ReadAsStringAsync(ct)) as JsonObject ?? [];
        }
        catch (JsonException)
        {
            return new JsonObject();
        }
    }

    private Session? Current(string sessionId)
    {
        if (_session is { } session && time.GetUtcNow() >= session.Expires)
        {
            Forget();
        }

        return _session?.Id == sessionId ? _session : null;
    }

    private void Forget()
    {
        Interlocked.Exchange(ref _session, null);
        _expiry?.Dispose();
        _expiry = null;
    }

    // The tokens go when their time is up, even if nobody asks again. The timer holds only the id, not the tokens.
    private void ForgetAfter(Session session, TimeSpan delay)
    {
        _expiry?.Dispose();
        _expiry = time.CreateTimer(Expire, session.Id, delay, Timeout.InfiniteTimeSpan);
    }

    private void Expire(object? id)
    {
        if (_session is { } current && current.Id == (string?)id)
        {
            Interlocked.CompareExchange(ref _session, null, current);
        }
    }

    private static AzureSignInStatus Failed(string message) => new(AzureSignInStates.Failed, message, []);

    private static string Required(JsonNode node, string key) =>
        node[key]?.ToString() is { Length: > 0 } value ? value : throw new AzureFailure("Azure's answer couldn't be read.");

    // Azure's error codes are short words; anything else it says isn't repeated.
    private static string Code(JsonNode body) => Safe(body["error"] is JsonValue v ? v.ToString() : body["error"]?["code"]?.ToString()) ?? "no reason";

    private static string? Safe(string? code) => code is not null && ErrorCode().IsMatch(code) ? code : null;

    private static string? TenantOf(string jwt)
    {
        try
        {
            var parts = jwt.Split('.');
            if (parts.Length < 2)
            {
                return null;
            }

            var tid = JsonNode.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[1])))?["tid"]?.ToString();
            return Guid.TryParse(tid, out _) ? tid : null;
        }
        catch (Exception e) when (e is JsonException or FormatException or InvalidOperationException)
        {
            return null;
        }
    }

    private static bool IsUnreachable(Exception e, CancellationToken ct) =>
        e is HttpRequestException or IOException || (e is OperationCanceledException && !ct.IsCancellationRequested);

    private static string? Clean(string? value) => value?.Trim() is { Length: > 0 } text ? text : null;

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}\z")]
    private static partial Regex TenantShape();

    [GeneratedRegex(@"^[A-Za-z0-9_.]{1,80}\z")]
    private static partial Regex ErrorCode();
}
