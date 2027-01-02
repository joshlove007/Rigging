using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Rigging.Contracts;

namespace Rigging.Tests.Engine;

/// <summary>Azure's token endpoint, the zone and its record sets, with ETag preconditions.</summary>
internal sealed class FakeAzure : HttpMessageHandler
{
    private int _etag;

    public Dictionary<string, (string ETag, JsonNode Properties)> Records { get; } = [];

    public List<string> Secrets { get; } = [];

    public int Calls { get; private set; }

    /// <summary>Writes happen, but Azure answers with a server error.</summary>
    public bool LoseAnswers { get; set; }

    public void Add(string key, string cname) =>
        Records[key] = ($"e{++_etag}", new JsonObject { ["TTL"] = 60, ["CNAMERecord"] = new JsonObject { ["cname"] = cname } });

    /// <summary>An A record someone else made (no Rigging mark).</summary>
    public void AddA(string name, string ip, long ttl = 3600, JsonObject? metadata = null)
    {
        var properties = new JsonObject { ["TTL"] = ttl, ["ARecords"] = new JsonArray(new JsonObject { ["ipv4Address"] = ip }) };
        if (metadata is not null)
        {
            properties["metadata"] = metadata;
        }

        Records["A/" + name] = ($"e{++_etag}", properties);
    }

    public JsonNode? Properties(string name) => Records.TryGetValue("A/" + name, out var r) ? r.Properties : null;

    public string? A(string name) =>
        Records.TryGetValue("A/" + name, out var r) ? (string?)r.Properties["ARecords"]![0]!["ipv4Address"] : null;

    public bool Marked(string name) => Records.TryGetValue("A/" + name, out var r) && r.Properties["metadata"] is not null;

    public string? Cname(string name) =>
        Records.TryGetValue("CNAME/" + name, out var r) ? (string?)r.Properties["CNAMERecord"]!["cname"] : null;

    /// <summary>The DNS zones a signed-in account sees, as "subscription/group/zone".</summary>
    public List<string> AccountZones { get; } = [];

    /// <summary>Graph and role assignment calls, as "METHOD path".</summary>
    public List<string> Setup { get; } = [];

    public bool RefuseRoles { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Calls++;
        var uri = request.RequestUri!;
        if (uri.Host == "login.microsoftonline.com")
        {
            var form = await request.Content!.ReadAsStringAsync(cancellationToken);
            if (uri.AbsolutePath.EndsWith("/devicecode", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, """{ "device_code": "dc", "user_code": "ABCD-EFGH", "verification_uri": "https://microsoft.com/devicelogin", "expires_in": 900, "interval": 1 }""");
            }

            if (form.Contains("grant_type=refresh_token", StringComparison.Ordinal) || form.Contains("device_code=dc", StringComparison.Ordinal))
            {
                return Json(HttpStatusCode.OK, """{ "access_token": "token", "refresh_token": "user-refresh", "expires_in": 3600 }""");
            }

            Secrets.Add(Uri.UnescapeDataString(form.Split('&').Single(p => p.StartsWith("client_secret=", StringComparison.Ordinal))[14..]));
            return Json(HttpStatusCode.OK, """{ "access_token": "token", "expires_in": 3600 }""");
        }

        Assert.Equal("token", request.Headers.Authorization!.Parameter);
        var parts = uri.AbsolutePath.Split('/');
        if (uri.Host == "graph.microsoft.com" || uri.AbsolutePath.Contains("/roleAssignments/", StringComparison.Ordinal))
        {
            Setup.Add($"{request.Method} {uri.AbsolutePath}");
            if (RefuseRoles && request.Method == HttpMethod.Put)
            {
                return Json(HttpStatusCode.Forbidden, """{ "error": { "code": "AuthorizationFailed" } }""");
            }

            return Json(HttpStatusCode.Created, parts[^1] == "addPassword"
                ? """{ "secretText": "made-secret" }"""
                : """{ "id": "object-1", "appId": "11111111-2222-3333-4444-555555555555" }""");
        }

        Assert.Equal("management.azure.com", uri.Host);
        if (parts[^1] == "subscriptions")
        {
            var subs = AccountZones.Select(z => z.Split('/')[0]).Distinct()
                .Select(s => (JsonNode)new JsonObject { ["subscriptionId"] = s, ["displayName"] = "Sub" });
            return Json(HttpStatusCode.OK, new JsonObject { ["value"] = new JsonArray([.. subs]) }.ToJsonString());
        }

        if (parts[^1] == "dnszones")
        {
            var found = AccountZones.Select(z => z.Split('/')).Where(z => z[0] == parts[2])
                .Select(z => (JsonNode)new JsonObject
                {
                    ["id"] = $"/subscriptions/{z[0]}/resourceGroups/{z[1]}/providers/Microsoft.Network/dnszones/{z[2]}",
                });
            return Json(HttpStatusCode.OK, new JsonObject { ["value"] = new JsonArray([.. found]) }.ToJsonString());
        }

        if (parts[^1] == "recordsets")
        {
            var items = new JsonArray([.. Records.Select(r => (JsonNode)new JsonObject
            {
                ["name"] = r.Key.Split('/')[1],
                ["type"] = "Microsoft.Network/dnszones/" + r.Key.Split('/')[0],
                ["properties"] = r.Value.Properties.DeepClone(),
            })]);
            return Json(HttpStatusCode.OK, new JsonObject { ["value"] = items }.ToJsonString());
        }

        if (parts[^2] == "dnsZones")
        {
            return Json(HttpStatusCode.OK, """{ "properties": { "numberOfRecordSets": 2 } }""");
        }

        var key = string.Join('/', parts[^2..]);
        var exists = Records.TryGetValue(key, out var record);
        var ifMatch = request.Headers.TryGetValues("If-Match", out var match) ? match.Single() : null;
        if ((ifMatch is not null && (!exists || record.ETag != ifMatch)) || (request.Headers.Contains("If-None-Match") && exists))
        {
            return Json(HttpStatusCode.PreconditionFailed, """{ "code": "PreconditionFailed" }""");
        }

        if (request.Method == HttpMethod.Put)
        {
            // Azure won't have a CNAME beside another record of the same name.
            var parts2 = key.Split('/');
            if (Records.ContainsKey((parts2[0] == "A" ? "CNAME/" : "A/") + parts2[1]))
            {
                return Json(HttpStatusCode.Conflict, """{ "code": "Conflict" }""");
            }

            var body = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!;
            Records[key] = ($"e{++_etag}", body["properties"]!.DeepClone());
            return Json(LoseAnswers ? HttpStatusCode.GatewayTimeout : HttpStatusCode.OK, "{}");
        }

        if (request.Method == HttpMethod.Delete)
        {
            Records.Remove(key);
            return Json(HttpStatusCode.OK, "{}");
        }

        return exists
            ? Json(HttpStatusCode.OK, new JsonObject { ["etag"] = record.ETag, ["properties"] = record.Properties.DeepClone() }.ToJsonString())
            : Json(HttpStatusCode.NotFound, """{ "code": "NotFound" }""");
    }

    public static HttpResponseMessage Json(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}

/// <summary>Arcane's project and container calls, with a key and optionally missing permissions.</summary>
internal sealed class FakeArcane : HttpMessageHandler
{
    public string ApiKey { get; set; } = "arc_test_key";

    public List<(string Line, string? Key, string Body)> Requests { get; } = [];

    public string Stream { get; set; } = "{\"type\":\"activity\",\"activityId\":\"a\"}\n{\"done\":true}\n";

    public string Projects { get; set; } =
        """{"success":true,"data":[{"id":"p1","name":"who","status":"running","serviceCount":1,"runningCount":1}],"pagination":{"totalItems":1}}""";

    public string Compose { get; set; } =
        """{"success":true,"data":{"composeFileName":"compose.yaml","composeContent":"services:\n  who:\n    image: traefik/whoami\n    environment:\n      - API_TOKEN=abc123\n","envContent":"DB_PASSWORD=hunter2\nTZ=Europe/Paris\n"}}""";

    /// <summary>Permissions the key doesn't have.</summary>
    public HashSet<string> Missing { get; } = [];

    /// <summary>Answers the backup calls, given the method, the path and the body; null leaves it to the rest.</summary>
    public Func<string, string, string, (HttpStatusCode Status, string Body)?>? Backups { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var key = request.Headers.TryGetValues("X-API-Key", out var values) ? values.Single() : null;
        var path = request.RequestUri!.PathAndQuery;
        Requests.Add(($"{request.Method} {path}", key,
            request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken)));
        if (key != ApiKey)
        {
            return FakeAzure.Json(HttpStatusCode.Unauthorized, "{}");
        }

        if (Backups?.Invoke(request.Method.Method, path, Requests[^1].Body) is { } answer)
        {
            return FakeAzure.Json(answer.Status, answer.Body);
        }

        var deploy = path.Contains("/deploy?", StringComparison.Ordinal);
        var permission = request.Method == HttpMethod.Get ? "projects:list"
            : deploy ? "projects:deploy"
            : !path.Contains("/containers/", StringComparison.Ordinal) ? "projects:create"
            : "containers:" + (path.EndsWith("/redeploy", StringComparison.Ordinal) ? "redeploy" : path.Split("action=")[^1]);
        if (Missing.Contains(permission))
        {
            return FakeAzure.Json(HttpStatusCode.Forbidden, "{}");
        }

        var body = request.Method == HttpMethod.Get
            ? path.EndsWith("/compose", StringComparison.Ordinal) ? Compose : Projects
            : deploy ? Stream : """{"success":true,"data":{"id":"p1"}}""";
        return FakeAzure.Json(HttpStatusCode.OK, body);
    }
}

/// <summary>
/// HomePort's admin API as far as wiring needs it. Direct writes work only with <see cref="DirectAllowed"/> ("Apply
/// without approval"); a plan applies once <see cref="PlanStatus"/> says so.
/// </summary>
internal sealed class FakeHomePort : HttpMessageHandler
{
    private int _id = 10;
    private JsonNode? _plan;
    private bool _planApplied;

    public bool DirectAllowed { get; set; }

    /// <summary>How a direct write is refused without <see cref="DirectAllowed"/>.</summary>
    public (HttpStatusCode Status, string Code) Refusal { get; set; } = (HttpStatusCode.Forbidden, "auth.high-risk");

    public string PlanStatus { get; set; } = "pending";

    public Dictionary<int, JsonNode> GateApps { get; } = [];

    public Dictionary<int, JsonNode> Tabs { get; } = [];

    public List<string> Writes { get; } = [];

    /// <summary>Refuses one direct write ("DELETE gate/apps/11") of a token that may otherwise make them.</summary>
    public Func<string, (HttpStatusCode Status, string Code)?>? RefuseWrite { get; set; }

    /// <summary>Answer deletes as done but keep the items, as a HomePort whose delete didn't take.</summary>
    public bool KeepDeleted { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.AbsolutePath["/api/admin/v1/".Length..];
        var body = request.Content is null ? null : JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken));
        if (request.Method != HttpMethod.Get)
        {
            Writes.Add($"{request.Method} {path}");
        }

        if (path.StartsWith("plans", StringComparison.Ordinal))
        {
            if (request.Method == HttpMethod.Post)
            {
                (_plan, _planApplied) = (body, false);
                return Json(HttpStatusCode.Created, Plan());
            }

            if (_plan is null)
            {
                return Json(HttpStatusCode.OK, """{ "items": [] }""");
            }

            if (PlanStatus == "applied" && !_planApplied)
            {
                _planApplied = true;
                foreach (var step in _plan["steps"]!.AsArray())
                {
                    Apply((string)step!["op"]!, step["body"], (int?)step["id"]);
                }
            }

            return Json(HttpStatusCode.OK, path == "plans" ? $$"""{ "items": [ {{Plan()}} ] }""" : Plan());
        }

        var items = path.StartsWith("gate/apps", StringComparison.Ordinal) ? GateApps
            : path.StartsWith("tabs", StringComparison.Ordinal) ? Tabs : [];
        if (request.Method == HttpMethod.Get)
        {
            if (int.TryParse(path.Split('/')[^1], out var id))
            {
                if (!items.TryGetValue(id, out var item))
                {
                    return Json(HttpStatusCode.NotFound, "");
                }

                var found = Json(HttpStatusCode.OK, item.ToJsonString());
                found.Headers.ETag = new($"\"{id}\"");
                return found;
            }

            return Json(HttpStatusCode.OK,
                new JsonObject { ["items"] = new JsonArray([.. items.Values.Select(v => v.DeepClone())]) }.ToJsonString());
        }

        // Without the switch (or on a HomePort without it) every direct write is refused.
        if (!DirectAllowed)
        {
            return Json(Refusal.Status, $$"""{ "code": "{{Refusal.Code}}" }""");
        }

        if (RefuseWrite?.Invoke($"{request.Method} {path}") is { } refused)
        {
            return Json(refused.Status, $$"""{ "code": "{{refused.Code}}" }""");
        }

        if (request.Method == HttpMethod.Delete)
        {
            Assert.True(request.Headers.Contains("If-Match"));
            var deleted = int.Parse(path.Split('/')[^1], System.Globalization.CultureInfo.InvariantCulture);
            if (!items.ContainsKey(deleted))
            {
                return Json(HttpStatusCode.NotFound, "");
            }

            if (!KeepDeleted)
            {
                items.Remove(deleted);
            }

            return new HttpResponseMessage(HttpStatusCode.NoContent);
        }

        Apply(path == "gate/import" ? "gate.import" : path == "tabs" ? "tab.create" : "category.create", body, null);
        return Json(HttpStatusCode.Created, "{}");
    }

    private void Apply(string op, JsonNode? body, int? id)
    {
        switch (op)
        {
            case "gate.import":
                foreach (var app in body!["apps"]!.AsArray())
                {
                    var made = app!.DeepClone().AsObject();
                    (made["id"], made["enabled"], made["owner"]) = (++_id, true, "rigging");
                    GateApps[_id] = made;
                }

                break;
            case "tab.create":
                var tab = body!.DeepClone().AsObject();
                (tab["id"], tab["enabled"], tab["owner"]) = (++_id, true, "rigging");
                Tabs[_id] = tab;
                break;
            case "tab.delete":
                if (!KeepDeleted)
                {
                    Tabs.Remove(id!.Value);
                }

                break;
            case "gate.app.delete":
                if (!KeepDeleted)
                {
                    GateApps.Remove(id!.Value);
                }

                break;
        }
    }

    private string Plan() => $$"""{ "id": "pl_1", "status": "{{PlanStatus}}", "approvalUrl": "/admin/plans/pl_1" }""";

    private static HttpResponseMessage Json(HttpStatusCode status, string body) => FakeAzure.Json(status, body);
}

/// <summary>DSM's login and reverse proxy WebAPI.</summary>
internal sealed class FakeSynology : HttpMessageHandler
{
    public string Password { get; set; } = "dsm-password";

    /// <summary>Refuse changes with this DSM error code.</summary>
    public int? Refuse { get; set; }

    /// <summary>Called as each request arrives.</summary>
    public Action? OnRequest { get; set; }

    public Dictionary<string, JsonObject> Rules { get; } = [];

    /// <summary>While set, listing the rules waits until it's completed, like a DSM that stopped answering.</summary>
    public TaskCompletionSource? HoldList { get; set; }

    public void Add(string source, int destinationPort)
    {
        var id = Guid.NewGuid().ToString();
        Rules[id] = new JsonObject
        {
            ["UUID"] = id,
            ["description"] = "made by hand",
            ["frontend"] = new JsonObject { ["fqdn"] = source, ["port"] = 443, ["protocol"] = 1 },
            ["backend"] = new JsonObject { ["fqdn"] = "localhost", ["port"] = destinationPort, ["protocol"] = 0 },
        };
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        OnRequest?.Invoke();
        Assert.Equal((HttpMethod.Post, "/webapi/entry.cgi", ""), (request.Method, request.RequestUri!.AbsolutePath, request.RequestUri.Query));
        var form = (await request.Content!.ReadAsStringAsync(cancellationToken)).Split('&').Select(p => p.Split('=', 2))
            .ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1].Replace('+', ' ')));
        if (form["api"] == "SYNO.API.Auth")
        {
            return form["method"] == "logout" || form["passwd"] == Password
                ? Answer("""{ "sid": "sid-1", "synotoken": "token-1" }""")
                : FakeAzure.Json(HttpStatusCode.OK, """{ "success": false, "error": { "code": 400 } }""");
        }

        Assert.Equal(("sid-1", "token-1"), (form["_sid"], request.Headers.GetValues("X-SYNO-TOKEN").Single()));
        if (Refuse is { } code && form["method"] is "create" or "update")
        {
            return FakeAzure.Json(HttpStatusCode.OK, $$"""{ "success": false, "error": { "code": {{code}} } }""");
        }

        if (form["method"] == "list" && HoldList is { } hold)
        {
            await hold.Task.WaitAsync(cancellationToken);
        }

        switch (form["method"])
        {
            case "create":
            case "update":
                var entry = JsonNode.Parse(form["entry"])!.AsObject();
                var id = (string?)entry["UUID"] ?? Guid.NewGuid().ToString();
                entry["UUID"] = id;
                Rules[id] = entry;
                break;
            case "delete":
                foreach (var gone in JsonNode.Parse(form["uuids"])!.AsArray())
                {
                    Rules.Remove((string)gone!);
                }

                break;
        }

        return Answer(new JsonObject { ["entries"] = new JsonArray([.. Rules.Values.Select(r => r.DeepClone())]) }.ToJsonString());
    }

    private static HttpResponseMessage Answer(string data) =>
        FakeAzure.Json(HttpStatusCode.OK, $$"""{ "success": true, "data": {{data}} }""");
}

/// <summary>DuckDNS's update API, and what its names resolve to.</summary>
internal sealed class FakeDuckDns : HttpMessageHandler
{
    public string Token { get; set; } = "duck-token";

    public HashSet<string> Owned { get; } = ["myhome"];

    public Dictionary<string, IPAddress> Addresses { get; } = [];

    public List<string> Queries { get; } = [];

    public Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct) =>
        Task.FromResult(Addresses.TryGetValue(host.Split('.')[^3], out var ip) ? new[] { ip } : []);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Assert.Equal(("www.duckdns.org", "/update"), (request.RequestUri!.Host, request.RequestUri.AbsolutePath));
        var query = request.RequestUri.Query.TrimStart('?').Split('&').Select(p => p.Split('=', 2))
            .ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1]));
        Queries.Add(request.RequestUri.Query);
        var ok = query["token"] == Token && Owned.Contains(query["domains"]);
        if (ok && !query.ContainsKey("txt"))
        {
            Addresses[query["domains"]] = IPAddress.Parse(query.GetValueOrDefault("ip", "203.0.113.9"));
        }

        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(ok ? "OK" : "KO") });
    }
}

/// <summary>A host's containers, settable by the test.</summary>
internal sealed class FakeDocker : IAgentOperations
{
    public Func<IReadOnlyList<ContainerInfo>> Containers { get; set; } = () => [];

    public IReadOnlyList<NetworkInfo> Networks { get; set; } = [];

    /// <summary>Each time the kept disk measurement was dropped, and whether the removal might go on.</summary>
    public List<bool> DiskForgotten { get; } = [];

    public void ForgetDiskUsage(bool stillClearing = false) => DiskForgotten.Add(stillClearing);

    public Task<InventorySnapshot> InventoryListAsync(CancellationToken ct) =>
        Task.FromResult(new InventorySnapshot(DateTimeOffset.UtcNow, Containers(), Networks));

    public Task<HostFacts> HostFactsAsync(CancellationToken ct) =>
        Task.FromResult(new HostFacts("0.1.0", "Linux", "x64", "fake-docker 1.0", null, 1000, DateTimeOffset.UtcNow));

    /// <summary>How many of the next inspects fail, as when Docker or its proxy is briefly away.</summary>
    public int InspectFails { get; set; }

    /// <summary>What a failing inspect throws.</summary>
    public Exception InspectError { get; set; } = new HttpRequestException("Docker answered 502.");

    public Task<ContainerInfo?> InventoryGetAsync(string idOrName, CancellationToken ct) =>
        InspectFails-- > 0 ? Task.FromException<ContainerInfo?>(InspectError)
            : Task.FromResult(Containers().FirstOrDefault(c => c.Name == idOrName || c.Id == idOrName));

    /// <summary>What a container keeps in its writable layer, by name; any other has nothing there.</summary>
    public Dictionary<string, WritableLayer> Writable { get; } = [];

    /// <summary>Names whose writable layer Docker can't report.</summary>
    public HashSet<string> WritableFails { get; } = [];

    public async Task<WritableLayer?> WritableLayerAsync(string idOrName, CancellationToken ct)
    {
        if (await InventoryGetAsync(idOrName, ct) is not { } container)
        {
            return null;
        }

        return WritableFails.Contains(container.Name)
            ? throw new HttpRequestException("Docker answered 500.")
            : Writable.GetValueOrDefault(container.Name) ?? new WritableLayer(container.Name, 0, [], 0);
    }

    public Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct) =>
        Task.FromResult(new CertificateStatus(host, port, false, null, [], null, false, "fake"));

    public static ContainerInfo Container(
        string name, string image, string? project = null, IReadOnlyList<PortBinding>? ports = null,
        IReadOnlyList<NetworkAttachment>? networks = null, ContainerState state = ContainerState.Running,
        IReadOnlyList<ExposedPort>? exposed = null) =>
        new(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..12],
            name, state, HealthState.None, "unless-stopped", DateTimeOffset.UnixEpoch, new ImageInfo(image, null),
            project is null ? null : new ComposeInfo(project, name, null, [], null), ports ?? [], networks ?? [], [], [],
            new Dictionary<string, string>(), new RiskFlags(false, false, false, false, false, []), ExposedPorts: exposed);
}

/// <summary>An anonymous registry: each manifest HEAD answers with <see cref="Digest"/>, and is counted.</summary>
internal sealed class FakeRegistry : HttpMessageHandler
{
    public string Digest { get; set; } = "sha256:" + new string('b', 64);

    public System.Collections.Concurrent.ConcurrentQueue<Uri> Requests { get; } = new();

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Requests.Enqueue(request.RequestUri!);
        var answer = new HttpResponseMessage(System.Net.HttpStatusCode.OK);
        answer.Headers.TryAddWithoutValidation("Docker-Content-Digest", Digest);
        return Task.FromResult(answer);
    }
}

/// <summary>Gluetun control servers by address; an address with none doesn't answer.</summary>
internal sealed class FakeGluetun : HttpMessageHandler
{
    public sealed class Server
    {
        public string PublicIp { get; set; } = "198.51.100.20";

        public string Country { get; set; } = "Netherlands";

        public string City { get; set; } = "Amsterdam";

        public string Status { get; set; } = "running";

        public string Ports { get; set; } = """{"port":0,"ports":[]}""";

        /// <summary>When set, every route wants it.</summary>
        public string? ApiKey { get; set; }

        /// <summary>Before 3.40: only <c>/v1/openvpn/portforwarded</c>.</summary>
        public bool Old { get; set; }
    }

    public Dictionary<string, Server> Servers { get; } = new(StringComparer.Ordinal);

    public System.Collections.Concurrent.ConcurrentQueue<(string Line, string? Key)> Requests { get; } = new();

    /// <summary>When set, answers wait for it, like a read still under way.</summary>
    public TaskCompletionSource? Hold { get; set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (Hold is { } hold)
        {
            await hold.Task.WaitAsync(cancellationToken);
        }

        return Answer(request);
    }

    private HttpResponseMessage Answer(HttpRequestMessage request)
    {
        var key = request.Headers.TryGetValues("X-API-Key", out var values) ? values.Single() : null;
        Requests.Enqueue(($"{request.Method} {request.RequestUri}", key));
        if (!Servers.TryGetValue(request.RequestUri!.Authority, out var server))
        {
            throw new HttpRequestException("Connection refused.");
        }

        if (server.ApiKey is not null && server.ApiKey != key)
        {
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        }

        var body = request.RequestUri.AbsolutePath switch
        {
            "/v1/publicip/ip" => System.Text.Json.JsonSerializer.Serialize(new { public_ip = server.PublicIp, country = server.Country, city = server.City }),
            "/v1/vpn/status" => System.Text.Json.JsonSerializer.Serialize(new { status = server.Status }),
            "/v1/portforward" when !server.Old => server.Ports,
            "/v1/openvpn/portforwarded" when server.Old => server.Ports,
            _ => null,
        };
        return body is null ? new HttpResponseMessage(HttpStatusCode.NotFound) : FakeAzure.Json(HttpStatusCode.OK, body);
    }
}
