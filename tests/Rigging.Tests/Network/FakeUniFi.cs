using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Rigging.Agent.Network;
using Rigging.Agent.Settings;
using Rigging.Contracts;

namespace Rigging.Tests.Network;

/// <summary>A UniFi console's Network app: status, devices, clients and port forwards, behind an API key.</summary>
internal sealed class FakeUniFi : HttpMessageHandler
{
    public const string Key = "unifi-test-key";

    private int _id;

    public Dictionary<string, JsonObject> Forwards { get; } = new(StringComparer.Ordinal);

    public List<string> Requests { get; } = [];

    /// <summary>The router's WAN address, as it reports it.</summary>
    public string WanIp { get; set; } = "203.0.113.7";

    /// <summary>Writes happen, but the console answers with a server error.</summary>
    public bool LoseAnswers { get; set; }

    /// <summary>Runs once, right after the next read of the port forwards: someone else editing meanwhile.</summary>
    public Action? AfterNextList { get; set; }

    public static RouterConnectionRef Connection { get; } = new("r1", "Home router");

    public RouterOperations Operations(string stateDirectory, string url = "https://192.168.1.1") => new(
        () => [Connection],
        _ => (new UniFiRouter(UniFiRouter.Read(url, Key, null, null).Connection!, this), null),
        stateDirectory);

    /// <summary>The same over an agent's saved connections.</summary>
    public RouterOperations Operations(ConnectionStore store, string stateDirectory) => new(
        () => UniFiConnections.List(store),
        id => (new UniFiRouter(UniFiConnections.Read(store.Get(id)!).Connection!, this), null),
        stateDirectory);

    /// <summary>A forward made in the UniFi UI, with a setting Rigging doesn't manage.</summary>
    public string Add(string name, string external, string ip, string port, string proto = "tcp")
    {
        var id = $"f{++_id}";
        Forwards[id] = new JsonObject
        {
            ["_id"] = id, ["name"] = name, ["enabled"] = true, ["src"] = "any", ["dst_port"] = external,
            ["fwd"] = ip, ["fwd_port"] = port, ["proto"] = proto, ["pfwd_interface"] = "wan2",
        };
        return id;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.AbsolutePath;
        Requests.Add($"{request.Method} {path}");
        if (!request.Headers.TryGetValues("X-API-KEY", out var key) || key.Single() != Key)
        {
            return Json(HttpStatusCode.Unauthorized, """{ "error": { "code": 401 } }""");
        }

        const string prefix = "/proxy/network/api/s/default/";
        if (!path.StartsWith(prefix, StringComparison.Ordinal))
        {
            return Json(HttpStatusCode.NotFound, "{}");
        }

        var rest = path[prefix.Length..].Split('/');
        switch (string.Join('/', rest.Take(2)))
        {
            case "stat/health":
                return Data($$"""{ "subsystem": "wan", "status": "ok", "wan_ip": "{{WanIp}}" }""");
            case "stat/device":
                return Data("""{ "name": "Gateway", "type": "udm", "model": "UCG", "state": 1, "uptime": 7200 }""");
            case "stat/sta":
                return Data("""{ "hostname": "nas", "ip": "192.168.1.10", "is_wired": true }""");
            case "rest/portforward" when request.Method == HttpMethod.Get:
                var listed = Data([.. Forwards.Values.Select(f => f.ToJsonString())]);
                var meanwhile = AfterNextList;
                AfterNextList = null;
                meanwhile?.Invoke();
                return listed;
            case "rest/portforward":
                var id = rest.Length > 2 ? rest[2] : $"f{++_id}";
                if (request.Method == HttpMethod.Delete)
                {
                    Forwards.Remove(id);
                    return Data();
                }

                var body = (JsonObject)JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!;
                body["_id"] = id;
                Forwards[id] = body;
                return LoseAnswers ? Json(HttpStatusCode.GatewayTimeout, "{}") : Data(body.ToJsonString());
            default:
                return Json(HttpStatusCode.NotFound, "{}");
        }
    }

    private static HttpResponseMessage Data(params string[] items) =>
        Json(HttpStatusCode.OK, $$"""{ "meta": { "rc": "ok" }, "data": [{{string.Join(',', items)}}] }""");

    private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
}
