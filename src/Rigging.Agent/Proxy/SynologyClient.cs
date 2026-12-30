using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Rigging.Agent.Proxy;

/// <summary>What DSM refused, in words; DSM's own text is never repeated.</summary>
internal sealed class SynologyException(string message) : Exception(message)
{
    public bool Rejected { get; init; }
}

/// <summary>
/// DSM's WebAPI for Control Panel &gt; Login Portal &gt; Advanced &gt; Reverse Proxy. The API isn't published; its shape
/// follows DSM 7 captures (<c>SYNO.Core.AppPortal.ReverseProxy</c> version 1: <c>list</c>, <c>create</c>, <c>update</c>
/// with the entry as one JSON form value, <c>delete</c> with a JSON array of UUIDs; protocol 0 is HTTP, 1 HTTPS).
/// </summary>
internal sealed class SynologyClient(HttpClient http, Uri address) : IDisposable
{
    private const string Api = "SYNO.Core.AppPortal.ReverseProxy";

    private string? _sid;
    private string? _token;

    /// <summary>A handler for DSM: with a fingerprint, exactly that certificate is trusted.</summary>
    public static HttpMessageHandler CreateHandler(string? fingerprint)
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = false };
        if (fingerprint is not null)
        {
            var expected = fingerprint.Replace(":", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal);
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, certificate, _, _) => certificate is not null
                    && Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData()))
                        .Equals(expected, StringComparison.OrdinalIgnoreCase),
            };
        }

        return handler;
    }

    public void Dispose() => http.Dispose();

    // The password goes in a form body, so it isn't part of any URL DSM logs.
    public async Task LoginAsync(string account, string password, CancellationToken ct)
    {
        var data = await CallAsync(new()
        {
            ["api"] = "SYNO.API.Auth",
            ["version"] = "7",
            ["method"] = "login",
            ["account"] = account,
            ["passwd"] = password,
            ["format"] = "sid",
            ["enable_syno_token"] = "yes",
        }, ct, login: true);
        _sid = data?["sid"]?.ToString() ?? throw new SynologyException("DSM's answer couldn't be read.");
        _token = data["synotoken"]?.ToString();
    }

    public async Task LogoutAsync(CancellationToken ct)
    {
        if (_sid is not null)
        {
            await CallAsync(new() { ["api"] = "SYNO.API.Auth", ["version"] = "7", ["method"] = "logout" }, ct);
            _sid = null;
        }
    }

    public async Task<IReadOnlyList<JsonObject>> ListAsync(CancellationToken ct)
    {
        var data = await CallAsync(Rules("list"), ct);
        return data?["entries"] is JsonArray entries
            ? [.. entries.OfType<JsonObject>()]
            : throw new SynologyException("DSM's answer couldn't be read.");
    }

    public Task CreateAsync(JsonObject entry, CancellationToken ct) => WriteAsync("create", "entry", entry.ToJsonString(), ct);

    public Task UpdateAsync(JsonObject entry, CancellationToken ct) => WriteAsync("update", "entry", entry.ToJsonString(), ct);

    public Task DeleteAsync(string uuid, CancellationToken ct) =>
        WriteAsync("delete", "uuids", new JsonArray(uuid).ToJsonString(), ct);

    private Task<JsonNode?> WriteAsync(string method, string name, string value, CancellationToken ct)
    {
        var form = Rules(method);
        form[name] = value;
        return CallAsync(form, ct);
    }

    private static Dictionary<string, string> Rules(string method) =>
        new() { ["api"] = Api, ["version"] = "1", ["method"] = method };

    private async Task<JsonNode?> CallAsync(Dictionary<string, string> form, CancellationToken ct, bool login = false)
    {
        if (_sid is not null)
        {
            form["_sid"] = _sid;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(address, "/webapi/entry.cgi"))
        {
            Content = new FormUrlEncodedContent(form),
        };
        if (_token is not null)
        {
            request.Headers.Add("X-SYNO-TOKEN", _token);
        }

        using var response = await http.SendAsync(request, ct);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new SynologyException($"DSM answered {(int)response.StatusCode}. Check the DSM address.");
        }

        JsonObject? body;
        try
        {
            body = JsonNode.Parse(await response.Content.ReadAsStringAsync(ct)) as JsonObject;
        }
        catch (JsonException)
        {
            body = null;
        }

        if (body?["success"]?.GetValueKind() == JsonValueKind.True)
        {
            return body["data"];
        }

        var code = body?["error"]?["code"]?.GetValueKind() == JsonValueKind.Number ? (int)body["error"]!["code"]! : 0;
        var message = code switch
        {
            400 or 401 when login => "DSM refused the account or password, or the account is disabled.",
            402 when login => "That DSM account isn't allowed to sign in.",
            403 or 404 or 406 when login => "That DSM account needs a second factor. Use one without 2-step verification.",
            407 when login => "DSM has blocked this address after failed sign-ins.",
            105 or 402 => "That DSM account can't manage the reverse proxy; it needs to be in the administrators group.",
            4154 => "DSM already has a rule for that name and port.",
            0 => "DSM's answer couldn't be read.",
            _ => $"DSM refused the request (error {code}).",
        };
        // Only an answer with DSM's error code says for certain that nothing was done.
        throw new SynologyException(message) { Rejected = code != 0 };
    }
}
