using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Rigging.Agent.Approvals;

namespace Rigging.Agent.Dns;

/// <summary>
/// A record set as Azure has it. <see cref="Target"/> is null unless it holds exactly one A or CNAME value;
/// <see cref="Tag"/> is Rigging's metadata mark.
/// </summary>
internal sealed record RecordSet(string ETag, string? Target, long Ttl, string? Tag);

/// <summary>
/// The three Azure DNS REST calls Rigging makes, with a client-credentials token. The credential goes only to
/// <c>login.microsoftonline.com</c> and the token only to <c>management.azure.com</c>, and Azure's error bodies are
/// reduced to their code.
/// </summary>
internal sealed class AzureDnsClient(DnsSettings settings, HttpClient http, TimeProvider time) : IDisposable
{
    private const string Metadata = "rigging";

    private string? _token;
    private DateTimeOffset _tokenExpires;

    public static HttpClient CreateHttpClient() => new(new SocketsHttpHandler { AllowAutoRedirect = false })
    {
        Timeout = TimeSpan.FromSeconds(20),
        MaxResponseContentBufferSize = 1024 * 1024,
    };

    public void Dispose() => http.Dispose();

    /// <summary>The record set, or null when there's none.</summary>
    public async Task<RecordSet?> GetAsync(string type, string name, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get, type, name, null, null, null, ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            // A missing zone or resource group is also 404, and must not read as "the name is free".
            var code = await ErrorCodeAsync(response, ct);
            return code is "NotFound" ? null : throw Refused(response.StatusCode, code);
        }

        var body = await ReadAsync(response, ct);
        var properties = body["properties"] ?? throw new PlanException("Azure's answer couldn't be read.");
        var target = type == "CNAME"
            ? (string?)properties["CNAMERecord"]?["cname"]
            : properties["ARecords"] is JsonArray { Count: 1 } a ? (string?)a[0]?["ipv4Address"] : null;
        return new RecordSet(
            (string?)body["etag"] ?? throw new PlanException("Azure's answer had no ETag."),
            target?.TrimEnd('.').ToLowerInvariant(), (long?)properties["TTL"] ?? 0,
            (string?)properties["metadata"]?[Metadata]);
    }

    /// <summary>
    /// Writes the record set. With no <paramref name="etag"/> it must not exist yet; with one it must be unchanged.
    /// </summary>
    public async Task PutAsync(
        string type, string name, string target, long ttl, string tag, string? etag, CancellationToken ct)
    {
        var properties = new JsonObject { ["TTL"] = ttl, ["metadata"] = new JsonObject { [Metadata] = tag } };
        if (type == "CNAME")
        {
            properties["CNAMERecord"] = new JsonObject { ["cname"] = target };
        }
        else
        {
            properties["ARecords"] = new JsonArray(new JsonObject { ["ipv4Address"] = target });
        }

        using var content = JsonContent.Create(new JsonObject { ["properties"] = properties });
        var (header, value) = etag is null ? ("If-None-Match", "*") : ("If-Match", etag);
        using var response = await SendAsync(HttpMethod.Put, type, name, content, header, value, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw Refused(response.StatusCode, await ErrorCodeAsync(response, ct));
        }
    }

    public async Task DeleteAsync(string type, string name, string etag, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Delete, type, name, null, "If-Match", etag, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw Refused(response.StatusCode, await ErrorCodeAsync(response, ct));
        }
    }

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method, string type, string name, HttpContent? content, string? header, string? value, CancellationToken ct)
    {
        var url = $"https://management.azure.com/subscriptions/{settings.SubscriptionId}"
            + $"/resourceGroups/{Uri.EscapeDataString(settings.ResourceGroup)}"
            + $"/providers/Microsoft.Network/dnsZones/{settings.Zone}/{type}/{name}?api-version=2018-05-01";
        using var request = new HttpRequestMessage(method, url) { Content = content };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await TokenAsync(ct));
        if (header is not null)
        {
            request.Headers.TryAddWithoutValidation(header, value);
        }

        return await http.SendAsync(request, ct);
    }

    private async Task<string> TokenAsync(CancellationToken ct)
    {
        if (_token is not null && time.GetUtcNow() < _tokenExpires)
        {
            return _token;
        }

        var url = $"https://login.microsoftonline.com/{settings.TenantId}/oauth2/v2.0/token";
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = settings.ClientId,
            ["scope"] = "https://management.azure.com/.default",
        };

        // Read at each use, so a rotated file needs no restart.
        if (settings.ClientSecretFile is { } secretFile)
        {
            form["client_secret"] = (await File.ReadAllLinesAsync(secretFile, ct)).FirstOrDefault()?.Trim() is { Length: > 0 } secret
                ? secret
                : throw new PlanException("The client secret file is empty.");
        }
        else
        {
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
            form["client_assertion"] = Assertion(url);
        }

        using var content = new FormUrlEncodedContent(form);
        using var response = await http.PostAsync(new Uri(url), content, ct);
        var body = await ReadAsync(response, ct);
        _token = (string?)body["access_token"] ?? throw new PlanException("Azure sign-in answered without a token.");
        _tokenExpires = time.GetUtcNow() + TimeSpan.FromSeconds(Math.Max(0, ((long?)body["expires_in"] ?? 0) - 300));
        return _token;
    }

    /// <summary>A signed client assertion (RFC 7523) from a PEM file holding the certificate and its RSA key.</summary>
    private string Assertion(string audience)
    {
        try
        {
            using var certificate = X509Certificate2.CreateFromPemFile(settings.CertificateFile!);
            using var key = certificate.GetRSAPrivateKey() ?? throw new PlanException("The certificate file needs an RSA key.");
            var now = time.GetUtcNow();
            var header = new JsonObject
            {
                ["alg"] = "PS256",
                ["typ"] = "JWT",
                ["x5t#S256"] = Base64Url.EncodeToString(SHA256.HashData(certificate.RawData)),
            };
            var claims = new JsonObject
            {
                ["aud"] = audience,
                ["iss"] = settings.ClientId,
                ["sub"] = settings.ClientId,
                ["jti"] = Guid.NewGuid().ToString("N"),
                ["nbf"] = now.ToUnixTimeSeconds(),
                ["exp"] = now.AddMinutes(5).ToUnixTimeSeconds(),
            };
            var signed = Encode(header) + "." + Encode(claims);
            var signature = key.SignData(Encoding.ASCII.GetBytes(signed), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            return signed + "." + Base64Url.EncodeToString(signature);
        }
        catch (CryptographicException e)
        {
            throw new PlanException("The certificate file must be a PEM with the certificate and its unencrypted key.", e);
        }

        static string Encode(JsonObject value) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(value.ToJsonString()));
    }

    private static async Task<JsonNode> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (!response.IsSuccessStatusCode)
        {
            throw Refused(response.StatusCode, await ErrorCodeAsync(response, ct));
        }

        try
        {
            return JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))
                ?? throw new PlanException("Azure answered with nothing.");
        }
        catch (JsonException e)
        {
            throw new PlanException("Azure's answer couldn't be read.", e);
        }
    }

    private static async Task<string> ErrorCodeAsync(HttpResponseMessage response, CancellationToken ct)
    {
        try
        {
            var body = JsonNode.Parse(await response.Content.ReadAsStringAsync(ct)) as JsonObject;
            var error = body?["error"];
            var code = error is JsonObject o ? o["code"] : error ?? body?["code"];
            return new string([.. (code?.ToString() ?? "").Where(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.').Take(64)]);
        }
        catch (JsonException)
        {
            return "";
        }
    }

    private static PlanException Refused(HttpStatusCode status, string code) =>
        new($"Azure refused the request ({(int)status} {code}).");
}
