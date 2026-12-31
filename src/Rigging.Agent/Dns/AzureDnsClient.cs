using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Rigging.Agent.Dns;

/// <summary>
/// A record set as Azure has it. <see cref="Target"/> is null unless it holds exactly one A or CNAME value;
/// <see cref="Tag"/> is Rigging's metadata mark.
/// </summary>
internal sealed record RecordSet(string ETag, string? Target, long Ttl, string? Tag, JsonObject? Metadata = null);

/// <summary>A record set in a zone listing, with its values as text.</summary>
internal sealed record ListedRecord(string Name, string Type, IReadOnlyList<string> Values, long Ttl, string? Tag);

/// <summary>
/// The Azure DNS REST calls Rigging makes, with a client-credentials token. The credential goes only to
/// <c>login.microsoftonline.com</c> and the token only to <c>management.azure.com</c>, and Azure's error bodies are
/// reduced to their code.
/// </summary>
internal sealed class AzureDnsClient(DnsSettings settings, HttpClient http, TimeProvider time) : IDisposable
{
    private const string Metadata = "rigging";
    private const string ApiVersion = "api-version=2018-05-01";

    private string? _token;
    private DateTimeOffset _tokenExpires;

    public static HttpClient CreateHttpClient(HttpMessageHandler handler) => new(handler, disposeHandler: false)
    {
        Timeout = TimeSpan.FromSeconds(20),
        MaxResponseContentBufferSize = 4 * 1024 * 1024,
    };

    private string Zone =>
        $"https://management.azure.com/subscriptions/{settings.SubscriptionId}"
        + $"/resourceGroups/{Uri.EscapeDataString(settings.ResourceGroup)}"
        + $"/providers/Microsoft.Network/dnsZones/{settings.Zone}";

    public void Dispose() => http.Dispose();

    /// <summary>How many record sets the zone has.</summary>
    public async Task<long> CountRecordSetsAsync(CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get, $"{Zone}?{ApiVersion}", null, null, null, ct);
        var body = await ReadAsync(response, ct);
        return (long?)body["properties"]?["numberOfRecordSets"] ?? throw new AgentRefusal("Azure's answer couldn't be read.");
    }

    public async IAsyncEnumerable<ListedRecord> ListAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        string? next = $"{Zone}/recordsets?{ApiVersion}";
        for (var page = 0; next is not null && page < 100; page++)
        {
            // Azure names the next page; the token only goes there while it's still Azure.
            if (!next.StartsWith("https://management.azure.com/", StringComparison.OrdinalIgnoreCase))
            {
                throw new AgentRefusal("Azure's answer couldn't be read.");
            }

            using var response = await SendAsync(HttpMethod.Get, next, null, null, null, ct);
            var body = await ReadAsync(response, ct);
            foreach (var item in body["value"] as JsonArray ?? throw new AgentRefusal("Azure's answer couldn't be read."))
            {
                if ((string?)item?["name"] is { } name && (string?)item["type"] is { } type && item["properties"] is { } p)
                {
                    var kind = type[(type.LastIndexOf('/') + 1)..];
                    yield return new(name, kind, Values(kind, p), (long?)p["TTL"] ?? 0, (string?)p["metadata"]?[Metadata]);
                }
            }

            next = (string?)body["nextLink"];
        }
    }

    /// <summary>The record set, or null when there's none.</summary>
    public async Task<RecordSet?> GetAsync(string type, string name, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Get, Record(type, name), null, null, null, ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            // A missing zone or resource group is also 404, and must not read as "the name is free".
            var code = await ErrorCodeAsync(response, ct);
            return code is "NotFound" ? null : throw Refused(response.StatusCode, code);
        }

        var body = await ReadAsync(response, ct);
        var properties = body["properties"] ?? throw new AgentRefusal("Azure's answer couldn't be read.");
        var target = type == "CNAME"
            ? (string?)properties["CNAMERecord"]?["cname"]
            : properties["ARecords"] is JsonArray { Count: 1 } a ? (string?)a[0]?["ipv4Address"] : null;
        return new RecordSet(
            (string?)body["etag"] ?? throw new AgentRefusal("Azure's answer had no ETag."),
            target?.TrimEnd('.').ToLowerInvariant(), (long?)properties["TTL"] ?? 0,
            (string?)properties["metadata"]?[Metadata], properties["metadata"]?.DeepClone() as JsonObject);
    }

    /// <summary>
    /// Writes the record set. With no <paramref name="etag"/> it must not exist yet; with one it must be unchanged.
    /// </summary>
    public async Task PutAsync(
        string type, string name, string target, long ttl, string? tag, string? etag, CancellationToken ct, JsonObject? keepMetadata = null)
    {
        // No tag: a record that isn't Rigging's stays without Rigging's mark. Other metadata already on it is kept.
        var properties = new JsonObject { ["TTL"] = ttl };
        var metadata = keepMetadata?.DeepClone() as JsonObject ?? [];
        metadata.Remove(Metadata);
        if (tag is not null)
        {
            metadata[Metadata] = tag;
        }

        if (metadata.Count > 0)
        {
            properties["metadata"] = metadata;
        }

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
        using var response = await SendAsync(HttpMethod.Put, Record(type, name), content, header, value, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw await WriteFailedAsync(response, ct);
        }
    }

    /// <summary>
    /// The TXT values at a DNS-01 challenge name (<see cref="DnsNames.AcmeChallenge"/>) with its ETag, or null when
    /// there's none. Only that name: any other is refused here.
    /// </summary>
    public async Task<(string ETag, IReadOnlyList<string> Values, string? Tag)?> GetChallengeAsync(string name, CancellationToken ct)
    {
        Challenge(name);
        using var response = await SendAsync(HttpMethod.Get, Record("TXT", name), null, null, null, ct);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            var code = await ErrorCodeAsync(response, ct);
            return code is "NotFound" ? null : throw Refused(response.StatusCode, code);
        }

        var body = await ReadAsync(response, ct);
        var properties = body["properties"] ?? throw new AgentRefusal("Azure's answer couldn't be read.");
        return ((string?)body["etag"] ?? throw new AgentRefusal("Azure's answer had no ETag."), Values("TXT", properties),
            (string?)properties["metadata"]?[Metadata]);
    }

    /// <summary>
    /// Writes a DNS-01 challenge name's TXT values (an empty list deletes the set). The only TXT write there is, and
    /// only to <c>_acme-challenge</c> names: <see cref="PutAsync"/> still writes A and CNAME only.
    /// </summary>
    public async Task PutChallengeAsync(string name, IReadOnlyList<string> values, string tag, string? etag, CancellationToken ct)
    {
        Challenge(name);
        if (values.Count == 0)
        {
            await DeleteAsync("TXT", name, etag ?? "*", ct);
            return;
        }

        var properties = new JsonObject
        {
            ["TTL"] = 60,
            ["metadata"] = new JsonObject { [Metadata] = tag },
            ["TXTRecords"] = new JsonArray([.. values.Select(v => (JsonNode)new JsonObject { ["value"] = new JsonArray(v) })]),
        };
        using var content = JsonContent.Create(new JsonObject { ["properties"] = properties });
        var (header, value) = etag is null ? ("If-None-Match", "*") : ("If-Match", etag);
        using var response = await SendAsync(HttpMethod.Put, Record("TXT", name), content, header, value, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw await WriteFailedAsync(response, ct);
        }
    }

    /// <summary><c>_acme-challenge</c>, or it before a name with no other underscore: the only TXT names written.</summary>
    internal static bool IsChallengeName(string name) =>
        name == DnsNames.AcmeLabel || (name.StartsWith(DnsNames.AcmeLabel + ".", StringComparison.Ordinal)
            && name.Length > DnsNames.AcmeLabel.Length + 1
            && !name[(DnsNames.AcmeLabel.Length + 1)..].Contains('_', StringComparison.Ordinal)
            && !name.Contains('*', StringComparison.Ordinal) && !name.Contains('/', StringComparison.Ordinal)
            && !name.Contains('?', StringComparison.Ordinal) && !name.Contains('%', StringComparison.Ordinal));

    private static void Challenge(string name)
    {
        if (!IsChallengeName(name))
        {
            throw new AgentRefusal("Rigging only writes TXT records for certificate challenges.");
        }
    }

    public async Task DeleteAsync(string type, string name, string etag, CancellationToken ct)
    {
        using var response = await SendAsync(HttpMethod.Delete, Record(type, name), null, "If-Match", etag, ct);
        if (!response.IsSuccessStatusCode)
        {
            throw await WriteFailedAsync(response, ct);
        }
    }

    // A server error says nothing about whether the write happened, so it isn't a refusal.
    private static async Task<Exception> WriteFailedAsync(HttpResponseMessage response, CancellationToken ct) =>
        (int)response.StatusCode >= 500
            ? new HttpRequestException($"Azure answered {(int)response.StatusCode}.")
            : Refused(response.StatusCode, await ErrorCodeAsync(response, ct));

    private static IReadOnlyList<string> Values(string type, JsonNode p)
    {
        IEnumerable<string?> Each(string list, Func<JsonNode, string?> read) =>
            (p[list] as JsonArray ?? []).Where(i => i is not null).Select(i => read(i!));

        IEnumerable<string?> values = type switch
        {
            "A" => Each("ARecords", i => (string?)i["ipv4Address"]),
            "AAAA" => Each("AAAARecords", i => (string?)i["ipv6Address"]),
            "CNAME" => [((string?)p["CNAMERecord"]?["cname"])?.TrimEnd('.').ToLowerInvariant()],
            "TXT" => Each("TXTRecords", i => string.Concat((i["value"] as JsonArray ?? []).Select(v => (string?)v))),
            "MX" => Each("MXRecords", i => $"{i["preference"]} {i["exchange"]}"),
            "NS" => Each("NSRecords", i => (string?)i["nsdname"]),
            "PTR" => Each("PTRRecords", i => (string?)i["ptrdname"]),
            "SRV" => Each("SRVRecords", i => $"{i["priority"]} {i["weight"]} {i["port"]} {i["target"]}"),
            "CAA" => Each("caaRecords", i => $"{i["flags"]} {i["tag"]} {i["value"]}"),
            "SOA" => [(string?)p["SOARecord"]?["host"]],
            _ => [],
        };
        return [.. values.OfType<string>()];
    }

    private string Record(string type, string name) => $"{Zone}/{type}/{name}?{ApiVersion}";

    private async Task<HttpResponseMessage> SendAsync(
        HttpMethod method, string url, HttpContent? content, string? header, string? value, CancellationToken ct)
    {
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
        if (settings.ClientSecret is { } typed)
        {
            form["client_secret"] = typed;
        }
        else if (settings.ClientSecretFile is { } secretFile)
        {
            form["client_secret"] = (await File.ReadAllLinesAsync(secretFile, ct)).FirstOrDefault()?.Trim() is { Length: > 0 } secret
                ? secret
                : throw new AgentRefusal("The client secret file is empty.");
        }
        else
        {
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
            form["client_assertion"] = Assertion(url);
        }

        using var content = new FormUrlEncodedContent(form);
        using var response = await http.PostAsync(new Uri(url), content, ct);
        var body = await ReadAsync(response, ct);
        _token = (string?)body["access_token"] ?? throw new AgentRefusal("Azure sign-in answered without a token.");
        _tokenExpires = time.GetUtcNow() + TimeSpan.FromSeconds(Math.Max(0, ((long?)body["expires_in"] ?? 0) - 300));
        return _token;
    }

    /// <summary>A signed client assertion (RFC 7523) from a PEM file holding the certificate and its RSA key.</summary>
    private string Assertion(string audience)
    {
        try
        {
            using var certificate = X509Certificate2.CreateFromPemFile(settings.CertificateFile!);
            using var key = certificate.GetRSAPrivateKey() ?? throw new AgentRefusal("The certificate file needs an RSA key.");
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
            throw new AgentRefusal("The certificate file must be a PEM with the certificate and its unencrypted key.", e);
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
                ?? throw new AgentRefusal("Azure answered with nothing.");
        }
        catch (JsonException e)
        {
            throw new AgentRefusal("Azure's answer couldn't be read.", e);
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

    private static AgentRefusal Refused(HttpStatusCode status, string code) =>
        new($"Azure refused the request ({(int)status} {code}).");
}
