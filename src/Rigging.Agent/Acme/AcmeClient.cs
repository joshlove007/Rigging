using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Rigging.Agent.Acme;

/// <summary>The ACME directories Rigging knows. Production unless the agent's settings ask for staging.</summary>
internal static class AcmeDirectories
{
    public static readonly Uri LetsEncrypt = new("https://acme-v02.api.letsencrypt.org/directory");
    public static readonly Uri LetsEncryptStaging = new("https://acme-staging-v02.api.letsencrypt.org/directory");

    /// <summary>The setting's directory: <c>staging</c> is Let's Encrypt's staging, anything else production.</summary>
    public static Uri For(string? setting) =>
        string.Equals(setting?.Trim(), "staging", StringComparison.OrdinalIgnoreCase) ? LetsEncryptStaging : LetsEncrypt;
}

/// <summary>How long the client waits for things, so tests can make them short.</summary>
internal sealed record AcmeTimings
{
    public static readonly AcmeTimings Default = new();

    /// <summary>The longest an authorization, or the order, may take to become valid.</summary>
    public TimeSpan PollTimeout { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>Between polls when the server doesn't say (Retry-After); its own answer is kept within 1 s to 60 s.</summary>
    public TimeSpan PollInterval { get; init; } = TimeSpan.FromSeconds(3);

    public TimeSpan MaxPollInterval { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>How long a challenge record may take to show on every authoritative name server.</summary>
    public TimeSpan PropagationTimeout { get; init; } = TimeSpan.FromMinutes(5);

    public TimeSpan PropagationInterval { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>Each HTTP call to the CA.</summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(30);
}

/// <summary>A refusal with a stable code and a plain sentence, from the CA, the DNS or the client itself.</summary>
internal sealed class AcmeFailure(string code, string message) : Exception(message)
{
    public string Code { get; } = code;
}

/// <summary>Whether a TXT value is visible yet where the CA will look for it.</summary>
internal interface IDnsPropagation
{
    /// <summary>True once every authoritative server answers <paramref name="value"/> at <paramref name="fqdn"/>.</summary>
    Task<bool> VisibleAsync(string fqdn, string value, CancellationToken ct);
}

/// <summary>
/// A clean-room RFC 8555 client (contract C26): directory, nonces, an ES256 account key per directory kept in the
/// agent's secret store, a new account that agrees to the CA's terms, an order for exactly the CSR's names, a DNS-01
/// answer for each authorization through an <see cref="IDnsChallengeSolver"/>, a wait until every authoritative name
/// server shows it, then validation, finalize with the CSR and the chain. The private key never comes here: only the
/// CSR. badNonce is retried with the fresh nonce; Retry-After is honoured within bounds; every refusal ends as an
/// <see cref="AcmeResult"/> with a code; challenge records are always removed again.
/// </summary>
internal sealed class AcmeClient(
    HttpMessageHandler handler, IAcmeAccountKeys keys, IDnsPropagation propagation, TimeProvider time, TextWriter log,
    AcmeTimings? timings = null) : IAcmeIssuer
{
    private const string Problem = "urn:ietf:params:acme:error:";
    private const int MaxBodyBytes = 1024 * 1024;
    private const int BadNonceRetries = 3;

    private readonly AcmeTimings _timings = timings ?? AcmeTimings.Default;

    /// <summary>
    /// The agent's issuer: account keys in its secret store, no redirects followed, and the challenge records checked on
    /// the zone's own name servers. Dispose the handler with the agent.
    /// </summary>
    public static (AcmeClient Client, HttpMessageHandler Handler) Live(Rigging.Agent.Secrets.SecretStore store, TextWriter log)
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
        return (new AcmeClient(handler, new StoredAcmeAccountKeys(store), AuthoritativeDnsPropagation.FromSystem(log), TimeProvider.System, log), handler);
    }
    private readonly TimeProvider _time = time;

    public async Task<AcmeResult> IssueAsync(AcmeOrder order, IDnsChallengeSolver dns, CancellationToken ct)
    {
        var presented = new List<IAsyncDisposable>();
        try
        {
            if (order.Directory.Scheme != Uri.UriSchemeHttps)
            {
                throw new AcmeFailure("acme.directory", "The ACME directory must be an https address.");
            }

            if (order.Names is not { Count: > 0 and <= 100 } || order.CsrDer is not { Length: > 0 })
            {
                throw new AcmeFailure("acme.bad-order", "An order needs a CSR and its names.");
            }

            using var http = new HttpClient(handler, disposeHandler: false) { Timeout = _timings.RequestTimeout };
            using var key = keys.For(order.Directory);
            var session = new Session(this, http, key, order.Directory);
            await session.StartAsync(ct);

            var created = await session.PostAsync(session.Url("newOrder"), new JsonObject
            {
                ["identifiers"] = new JsonArray([.. order.Names.Select(n => (JsonNode)new JsonObject { ["type"] = "dns", ["value"] = n })]),
            }, ct);
            var orderUrl = created.Location ?? throw new AcmeFailure("acme.bad-answer", "The CA didn't say where the order is.");
            var current = created.Body;

            // Every pending authorization gets its DNS-01 record first; validation starts once they all show.
            var pending = new List<(Uri Authz, Uri Challenge, string Fqdn, string Value)>();
            foreach (var authzUrl in Urls(current["authorizations"]))
            {
                var authz = (await session.PostAsync(authzUrl, null, ct)).Body;
                var status = (string?)authz["status"];
                if (status == "valid")
                {
                    continue;
                }

                if (status != "pending")
                {
                    throw new AcmeFailure("acme.authorization", $"The CA marked an authorization {Plain(status)}.");
                }

                var name = ((string?)authz["identifier"]?["value"])?.Trim().TrimEnd('.').ToLowerInvariant()
                    ?? throw new AcmeFailure("acme.bad-answer", "The CA's authorization had no name.");
                if (name.StartsWith("*.", StringComparison.Ordinal))
                {
                    name = name[2..];
                }

                // Only a record for a name this order asked for: RFC 8555 §7.1.4 sends a wildcard's name without "*."
                // and with "wildcard": true.
                var asked = authz["wildcard"]?.GetValueKind() == System.Text.Json.JsonValueKind.True
                    || ((string?)authz["identifier"]?["value"])?.TrimStart().StartsWith("*.", StringComparison.Ordinal) == true
                        ? "*." + name
                        : name;
                if ((string?)authz["identifier"]?["type"] != "dns"
                    || !order.Names.Any(n => string.Equals(n.Trim().TrimEnd('.'), asked, StringComparison.OrdinalIgnoreCase)))
                {
                    throw new AcmeFailure("acme.bad-answer", "The CA asked to prove a name this order didn't ask for.");
                }

                var challenge = (authz["challenges"] as JsonArray ?? []).OfType<JsonObject>()
                    .FirstOrDefault(c => (string?)c["type"] == "dns-01")
                    ?? throw new AcmeFailure("acme.no-dns-challenge", $"The CA offered no DNS-01 challenge for {name}.");
                var token = (string?)challenge["token"];
                if (token is null || token.Length is 0 or > 256 || !token.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
                {
                    throw new AcmeFailure("acme.bad-answer", "The CA's challenge token couldn't be read.");
                }

                // RFC 8555 §8.4: the TXT value is base64url(SHA-256(token "." thumbprint)).
                var value = AcmeKey.Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes($"{token}.{key.Thumbprint()}")));
                presented.Add(await dns.PresentAsync(name, value, ct));
                pending.Add((authzUrl, Url(challenge["url"]), $"_acme-challenge.{name}", value));
            }

            foreach (var (_, _, fqdn, value) in pending)
            {
                await WaitVisibleAsync(fqdn, value, ct);
            }

            foreach (var (authzUrl, challengeUrl, fqdn, _) in pending)
            {
                await session.PostAsync(challengeUrl, new JsonObject(), ct);
                var authz = await session.PollAsync(authzUrl, s => s is "valid" or "invalid" or "deactivated" or "expired" or "revoked", ct);
                if ((string?)authz["status"] != "valid")
                {
                    var why = (authz["challenges"] as JsonArray ?? []).OfType<JsonObject>()
                        .Select(c => c["error"]).OfType<JsonObject>().FirstOrDefault();
                    throw new AcmeFailure("acme.challenge-invalid",
                        $"The CA couldn't validate {fqdn}{(why is null ? "" : $": {Plain((string?)why["detail"])}")}.");
                }
            }

            current = await session.PollAsync(orderUrl, s => s is "ready" or "valid" or "invalid", ct);
            if ((string?)current["status"] == "ready")
            {
                current = (await session.PostAsync(Url(current["finalize"]), new JsonObject { ["csr"] = AcmeKey.Base64Url(order.CsrDer) }, ct)).Body;
                if ((string?)current["status"] != "valid")
                {
                    current = await session.PollAsync(orderUrl, s => s is "valid" or "invalid", ct);
                }
            }

            if ((string?)current["status"] != "valid")
            {
                var error = current["error"] as JsonObject;
                throw new AcmeFailure(Code((string?)error?["type"]) ?? "acme.order-invalid",
                    $"The CA refused the order{(error is null ? "" : $": {Plain((string?)error["detail"])}")}.");
            }

            var pem = await session.CertificateAsync(Url(current["certificate"]), ct);
            return new AcmeResult(true, pem, NotAfter(pem), null, null);
        }
        catch (AcmeFailure failure)
        {
            log.WriteLine($"ACME: the order failed ({failure.Code}).");
            return new AcmeResult(false, null, null, failure.Code, failure.Message);
        }
        catch (Exception e) when (e is HttpRequestException or JsonException or IOException or CryptographicException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            log.WriteLine($"ACME: the order failed ({e.GetType().Name}).");
            return new AcmeResult(false, null, null, "acme.unreachable", "The CA didn't answer, or its answer couldn't be read.");
        }
        finally
        {
            // Every record put in place comes out again, whatever happened, and even when this was cancelled.
            foreach (var record in presented)
            {
                try
                {
                    await record.DisposeAsync();
                }
                catch (Exception e) when (e is not OutOfMemoryException)
                {
                    log.WriteLine($"ACME: a challenge record couldn't be removed ({e.GetType().Name}).");
                }
            }
        }
    }

    private async Task WaitVisibleAsync(string fqdn, string value, CancellationToken ct)
    {
        var deadline = _time.GetUtcNow() + _timings.PropagationTimeout;
        while (!await propagation.VisibleAsync(fqdn, value, ct))
        {
            if (_time.GetUtcNow() >= deadline)
            {
                throw new AcmeFailure("dns.not-propagated",
                    $"The challenge record for {fqdn} didn't show on every name server in time, so the CA wasn't asked to check it.");
            }

            await Task.Delay(_timings.PropagationInterval, _time, ct);
        }
    }

    private static IEnumerable<Uri> Urls(JsonNode? node) => (node as JsonArray ?? []).Select(Url);

    private static Uri Url(JsonNode? node) =>
        (string?)node is { } text && Uri.TryCreate(text, UriKind.Absolute, out var url) && url.Scheme == Uri.UriSchemeHttps
            ? url
            : throw new AcmeFailure("acme.bad-answer", "The CA's answer had an address that isn't https.");

    // The CA's own words, kept short and on one line.
    private static string Plain(string? text)
    {
        var plain = new string((text ?? "unknown").Where(c => !char.IsControl(c)).ToArray()).Trim();
        return plain.Length > 300 ? plain[..300] + "…" : plain;
    }

    /// <summary><c>acme.rateLimited</c> for <c>urn:ietf:params:acme:error:rateLimited</c>; null for anything else.</summary>
    internal static string? Code(string? type) =>
        type is { } t && t.StartsWith(Problem, StringComparison.Ordinal) && t.Length - Problem.Length is > 0 and <= 40
            && t[Problem.Length..].All(char.IsAsciiLetterOrDigit)
            ? "acme." + t[Problem.Length..]
            : null;

    private static DateTimeOffset? NotAfter(string pem)
    {
        using var leaf = X509Certificate2.CreateFromPem(pem);
        return new DateTimeOffset(leaf.NotAfter.ToUniversalTime(), TimeSpan.Zero);
    }

    private sealed record Answer(HttpStatusCode Status, JsonObject Body, Uri? Location, HttpResponseHeaders Headers);

    // One order's conversation with the CA: the directory, the current nonce and the account URL.
    private sealed class Session(AcmeClient client, HttpClient http, AcmeKey key, Uri directoryUrl)
    {
        private JsonObject _directory = new();
        private string? _nonce;
        private string? _kid;

        public Uri Url(string name) => AcmeClient.Url(_directory[name] ?? throw new AcmeFailure("acme.directory", $"The CA's directory has no {name}."));

        public async Task StartAsync(CancellationToken ct)
        {
            using (var response = await http.GetAsync(directoryUrl, ct))
            {
                if (!response.IsSuccessStatusCode)
                {
                    throw new AcmeFailure("acme.directory", $"The ACME directory answered {(int)response.StatusCode}.");
                }

                _directory = await ReadAsync(response, ct) ?? throw new AcmeFailure("acme.directory", "The ACME directory couldn't be read.");
            }

            // RFC 8555 §7.3: newAccount with the key finds the account if it exists; agreeing to the terms is required
            // by Let's Encrypt. No contact is sent.
            var account = await PostAsync(Url("newAccount"), new JsonObject { ["termsOfServiceAgreed"] = true }, ct, useJwk: true);
            _kid = account.Location?.AbsoluteUri ?? throw new AcmeFailure("acme.bad-answer", "The CA didn't say where the account is.");
            if ((string?)account.Body["status"] is { } status && status != "valid")
            {
                throw new AcmeFailure("acme.account", $"The CA says the account is {Plain(status)}.");
            }
        }

        private async Task<string> NonceAsync(CancellationToken ct)
        {
            if (_nonce is { } nonce)
            {
                _nonce = null;
                return nonce;
            }

            using var request = new HttpRequestMessage(HttpMethod.Head, Url("newNonce"));
            using var response = await http.SendAsync(request, ct);
            return Nonce(response) ?? throw new AcmeFailure("acme.bad-answer", "The CA gave no nonce.");
        }

        private static string? Nonce(HttpResponseMessage response) =>
            response.Headers.TryGetValues("Replay-Nonce", out var values) && values.FirstOrDefault() is { Length: > 0 and <= 256 } nonce
                && nonce.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')
                ? nonce
                : null;

        /// <summary>A signed POST (or POST-as-GET for a null payload); badNonce is retried with the nonce it carries.</summary>
        public async Task<Answer> PostAsync(Uri url, JsonNode? payload, CancellationToken ct, bool useJwk = false, string? accept = null)
        {
            for (var attempt = 0; ; attempt++)
            {
                var body = key.Sign(url, await NonceAsync(ct), useJwk ? null : _kid, payload?.DeepClone());
                using var request = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = new StringContent(body.ToJsonString(), Encoding.UTF8),
                };
                request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/jose+json");
                if (accept is not null)
                {
                    request.Headers.Accept.ParseAdd(accept);
                }

                using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
                _nonce = Nonce(response);
                if (accept is not null && response.IsSuccessStatusCode)
                {
                    return new Answer(response.StatusCode, new JsonObject { ["pem"] = await ReadTextAsync(response, ct) }, null, response.Headers);
                }

                var json = await ReadAsync(response, ct) ?? new JsonObject();
                if (response.IsSuccessStatusCode)
                {
                    return new Answer(response.StatusCode, json, response.Headers.Location, response.Headers);
                }

                var code = Code((string?)json["type"]);
                if (code == "acme.badNonce" && attempt < BadNonceRetries)
                {
                    continue;
                }

                if (code == "acme.rateLimited")
                {
                    var wait = RetryAfter(response.Headers);
                    throw new AcmeFailure(code, $"The CA's rate limit was reached{(wait is { } w ? $"; try again after {w.UtcDateTime:yyyy-MM-dd HH:mm} UTC" : "")}: {Plain((string?)json["detail"])}");
                }

                throw new AcmeFailure(code ?? "acme.http-" + (int)response.StatusCode,
                    $"The CA refused the request{(json["detail"] is null ? "" : $": {Plain((string?)json["detail"])}")}.");
            }

            DateTimeOffset? RetryAfter(HttpResponseHeaders headers) =>
                headers.RetryAfter is { } r ? r.Date ?? (r.Delta is { } d ? client._time.GetUtcNow() + d : null) : null;
        }

        /// <summary>POST-as-GET until <paramref name="done"/> says the status is final, honouring Retry-After.</summary>
        public async Task<JsonObject> PollAsync(Uri url, Func<string?, bool> done, CancellationToken ct)
        {
            var deadline = client._time.GetUtcNow() + client._timings.PollTimeout;
            while (true)
            {
                var answer = await PostAsync(url, null, ct);
                if (done((string?)answer.Body["status"]))
                {
                    return answer.Body;
                }

                if (client._time.GetUtcNow() >= deadline)
                {
                    throw new AcmeFailure("acme.timeout", "The CA took too long to finish checking. Try again later.");
                }

                var wait = answer.Headers.RetryAfter?.Delta
                    ?? (answer.Headers.RetryAfter?.Date is { } date ? date - client._time.GetUtcNow() : client._timings.PollInterval);
                var least = TimeSpan.FromTicks(Math.Min(TimeSpan.FromSeconds(1).Ticks, client._timings.PollInterval.Ticks));
                wait = wait < least ? least : wait > client._timings.MaxPollInterval ? client._timings.MaxPollInterval : wait;
                await Task.Delay(wait, client._time, ct);
            }
        }

        public async Task<string> CertificateAsync(Uri url, CancellationToken ct)
        {
            var pem = (string?)(await PostAsync(url, null, ct, accept: "application/pem-certificate-chain")).Body["pem"] ?? "";
            if (!pem.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal) || pem.Contains("PRIVATE KEY", StringComparison.Ordinal))
            {
                throw new AcmeFailure("acme.bad-answer", "The CA's certificate chain couldn't be read.");
            }

            return pem;
        }

        private static async Task<JsonObject?> ReadAsync(HttpResponseMessage response, CancellationToken ct)
        {
            var text = await ReadTextAsync(response, ct);
            return text.Length == 0 ? null : JsonNode.Parse(text) as JsonObject;
        }

        private static async Task<string> ReadTextAsync(HttpResponseMessage response, CancellationToken ct)
        {
            if (response.Content.Headers.ContentLength > MaxBodyBytes)
            {
                throw new AcmeFailure("acme.bad-answer", "The CA's answer was too large.");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(ct);
            using var buffer = new MemoryStream();
            var chunk = new byte[16 * 1024];
            int read;
            while ((read = await stream.ReadAsync(chunk, ct)) > 0)
            {
                buffer.Write(chunk, 0, read);
                if (buffer.Length > MaxBodyBytes)
                {
                    throw new AcmeFailure("acme.bad-answer", "The CA's answer was too large.");
                }
            }

            return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
        }
    }
}
