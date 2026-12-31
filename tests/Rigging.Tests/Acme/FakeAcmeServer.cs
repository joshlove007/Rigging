using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Rigging.Agent.Acme;

namespace Rigging.Tests.Acme;

/// <summary>
/// An in-process ACME CA (RFC 8555) behind an <see cref="HttpMessageHandler"/>: no network, no Docker, no pebble. It
/// checks every JWS (ES256 signature, the nonce it issued, the URL), the account, and that each DNS-01 value the
/// client presented is the right key authorization, then signs nothing: it hands back a chain made in the test.
/// </summary>
internal sealed class FakeAcmeServer : HttpMessageHandler
{
    public static readonly Uri Directory = new("https://acme.example.test/directory");
    private const string Base = "https://acme.example.test";

    private readonly HashSet<string> _nonces = [];
    private readonly Dictionary<string, JsonObject> _authz = [];
    private readonly List<string> _authzOrder = [];
    private int _counter;
    private JsonObject? _accountJwk;
    private string _orderStatus = "pending";
    private byte[]? _csr;

    /// <summary>What the CA "sees" in DNS: TXT values by name, as the test's solver publishes them.</summary>
    public required Func<string, IReadOnlyList<string>> Txt { get; init; }

    public string ChainPem { get; set; } = "";

    /// <summary>Asks to prove these names instead of the order's (a CA that answers for another name), when set.</summary>
    public string? ForeignName { get; set; }

    /// <summary>Signs the finalized CSR instead of answering <see cref="ChainPem"/>, when set.</summary>
    public Func<byte[], string>? Sign { get; set; }

    /// <summary>Answers this many signed requests with badNonce first.</summary>
    public int BadNonces { get; set; }

    /// <summary>Refuses the new order with rateLimited.</summary>
    public bool RateLimited { get; set; }

    /// <summary>Authorizations never leave "pending" after the challenge is answered.</summary>
    public bool NeverValidates { get; set; }

    public List<string> Requests { get; } = [];

    public int BadNoncesSent { get; private set; }

    public byte[]? FinalizedCsr => _csr;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.AbsolutePath;
        Requests.Add($"{request.Method} {path}");
        Assert.Equal("https", request.RequestUri.Scheme);
        if (request.Method == HttpMethod.Get && path == "/directory")
        {
            return Json(HttpStatusCode.OK, new JsonObject
            {
                ["newNonce"] = Base + "/nonce", ["newAccount"] = Base + "/account", ["newOrder"] = Base + "/order",
                ["meta"] = new JsonObject { ["termsOfService"] = Base + "/terms" },
            });
        }

        if (request.Method == HttpMethod.Head && path == "/nonce")
        {
            return WithNonce(new HttpResponseMessage(HttpStatusCode.OK));
        }

        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("application/jose+json", request.Content!.Headers.ContentType!.MediaType);
        var jws = JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken))!.AsObject();
        var header = JsonNode.Parse(Decode((string)jws["protected"]!))!.AsObject();
        var payloadText = (string)jws["payload"]!;
        var payload = payloadText.Length == 0 ? null : JsonNode.Parse(Decode(payloadText));
        Assert.Equal("ES256", (string?)header["alg"]);
        Assert.Equal(request.RequestUri.AbsoluteUri, (string?)header["url"]);

        if (!_nonces.Remove((string)header["nonce"]!) || BadNonces > 0)
        {
            if (BadNonces > 0)
            {
                BadNonces--;
            }

            BadNoncesSent++;
            return Problem(HttpStatusCode.BadRequest, "badNonce", "The nonce wasn't one the CA gave out.");
        }

        var jwk = path == "/account" ? header["jwk"]!.AsObject() : null;
        if (path != "/account")
        {
            Assert.Null(header["jwk"]);
            Assert.Equal(Base + "/acct/1", (string?)header["kid"]);
        }

        Assert.True(Verify(jwk ?? _accountJwk!, (string)jws["protected"]!, payloadText, (string)jws["signature"]!), "The JWS signature didn't verify.");

        switch (path)
        {
            case "/account":
                Assert.True((bool?)payload!["termsOfServiceAgreed"]);
                Assert.Null(payload["contact"]);
                var existed = _accountJwk is not null;
                _accountJwk = jwk;
                return Json(existed ? HttpStatusCode.OK : HttpStatusCode.Created, new JsonObject { ["status"] = "valid" }, Base + "/acct/1");
            case "/order":
                if (RateLimited)
                {
                    var limited = Problem((HttpStatusCode)429, "rateLimited", "Too many certificates already issued for this name.");
                    limited.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromHours(3));
                    return limited;
                }

                foreach (var identifier in payload!["identifiers"]!.AsArray())
                {
                    var value = ForeignName ?? (string)identifier!["value"]!;
                    var id = $"{++_counter}";
                    var wildcard = value.StartsWith("*.", StringComparison.Ordinal);
                    _authz[id] = new JsonObject
                    {
                        ["status"] = "pending",
                        ["identifier"] = new JsonObject { ["type"] = "dns", ["value"] = wildcard ? value[2..] : value },
                        ["wildcard"] = wildcard,
                        ["challenges"] = new JsonArray(
                            new JsonObject { ["type"] = "http-01", ["url"] = $"{Base}/chall/{id}-http", ["token"] = "http" + id, ["status"] = "pending" },
                            new JsonObject { ["type"] = "dns-01", ["url"] = $"{Base}/chall/{id}", ["token"] = "token-" + id, ["status"] = "pending" }),
                    };
                    _authzOrder.Add(id);
                }

                return Json(HttpStatusCode.Created, Order(), Base + "/order/1");
            case "/order/1":
                Assert.Null(payload);
                return Json(HttpStatusCode.OK, Order());
            case "/order/1/finalize":
                Assert.Equal("ready", _orderStatus);
                _csr = Convert.FromBase64String(Pad((string)payload!["csr"]!));
                _orderStatus = "valid";
                return Json(HttpStatusCode.OK, Order());
            case "/cert/1":
                Assert.Null(payload);
                Assert.Contains("application/pem-certificate-chain", request.Headers.Accept.ToString(), StringComparison.Ordinal);
                return WithNonce(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(Sign is { } sign && _csr is not null ? sign(_csr) : ChainPem, Encoding.ASCII, "application/pem-certificate-chain"),
                });
        }

        if (path.StartsWith("/authz/", StringComparison.Ordinal))
        {
            Assert.Null(payload);
            return Json(HttpStatusCode.OK, _authz[path[7..]], retryAfter: true);
        }

        if (path.StartsWith("/chall/", StringComparison.Ordinal))
        {
            var id = path[7..];
            Assert.Equal("{}", payload!.ToJsonString());
            var authz = _authz[id];
            var name = $"_acme-challenge.{(string)authz["identifier"]!["value"]!}";
            var expected = KeyAuthorization("token-" + id);
            if (!NeverValidates)
            {
                var ok = Txt(name).Contains(expected);
                authz["status"] = ok ? "valid" : "invalid";
                var challenge = authz["challenges"]![1]!.AsObject();
                challenge["status"] = ok ? "valid" : "invalid";
                if (!ok)
                {
                    challenge["error"] = new JsonObject
                    {
                        ["type"] = "urn:ietf:params:acme:error:incorrectResponse",
                        ["detail"] = $"No TXT record with the right value at {name}",
                    };
                }

                if (_authzOrder.All(a => (string?)_authz[a]["status"] == "valid"))
                {
                    _orderStatus = "ready";
                }
                else if (!ok)
                {
                    _orderStatus = "invalid";
                }
            }

            return Json(HttpStatusCode.OK, new JsonObject { ["type"] = "dns-01", ["status"] = "processing" });
        }

        return Problem(HttpStatusCode.NotFound, "malformed", "No such resource.");
    }

    private JsonObject Order() => new()
    {
        ["status"] = _orderStatus,
        ["authorizations"] = new JsonArray([.. _authzOrder.Select(a => (JsonNode)$"{Base}/authz/{a}")]),
        ["finalize"] = Base + "/order/1/finalize",
        ["certificate"] = _orderStatus == "valid" ? Base + "/cert/1" : null,
    };

    // RFC 8555 §8.4, worked out independently of the client.
    private string KeyAuthorization(string token)
    {
        var jwk = _accountJwk!;
        var thumbprint = AcmeKey.Base64Url(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"{{\"crv\":\"{jwk["crv"]}\",\"kty\":\"{jwk["kty"]}\",\"x\":\"{jwk["x"]}\",\"y\":\"{jwk["y"]}\"}}")));
        return AcmeKey.Base64Url(SHA256.HashData(Encoding.ASCII.GetBytes($"{token}.{thumbprint}")));
    }

    private static bool Verify(JsonObject jwk, string protectedPart, string payload, string signature)
    {
        using var key = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = Convert.FromBase64String(Pad((string)jwk["x"]!)), Y = Convert.FromBase64String(Pad((string)jwk["y"]!)) },
        });
        return key.VerifyData(Encoding.ASCII.GetBytes($"{protectedPart}.{payload}"), Convert.FromBase64String(Pad(signature)), HashAlgorithmName.SHA256);
    }

    private static string Pad(string base64Url)
    {
        var s = base64Url.Replace('-', '+').Replace('_', '/');
        return s + new string('=', (4 - (s.Length % 4)) % 4);
    }

    private static string Decode(string base64Url) => Encoding.UTF8.GetString(Convert.FromBase64String(Pad(base64Url)));

    private HttpResponseMessage WithNonce(HttpResponseMessage response)
    {
        var nonce = Guid.NewGuid().ToString("N");
        _nonces.Add(nonce);
        response.Headers.TryAddWithoutValidation("Replay-Nonce", nonce);
        return response;
    }

    private HttpResponseMessage Json(HttpStatusCode status, JsonObject body, string? location = null, bool retryAfter = false)
    {
        var response = WithNonce(new HttpResponseMessage(status) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") });
        if (location is not null)
        {
            response.Headers.Location = new Uri(location);
        }

        if (retryAfter)
        {
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.Zero);
        }

        return response;
    }

    private HttpResponseMessage Problem(HttpStatusCode status, string type, string detail) =>
        WithNonce(new HttpResponseMessage(status)
        {
            Content = new StringContent(
                new JsonObject { ["type"] = "urn:ietf:params:acme:error:" + type, ["detail"] = detail, ["status"] = (int)status }.ToJsonString(),
                Encoding.UTF8, "application/problem+json"),
        });

    /// <summary>A CSR for <paramref name="names"/> and a chain (leaf, then an issuer) to hand back, made here.</summary>
    public static (byte[] Csr, string Chain, DateTimeOffset NotAfter) Make(params string[] names)
    {
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issuerRequest = new CertificateRequest("CN=Fake ACME Issuer", issuerKey, HashAlgorithmName.SHA256);
        issuerRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var issuer = issuerRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest($"CN={names[0]}", leafKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in names)
        {
            san.AddDnsName(name);
        }

        leafRequest.CertificateExtensions.Add(san.Build());
        var csr = leafRequest.CreateSigningRequest();
        var notAfter = new DateTimeOffset(DateTime.UtcNow.Date.AddDays(90), TimeSpan.Zero);
        using var leaf = leafRequest.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), notAfter, [1, 2, 3, 4]);
        return (csr, leaf.ExportCertificatePem() + "\n" + issuer.ExportCertificatePem() + "\n", notAfter);
    }
}
