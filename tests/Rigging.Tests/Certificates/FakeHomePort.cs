using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Rigging.Web.Certificates;

namespace Rigging.Tests.Certificates;

/// <summary>
/// HomePort's certificate API as its docs/admin-api.md (8c1787fe) describes it, in memory: it makes the keys and CSRs,
/// closes a request on its first chain, keeps <c>previous</c>, checks <c>If-Match</c> on the deletes, and with
/// <see cref="HttpsName"/> refuses a chain that would push out the last certificate for that name. Tests change
/// single answers with <see cref="Override"/>.
/// </summary>
internal sealed class FakeHomePort : HttpMessageHandler
{
    public const string Capabilities = """{ "families": { "gate": { "features": ["by-ref"] }, "certificates": { "features": ["requests"], "kinds": ["public"] } } }""";

    public string? CapabilitiesBody { get; set; } = Capabilities;

    /// <summary>Called first with the method and path; an answer here is sent instead of the fake's own.</summary>
    public Func<HttpRequestMessage, string, HttpResponseMessage?>? Override { get; set; }

    /// <summary>Rewrites the fake's own answer, after it has acted on the request.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage, HttpResponseMessage>? Rewrite { get; set; }

    /// <summary>HomePort's own public name while its HTTPS is on, else null: what the last-one rule guards.</summary>
    public string? HttpsName { get; set; }

    /// <summary>The name it's being moved to, guarded as well: <see cref="HttpsName"/> is named first.</summary>
    public string? MovingTo { get; set; }

    /// <summary>Whether its problems carry the optional <c>detail</c>.</summary>
    public bool SendsDetail { get; set; } = true;

    /// <summary>How its last-one problem writes the optional <c>name</c>; null leaves it out.</summary>
    public Func<string, string>? SentName { get; set; }

    /// <summary>The ETag each successful PUT answered with.</summary>
    public List<string> PutTags { get; } = [];

    /// <summary>Adds to the names of every CSR it makes, to make one Let's Encrypt would refuse.</summary>
    public Action<SubjectAlternativeNameBuilder>? ExtraSan { get; set; }

    public List<string> Calls { get; } = [];

    public List<(string Method, string Path, string? IdempotencyKey, string? IfMatch, string? Body)> Log { get; } = [];

    public Dictionary<string, Cert> Certs { get; } = new(StringComparer.Ordinal);

    public Dictionary<string, Req> Requests { get; } = new(StringComparer.Ordinal);

    private int _next;
    private int _tag;

    internal sealed class Cert
    {
        public required string Id { get; init; }
        public string Owner { get; set; } = "rigging";
        public List<string>? Names { get; set; }
        public string? Chain { get; set; }
        public string? Fingerprint { get; set; }
        public DateTimeOffset? NotBefore { get; set; }
        public DateTimeOffset? NotAfter { get; set; }
        public string? PreviousFingerprint { get; set; }
        public List<string>? PreviousNames { get; set; }
        public DateTimeOffset? PreviousNotAfter { get; set; }
        public string? PendingRequestId { get; set; }
        public string State { get; set; } = "pending";
        public bool PendingLostKey { get; set; }
        public string ETag { get; set; } = "\"0\"";
    }

    internal sealed class Req
    {
        public required string Id { get; init; }
        public required List<string> Names { get; init; }
        public required ECDsa Key { get; init; }
        public string? ClosedWith { get; set; }
        public DateTimeOffset Expires { get; set; } = DateTimeOffset.UtcNow.AddDays(7);
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.AbsolutePath;
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        var key = request.Headers.TryGetValues("Idempotency-Key", out var keys) ? keys.First() : null;
        var ifMatch = request.Headers.TryGetValues("If-Match", out var tags) ? tags.First() : null;
        Calls.Add($"{request.Method} {path}");
        Log.Add((request.Method.Method, path, key, ifMatch, body));
        if (Override?.Invoke(request, path) is { } custom)
        {
            return custom;
        }

        const string Base = "/api/admin/v1/";
        var route = path.StartsWith(Base, StringComparison.Ordinal) ? path[Base.Length..] : path;
        var parts = route.Split('/');
        var answer = (request.Method.Method, parts) switch
        {
            ("GET", ["gate", "capabilities"]) => CapabilitiesBody is null ? Problem(404, "not-found") : Json(200, CapabilitiesBody),
            ("GET", ["certificates"]) => Json(200, new JsonObject { ["certificates"] = new JsonArray([.. Certs.Values.Select(View)]) }.ToJsonString()),
            ("GET", ["certificates", var id]) => Certs.TryGetValue(id, out var one) ? Json(200, View(one).ToJsonString(), one.ETag) : Problem(404, "certificates.not-found"),
            ("POST", ["certificates", "requests"]) => Post(body!),
            ("PUT", ["certificates", "requests", var rid, "chain"]) => Put(rid, body!),
            ("DELETE", ["certificates", var id, "previous"]) => DeletePrevious(id, ifMatch),
            _ => Problem(404, "not-found"),
        };
        return Rewrite?.Invoke(request, answer) ?? answer;
    }

    /// <summary>Makes a waiting request directly, as an earlier Rigging would have.</summary>
    public void PostForTest(string body) => Post(body).Dispose();

    private HttpResponseMessage Post(string body)
    {
        var json = JsonNode.Parse(body)!;
        var id = json["id"]!.GetValue<string>();
        var names = json["names"]!.AsArray().Select(n => n!.GetValue<string>()).ToList();
        var newKey = json["newKey"]?.GetValue<bool>() ?? false;
        var cert = Certs.GetValueOrDefault(id);
        if (cert?.PendingRequestId is { } waiting && Requests.TryGetValue(waiting, out var pending) && !cert.PendingLostKey && !newKey)
        {
            if (!SigningRequestsSame(pending.Names, names))
            {
                return Problem(409, "certificates.request-pending");
            }

            return Json(200, RequestJson(waiting, pending));
        }

        var requestId = $"cr_{++_next}";
        var req = new Req { Id = id, Names = names, Key = ECDsa.Create(ECCurve.NamedCurves.nistP256) };
        Requests[requestId] = req;
        cert ??= Certs[id] = new Cert { Id = id };
        cert.PendingRequestId = requestId;
        cert.PendingLostKey = false;
        if (cert.Fingerprint is null)
        {
            cert.State = "pending";
        }

        cert.ETag = NewTag();
        return Json(201, RequestJson(requestId, req));
    }

    private static bool SigningRequestsSame(IEnumerable<string> a, IEnumerable<string> b) =>
        a.ToHashSet(StringComparer.OrdinalIgnoreCase).SetEquals(b);

    private string RequestJson(string requestId, Req req)
    {
        var request = new CertificateRequest("CN=" + req.Names[0].TrimStart('*', '.'), req.Key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in req.Names)
        {
            san.AddDnsName(name);
        }

        ExtraSan?.Invoke(san);
        request.CertificateExtensions.Add(san.Build());
        var csr = request.CreateSigningRequestPem();
        return new JsonObject
        {
            ["requestId"] = requestId, ["id"] = req.Id, ["names"] = new JsonArray([.. req.Names.Select(n => (JsonNode)n)]),
            ["csr"] = csr, ["expires"] = req.Expires.ToString("O"),
        }.ToJsonString();
    }

    private HttpResponseMessage Put(string requestId, string body)
    {
        if (!Requests.TryGetValue(requestId, out var req))
        {
            return Problem(404, "certificates.request-not-found");
        }

        var chain = JsonNode.Parse(body)!["chain"]!.GetValue<string>();
        var leaf = X509Certificate2.CreateFromPem(chain);
        var fingerprint = Convert.ToHexStringLower(SHA256.HashData(leaf.RawData));
        var cert = Certs[req.Id];
        if (req.ClosedWith is { } closed)
        {
            return closed == chain ? Json(200, PutJson(cert), cert.ETag) : Problem(409, "certificates.request-used");
        }

        // The previous one goes with this chain, and may be the last for HomePort's name: the request then stays open.
        var lost = HttpsName is null || cert.PreviousFingerprint is null ? null : new[] { HttpsName, MovingTo }.OfType<string>().FirstOrDefault(own =>
            Covers(cert.PreviousNames, own) && !Covers(cert.Names, own) && !Covers(req.Names, own)
            && !Certs.Values.Any(c => c != cert && (Covers(c.Names, own) || Covers(c.PreviousNames, own))));
        if (lost is not null)
        {
            return LastOne(lost);
        }

        req.ClosedWith = chain;
        (cert.PreviousNames, cert.PreviousNotAfter) = (cert.Names, cert.NotAfter);
        cert.PreviousFingerprint = cert.Fingerprint;
        (cert.Chain, cert.Fingerprint, cert.Names) = (chain, fingerprint, req.Names);
        cert.NotBefore = new DateTimeOffset(leaf.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        cert.NotAfter = new DateTimeOffset(leaf.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        cert.State = "ok";
        cert.PendingRequestId = null;
        cert.ETag = NewTag();
        PutTags.Add(cert.ETag);
        return Json(200, PutJson(cert), cert.ETag);
    }

    private static bool Covers(List<string>? names, string name) =>
        names?.Any(n => n == name || (n.StartsWith("*.", StringComparison.Ordinal) && name[(name.IndexOf('.', StringComparison.Ordinal) + 1)..] == n[2..])) == true;

    private HttpResponseMessage LastOne(string own)
    {
        var body = new JsonObject { ["title"] = "That's the last certificate for HomePort's own address.", ["status"] = 409, ["code"] = "certificates.last-one" };
        if (SendsDetail)
        {
            body["detail"] = $"This is the last valid certificate for {own}, its own address. Add another one for {own} first, or turn HTTPS off.";
        }

        if (SentName is { } written)
        {
            body["name"] = written(own);
        }

        return new HttpResponseMessage(HttpStatusCode.Conflict) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/problem+json") };
    }

    private string PutJson(Cert cert) => new JsonObject { ["applied"] = true, ["routine"] = true, ["certificate"] = View(cert) }.ToJsonString();

    private HttpResponseMessage DeletePrevious(string id, string? ifMatch)
    {
        if (ifMatch is null or "*")
        {
            return Problem(428, "precondition-required");
        }

        if (!Certs.TryGetValue(id, out var cert))
        {
            return Problem(404, "certificates.not-found");
        }

        if (ifMatch != cert.ETag)
        {
            return Problem(412, "precondition-failed", cert.ETag);
        }

        if (cert.PreviousFingerprint is null)
        {
            return Problem(404, "certificates.no-previous");
        }

        cert.PreviousFingerprint = null;
        cert.ETag = NewTag();
        return new HttpResponseMessage(HttpStatusCode.NoContent);
    }

    public string NewTag() => $"\"{++_tag}\"";

    private JsonObject View(Cert c) => new()
    {
        ["id"] = c.Id, ["owner"] = c.Owner,
        ["names"] = c.Names is null ? null : new JsonArray([.. c.Names.Select(n => (JsonNode)n)]),
        ["issuer"] = c.Fingerprint is null ? null : "Example CA R1",
        ["notBefore"] = c.NotBefore?.ToString("O"), ["notAfter"] = c.NotAfter?.ToString("O"),
        ["fingerprint"] = c.Fingerprint, ["state"] = c.State, ["inUse"] = HttpsName is { } own && (Covers(c.Names, own) || Covers(c.PreviousNames, own)), ["usedFor"] = new JsonArray(),
        ["previous"] = c.PreviousFingerprint is null ? null : new JsonObject
        {
            ["fingerprint"] = c.PreviousFingerprint,
            ["names"] = new JsonArray([.. (c.PreviousNames ?? []).Select(n => (JsonNode)n)]),
            ["notAfter"] = c.PreviousNotAfter?.ToString("O"),
        },
        ["pending"] = c.PendingRequestId is { } rid && !c.PendingLostKey && Requests.TryGetValue(rid, out var r)
            ? new JsonObject { ["requestId"] = rid, ["names"] = new JsonArray([.. r.Names.Select(n => (JsonNode)n)]), ["expires"] = r.Expires.ToString("O") }
            : null,
        ["lastRefusal"] = null,
    };

    public static HttpResponseMessage Json(int status, string body, string? etag = null)
    {
        var response = new HttpResponseMessage((HttpStatusCode)status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        if (etag is not null)
        {
            response.Headers.TryAddWithoutValidation("ETag", etag);
        }

        return response;
    }

    public static HttpResponseMessage Problem(int status, string code, string? etag = null)
    {
        var body = new JsonObject { ["title"] = "x", ["status"] = status, ["code"] = code };
        if (etag is not null)
        {
            body["etag"] = etag;
        }

        var response = new HttpResponseMessage((HttpStatusCode)status)
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/problem+json"),
        };
        if (etag is not null)
        {
            response.Headers.TryAddWithoutValidation("ETag", etag);
        }

        return response;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            foreach (var r in Requests.Values)
            {
                r.Key.Dispose();
            }
        }

        base.Dispose(disposing);
    }
}

/// <summary>Signs any CSR with a throwaway test authority, as Let's Encrypt would, and counts its orders.</summary>
internal sealed class FakeIssuing : ICertificateIssuing, IDisposable
{
    private readonly ECDsa _caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly X509Certificate2 _ca;

    public FakeIssuing()
    {
        var ca = new CertificateRequest("CN=Example CA R1", _caKey, HashAlgorithmName.SHA256);
        ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        ca.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        _ca = ca.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }

    public int Orders { get; private set; }

    /// <summary>Answers instead of signing, when set.</summary>
    public IssueOutcome? Answer { get; set; }

    /// <summary>How many of the orders were test orders.</summary>
    public int TestOrders { get; private set; }

    public Task<IssueOutcome> IssueAsync(byte[] csrDer, IReadOnlyList<string> names, bool test, CancellationToken ct)
    {
        Orders++;
        TestOrders += test ? 1 : 0;
        if (Answer is { } answer)
        {
            return Task.FromResult(answer);
        }

        return Task.FromResult(new IssueOutcome(true, Sign(csrDer), null, "Issued.", Host: "nas"));
    }

    /// <summary>The chain for <paramref name="csrDer"/>, leaf first, signed by the test authority.</summary>
    public string Sign(byte[] csrDer)
    {
        var request = CertificateRequest.LoadSigningRequest(csrDer, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        using var leaf = request.Create(_ca, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(90), RandomNumberGenerator.GetBytes(8));
        return leaf.ExportCertificatePem() + "\n" + _ca.ExportCertificatePem() + "\n";
    }

    public void Dispose()
    {
        _ca.Dispose();
        _caKey.Dispose();
    }
}
