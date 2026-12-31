using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Rigging.Contracts;

namespace Rigging.Tests.Engine;

/// <summary>Caddy's admin socket, the ports the host already uses, and the certificates its names get.</summary>
internal sealed class FakeCaddy : HttpMessageHandler
{
    public bool Answers { get; set; } = true;

    /// <summary>Why it refuses a new configuration, when set.</summary>
    public string? Refuses { get; set; }

    /// <summary>Ports something else on the host answers on.</summary>
    public HashSet<int> Listening { get; } = [];

    /// <summary>Each configuration it took.</summary>
    public ConcurrentQueue<JsonNode> Loads { get; } = new();

    public ConcurrentQueue<CertIssueArgs> Orders { get; } = new();

    /// <summary>Why no certificate comes, when set.</summary>
    public string? NoCertificate { get; set; }

    public TimeSpan Life { get; set; } = TimeSpan.FromDays(90);

    public Task<CertIssueResult> IssueAsync(CertIssueArgs args, CancellationToken ct)
    {
        Orders.Enqueue(args);
        if (NoCertificate is { } why)
        {
            return Task.FromResult(new CertIssueResult(false, null, null, CertIssueCodes.Failed, why));
        }

        var request = CertificateRequest.LoadSigningRequest(Convert.FromBase64String(args.CsrDer), HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var authority = new CertificateRequest("CN=Test CA", key, HashAlgorithmName.SHA256);
        authority.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        var now = DateTimeOffset.UtcNow;
        using var ca = authority.CreateSelfSigned(now.AddDays(-1), now.AddYears(2));
        var end = now + Life;
        using var leaf = request.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(key), now.AddMinutes(-5), end,
            RandomNumberGenerator.GetBytes(8));
        return Task.FromResult(new CertIssueResult(true, leaf.ExportCertificatePem() + "\n" + ca.ExportCertificatePem(), end, null, null));
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (!Answers)
        {
            throw new HttpRequestException("No socket.");
        }

        if (request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath == "/load")
        {
            Assert.Equal("must-revalidate", request.Headers.CacheControl?.ToString());
            Assert.Equal("application/json", request.Content!.Headers.ContentType!.MediaType);
            if (Refuses is { } why)
            {
                return FakeAzure.Json(HttpStatusCode.BadRequest, $$"""{"error":"{{why}}"}""");
            }

            Loads.Enqueue(JsonNode.Parse(await request.Content.ReadAsStringAsync(cancellationToken))!);
        }

        return FakeAzure.Json(HttpStatusCode.OK, "{}");
    }

}
