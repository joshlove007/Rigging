using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Rigging.Agent.Acme;
using Rigging.Contracts;
using Rigging.Web.Certificates;

namespace Rigging.Tests.Certificates;

public sealed class CertIssueOperationTests
{
    private static readonly string[] Names = ["*.example.com", "example.com"];
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class FakeAcme(AcmeResult result) : IAcmeIssuer
    {
        public AcmeOrder? Order { get; private set; }

        public Task<AcmeResult> IssueAsync(AcmeOrder order, IDnsChallengeSolver dns, CancellationToken ct)
        {
            Order = order;
            return Task.FromResult(result);
        }
    }

    private sealed class NoDns : IDnsChallengeSolver
    {
        public Task<IAsyncDisposable> PresentAsync(string name, string txtValue, CancellationToken ct) => throw new NotSupportedException();
    }

    private static string Csr(params string[] names)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=example.com", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in names)
        {
            san.AddDnsName(name);
        }

        request.CertificateExtensions.Add(san.Build());
        return Convert.ToBase64String(request.CreateSigningRequest());
    }

    private static CertIssueOperation Operation(FakeAcme acme, bool dns = true) =>
        new(acme, (_, _) => dns ? new NoDns() : null, CertIssueOperation.LetsEncrypt);

    [Fact]
    public void Cert_issue_is_a_change_op()
    {
        Assert.Contains(AgentOps.CertIssue, AgentOps.Changes);
        Assert.Equal("cert.issue", AgentOps.CertIssue);
    }

    [Fact]
    public async Task A_good_request_reaches_the_ACME_client_with_its_names_and_directory()
    {
        var acme = new FakeAcme(new AcmeResult(true, "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n", DateTimeOffset.UtcNow.AddDays(90), null, null));
        var args = new CertIssueArgs(Csr(Names), ["Example.com.", "*.example.com"], CertIssueArgs.Dns01, "example.com");

        Assert.True(CertIssueOperation.IsValid(args));
        var result = await Operation(acme).IssueAsync(args, Ct);

        Assert.True(result.Ok);
        Assert.Equal(["example.com", "*.example.com"], acme.Order!.Names);
        Assert.Equal(CertIssueOperation.LetsEncrypt, acme.Order.Directory);
    }

    [Fact]
    public async Task Refusals_come_back_as_codes()
    {
        var acme = new FakeAcme(new AcmeResult(true, "x", null, null, null));

        Assert.Equal(CertIssueCodes.ChallengeNotSupported, (await Operation(acme).IssueAsync(new CertIssueArgs(Csr(Names), Names, "http-01"), Ct)).Code);
        Assert.Equal(CertIssueCodes.BadCsr, (await Operation(acme).IssueAsync(new CertIssueArgs("not base64!", Names), Ct)).Code);
        Assert.Equal(CertIssueCodes.BadCsr, (await Operation(acme).IssueAsync(new CertIssueArgs(Convert.ToBase64String([1, 2, 3]), Names), Ct)).Code);
        // The control plane can't get names the CSR doesn't list, or leave out ones it does.
        Assert.Equal(CertIssueCodes.NamesMismatch, (await Operation(acme).IssueAsync(new CertIssueArgs(Csr(Names), ["example.com"]), Ct)).Code);
        Assert.Equal(CertIssueCodes.NamesMismatch, (await Operation(acme).IssueAsync(new CertIssueArgs(Csr("example.com"), Names), Ct)).Code);
        Assert.Equal(CertIssueCodes.DnsNotSetUp, (await Operation(acme, dns: false).IssueAsync(new CertIssueArgs(Csr(Names), Names), Ct)).Code);
        Assert.Null(acme.Order);
    }

    [Fact]
    public async Task The_ACME_clients_codes_pass_through_with_their_case()
    {
        var acme = new FakeAcme(new AcmeResult(false, null, null, "acme.rateLimited", "Retry after 2027-01-02T00:00:00Z."));

        var result = await Operation(acme).IssueAsync(new CertIssueArgs(Csr(Names), Names), Ct);

        Assert.Equal("acme.rateLimited", result.Code);
        Assert.Contains("rate limit", AgentCertificateIssuing.Describe(result.Code, result.Message), StringComparison.Ordinal);
        Assert.Contains("DuckDNS", AgentCertificateIssuing.Describe("dns.duckdns-one-txt", null), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("example.com", true)]
    [InlineData("*.example.com", true)]
    [InlineData("a.*.example.com", false)]
    [InlineData("192.0.2.1", false)]
    [InlineData("exa mple.com", false)]
    public void Name_shapes(string name, bool valid) =>
        Assert.Equal(valid, CertIssueOperation.IsValid(new CertIssueArgs("AA==", [name])));
}
