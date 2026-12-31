using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Rigging.Web.Certificates;

namespace Rigging.Tests.Certificates;

/// <summary>What HomePort checks about a chain's shape (C26), checked by Rigging before it sends one.</summary>
public sealed class ChainCheckTests : IDisposable
{
    private static readonly string[] Names = ["example.com"];

    private readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly ECDsa _leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly X509Certificate2 _root;
    private readonly byte[] _csr;

    public ChainCheckTests()
    {
        var root = new CertificateRequest("CN=Example Root", _rootKey, HashAlgorithmName.SHA256);
        root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        root.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        _root = root.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        _csr = Request(null).CreateSigningRequest();
    }

    public void Dispose()
    {
        _root.Dispose();
        _rootKey.Dispose();
        _leafKey.Dispose();
    }

    [Fact]
    public void A_root_at_the_end_is_accepted_and_so_is_a_chain_without_it()
    {
        var leaf = Leaf(null);

        Assert.Null(Check(leaf + _root.ExportCertificatePem()).Problem);
        Assert.Null(Check(leaf).Problem);
        Assert.Equal(Check(leaf).Leaf!.Fingerprint, Check(leaf + _root.ExportCertificatePem()).Leaf!.Fingerprint);
    }

    [Fact]
    public void The_same_certificate_twice_is_refused()
    {
        var leaf = Leaf(null);
        var root = _root.ExportCertificatePem() + "\n";

        Assert.NotNull(Check(leaf + root + root).Problem);
        Assert.NotNull(Check(leaf + leaf + root).Problem);
        Assert.NotNull(Check(leaf + root + leaf).Problem);
    }

    [Theory]
    [InlineData("address")]
    [InlineData("email")]
    [InlineData("uri")]
    public void Anything_beside_the_names_is_a_mismatch(string extra)
    {
        var chain = Leaf(san =>
        {
            switch (extra)
            {
                case "address": san.AddIpAddress(IPAddress.Parse("192.168.1.10")); break;
                case "email": san.AddEmailAddress("admin@example.com"); break;
                default: san.AddUri(new Uri("https://example.com/")); break;
            }
        }) + _root.ExportCertificatePem();

        Assert.Contains("names aren't exactly", Check(chain).Problem, StringComparison.Ordinal);
    }

    private (ChainCheck.Leaf? Leaf, string? Problem) Check(string chain) => ChainCheck.Check(chain, _csr, Names, DateTimeOffset.UtcNow);

    private CertificateRequest Request(Action<SubjectAlternativeNameBuilder>? extra)
    {
        var request = new CertificateRequest("CN=example.com", _leafKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(Names[0]);
        extra?.Invoke(san);
        request.CertificateExtensions.Add(san.Build());
        return request;
    }

    private string Leaf(Action<SubjectAlternativeNameBuilder>? extra)
    {
        using var leaf = Request(extra).Create(
            _root, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(90), RandomNumberGenerator.GetBytes(8));
        return leaf.ExportCertificatePem() + "\n";
    }
}
