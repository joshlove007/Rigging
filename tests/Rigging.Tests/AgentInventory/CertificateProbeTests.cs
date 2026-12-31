using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Rigging.Agent.Certificates;

namespace Rigging.Tests.AgentInventory;

public sealed class CertificateProbeTests
{
    [Fact]
    public async Task Reports_a_self_signed_certificate_instead_of_failing()
    {
        var ct = TestContext.Current.CancellationToken;
        using var certificate = SelfSigned("rigging.test", "photos.rigging.test");
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = ServeOnceAsync(listener, certificate, ct);

        var status = await CertificateProbe.ProbeAsync("127.0.0.1", port, ct);
        await server;

        Assert.True(status.Reachable);
        Assert.False(status.ChainValid);
        Assert.Equal("CN=rigging.test", status.Issuer);
        Assert.Equal(["rigging.test", "photos.rigging.test"], status.Names);
        Assert.Equal(certificate.NotAfter.ToUniversalTime(), status.NotAfter!.Value.UtcDateTime);
        Assert.Equal(certificate.NotBefore.ToUniversalTime(), status.NotBefore!.Value.UtcDateTime);
        Assert.Contains("not valid for 127.0.0.1", status.Problem, StringComparison.Ordinal);
        Assert.Contains("untrusted chain", status.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_corrupt_subjectAltName_is_reported_instead_of_crashing()
    {
        var ct = TestContext.Current.CancellationToken;
        // A SEQUENCE that claims 5 bytes and holds a dNSName that claims 16 but has one.
        using var certificate = SelfSigned(new X509Extension("2.5.29.17", [0x30, 0x05, 0x82, 0x10, 0x41], critical: false), "broken.test");
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = ServeOnceAsync(listener, certificate, ct);

        var status = await CertificateProbe.ProbeAsync("127.0.0.1", port, ct);
        await server;

        Assert.True(status.Reachable);
        Assert.False(status.ChainValid);
        Assert.Empty(status.Names);
        Assert.Contains("unreadable subjectAltName", status.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IP_address_names_are_reported_too()
    {
        var ct = TestContext.Current.CancellationToken;
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        san.AddIpAddress(IPAddress.IPv6Loopback);
        using var certificate = SelfSigned(san.Build(), "loopback");
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var server = ServeOnceAsync(listener, certificate, ct);

        var status = await CertificateProbe.ProbeAsync("127.0.0.1", port, ct);
        await server;

        Assert.Equal(["127.0.0.1", "::1"], status.Names);
        Assert.DoesNotContain("not valid for", status.Problem, StringComparison.Ordinal);
        Assert.Contains("untrusted chain", status.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_closed_port_is_reported_unreachable()
    {
        int port;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        var status = await CertificateProbe.ProbeAsync("127.0.0.1", port, TestContext.Current.CancellationToken);

        Assert.False(status.Reachable);
        Assert.False(status.ChainValid);
        Assert.NotNull(status.Problem);
    }

    [Theory]
    [InlineData("", 443)]
    [InlineData("photos.example.com/path", 443)]
    [InlineData("https://photos.example.com", 443)]
    [InlineData("user@photos.example.com", 443)]
    [InlineData("photos.example.com", 0)]
    [InlineData("photos.example.com", 65536)]
    public async Task Refuses_targets_that_arent_a_host_and_port(string host, int port)
    {
        Assert.False(CertificateProbe.IsValidTarget(host, port));
        await Assert.ThrowsAsync<ArgumentException>(() => CertificateProbe.ProbeAsync(host, port, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("photos.josh-nas.com", 443)]
    [InlineData("192.168.0.113", 8443)]
    [InlineData("::1", 1)]
    [InlineData("localhost", 65535)]
    public void Accepts_names_and_addresses(string host, int port) => Assert.True(CertificateProbe.IsValidTarget(host, port));

    private static async Task ServeOnceAsync(TcpListener listener, X509Certificate2 certificate, CancellationToken ct)
    {
        using var client = await listener.AcceptTcpClientAsync(ct);
        await using var tls = new SslStream(client.GetStream());
        try
        {
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, ct);
        }
        catch (IOException)
        {
            // The probe hangs up as soon as it has seen the certificate.
        }
    }

    private static X509Certificate2 SelfSigned(params string[] names)
    {
        var san = new SubjectAlternativeNameBuilder();
        foreach (var name in names)
            san.AddDnsName(name);
        return SelfSigned(san.Build(), names[0]);
    }

    private static X509Certificate2 SelfSigned(X509Extension subjectAltName, string commonName)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(subjectAltName);
        var now = DateTimeOffset.UtcNow;
        using var created = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        // Windows' TLS stack needs a key it can find again, which an exported and re-imported PFX gives it.
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
    }
}
