using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Certificates;
using Rigging.Contracts;
using Rigging.Web.Data;
using Rigging.Web.Expiry;
using Rigging.Web.Hosting;

namespace Rigging.Tests.Expiry;

/// <summary>The TLS source against a local TLS server, through the agent's real probe. No internet.</summary>
public sealed class TlsExpirySourceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly ExpiryUse Photos = new("Photos on nas", "h1", "compose:photos");
    private static readonly ExpiryUse Wiki = new("Wiki on nas", "h1", "compose:wiki");

    [Fact]
    public async Task Reads_the_certificate_chosen_by_the_name_it_asks_for()
    {
        using var named = SelfSigned("localhost", days: 40, "Named");
        using var fallback = SelfSigned("fallback.test", days: 200, "Fallback");
        await using var server = TlsServer.Start(name => name == "localhost" ? named : fallback);
        var source = Source();

        // A name is sent as SNI; an IP address isn't, so the server falls back to its other certificate.
        var result = await source.CheckAsync(
            [new TlsTarget("localhost", server.Port, [Photos]), new TlsTarget("127.0.0.1", server.Port, [Wiki])], "h1", DateTimeOffset.UtcNow, Ct);

        Assert.Empty(result.Notes);
        Assert.Equal(2, result.Items.Count);
        var first = Assert.Single(result.Items, i => i.Name == "localhost");
        Assert.Equal(named.NotAfter.ToUniversalTime(), first.ExpiresAt!.Value.UtcDateTime);
        Assert.Equal("Rigging Test CA (Named)", first.Issuer);
        Assert.Equal("TLS certificate", first.Kind);
        Assert.Equal([$"localhost:{server.Port}"], first.AddressList);
        Assert.Equal([$"localhost:{server.Port} (Photos on nas)"], first.UsedBy.Select(u => u.Text));
        Assert.True(first.IsUsedBy("h1", "compose:photos"));
        Assert.StartsWith("tls:", first.Key, StringComparison.Ordinal);
        var second = Assert.Single(result.Items, i => i.Name == "fallback.test");
        Assert.Equal(fallback.NotAfter.ToUniversalTime(), second.ExpiresAt!.Value.UtcDateTime);
        Assert.Equal(ExpiryStatus.Ok, ExpiryRules.Status(second, DateTimeOffset.UtcNow));
        // Its lifetime comes from the certificate (41 days), so its first warning is at a quarter of it.
        Assert.Equal(named.NotAfter - named.NotBefore, first.Lifetime);
        Assert.Equal(10, first.SoonDays);
        Assert.Equal(ExpiryStatus.Ok, ExpiryRules.Status(first, DateTimeOffset.UtcNow.AddDays(20)));
        Assert.Equal(ExpiryStatus.Urgent, ExpiryRules.Status(first, DateTimeOffset.UtcNow.AddDays(31)));
        Assert.Equal(ExpiryRules.CertificateSoonDays, second.SoonDays);
    }

    [Fact]
    public async Task One_certificate_on_several_names_is_one_item()
    {
        using var wildcard = SelfSigned("localhost", days: 60, "Wildcard");
        await using var server = TlsServer.Start(_ => wildcard);
        var source = Source();

        var result = await source.CheckAsync(
            [new TlsTarget("localhost", server.Port, [Photos]), new TlsTarget("127.0.0.1", server.Port, [Wiki])], "h1", DateTimeOffset.UtcNow, Ct);

        var item = Assert.Single(result.Items);
        Assert.Equal(2, item.UsedBy.Count);
        Assert.True(item.IsUsedBy("h1", "compose:photos"));
        Assert.True(item.IsUsedBy("h1", "compose:wiki"));
        Assert.Equal([$"localhost:{server.Port}", $"127.0.0.1:{server.Port}"], item.AddressList);
        // The self-signed chain is reported, not hidden.
        Assert.Contains("untrusted chain", item.Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_name_that_cant_be_reached_is_unknown_and_says_why()
    {
        var port = ClosedPort();
        var source = Source();

        var result = await source.CheckAsync([new TlsTarget("127.0.0.1", port, [Photos])], "h1", DateTimeOffset.UtcNow, Ct);

        var item = Assert.Single(result.Items);
        Assert.Null(item.ExpiresAt);
        Assert.Equal(ExpiryStatus.Unknown, ExpiryRules.Status(item, DateTimeOffset.UtcNow));
        Assert.Equal($"127.0.0.1:{port}", item.Name);
        Assert.StartsWith("Couldn't reach it over TLS", item.Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_probe_that_hangs_times_out()
    {
        var source = new TlsExpirySource(new TlsProbes
        {
            CertificateAsync = async (_, _, _, ct) =>
            {
                await Task.Delay(Timeout.Infinite, ct);
                return null;
            },
            IsConnected = _ => true,
        }, NoPublicUrl()) { ProbeTimeout = TimeSpan.FromMilliseconds(200) };

        var result = await source.CheckAsync([new TlsTarget("photos.example.com", 443, [Photos])], "h1", DateTimeOffset.UtcNow, Ct);

        Assert.StartsWith("No answer within", Assert.Single(result.Items).Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_a_connected_agent_nothing_is_probed_and_it_says_so()
    {
        var asked = false;
        var source = new TlsExpirySource(new TlsProbes
        {
            CertificateAsync = (_, _, _, _) =>
            {
                asked = true;
                return Task.FromResult<CertificateStatus?>(null);
            },
            IsConnected = _ => false,
        }, NoPublicUrl());

        var result = await source.CheckAsync([new TlsTarget("photos.example.com", 443, [Photos])], null, DateTimeOffset.UtcNow, Ct);

        Assert.False(asked);
        Assert.Equal(["No agent is connected, so certificates weren't checked."], result.Notes);
        Assert.Equal("No agent is connected to check it.", Assert.Single(result.Items).Note);
    }

    [Fact]
    public async Task A_failed_check_keeps_the_last_reading_for_a_day()
    {
        var now = DateTimeOffset.UtcNow;
        var notAfter = now.AddDays(20);
        var answer = new CertificateStatus("photos.example.com", 443, true, "CN=R11, O=Let's Encrypt, C=US", ["*.example.com"], notAfter, true, null);
        var source = new TlsExpirySource(new TlsProbes
        {
            CertificateAsync = (_, _, _, _) => Task.FromResult<CertificateStatus?>(answer),
            IsConnected = _ => true,
        }, NoPublicUrl());
        TlsTarget[] targets = [new("photos.example.com", 443, [Photos])];

        var fresh = Assert.Single((await source.CheckAsync(targets, "h1", now, Ct)).Items);
        answer = answer with { Reachable = false, NotAfter = null, Issuer = null, Names = [], Problem = "connection refused" };
        var kept = Assert.Single((await source.CheckAsync(targets, "h1", now.AddHours(2), Ct)).Items);
        var dropped = Assert.Single((await source.CheckAsync(targets, "h1", now.AddHours(25), Ct)).Items);

        Assert.Equal("*.example.com", fresh.Name);
        Assert.Equal("Let's Encrypt (R11)", fresh.Issuer);
        Assert.Contains("Let's Encrypt", fresh.StepList[0], StringComparison.Ordinal);
        Assert.Equal(fresh.Key, kept.Key);
        Assert.Equal(notAfter, kept.ExpiresAt);
        Assert.Contains("Couldn't check photos.example.com just now", kept.Note, StringComparison.Ordinal);
        Assert.Null(dropped.ExpiresAt);
        Assert.Contains("connection refused", dropped.Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rigging_s_own_name_is_checked_on_its_port_and_a_partial_discovery_says_so()
    {
        await using var factory = new RiggingFactory();
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        // A paired host that hasn't reported its containers: its apps' names aren't known.
        db.Hosts.Add(new AgentHost { Id = "h1", Name = "nas", AgentSigningKey = "k", Fingerprint = "f" });
        await db.SaveChangesAsync(Ct);
        var asked = new List<(string Host, int Port)>();
        var source = new TlsExpirySource(new TlsProbes
        {
            CertificateAsync = (_, host, port, _) =>
            {
                lock (asked)
                {
                    asked.Add((host, port));
                }

                return Task.FromResult<CertificateStatus?>(new(host, port, true, "CN=R11, O=Let's Encrypt", [host], DateTimeOffset.UtcNow.AddDays(50), true, null));
            },
            IsConnected = _ => true,
        }, new PublicUrl(new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { [PublicUrl.Setting] = "https://rigging.example.com:8443" }).Build()));

        var result = await source.ReadAsync(new ExpiryReadContext(db, scope.ServiceProvider, DateTimeOffset.UtcNow), Ct);

        Assert.Equal([("rigging.example.com", 8443)], asked);
        var item = Assert.Single(result.Items);
        Assert.Equal(["rigging.example.com:8443"], item.AddressList);
        Assert.Equal(["rigging.example.com:8443 (Rigging itself)"], item.UsedBy.Select(u => u.Text));
        Assert.Contains(result.Notes, n => n.StartsWith("Not every web address could be read", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_lifetime_comes_from_whichever_agent_reports_the_start()
    {
        var now = DateTimeOffset.UtcNow;
        var notAfter = now.AddDays(40);
        var source = new TlsExpirySource(new TlsProbes
        {
            // One certificate on two names; the first answer has no start, as an older agent's wouldn't.
            CertificateAsync = (_, host, port, _) => Task.FromResult<CertificateStatus?>(new(host, port, true, "CN=R11", ["*.example.com"],
                notAfter, true, null, host == "b.example.com" ? notAfter.AddDays(-47) : null)),
            IsConnected = _ => true,
        }, NoPublicUrl());

        var result = await source.CheckAsync(
            [new TlsTarget("a.example.com", 443, [Photos]), new TlsTarget("b.example.com", 443, [Wiki])], "h1", now, Ct);

        var item = Assert.Single(result.Items);
        Assert.Equal(TimeSpan.FromDays(47), item.Lifetime);
        Assert.Equal(11, item.SoonDays);
    }

    [Fact]
    public void A_name_used_twice_is_checked_once_for_both()
    {
        var merged = TlsExpirySource.Merge(
            [new TlsTarget("Rigging.example.com", 443, [new ExpiryUse("Rigging itself")]), new TlsTarget("rigging.example.com", 443, [Photos]),
             new TlsTarget("rigging.example.com", 8443, [Wiki])]);

        Assert.Equal([("rigging.example.com", 443, 2), ("rigging.example.com", 8443, 1)], merged.Select(t => (t.Host, t.Port, t.UsedBy.Count)));
    }

    [Theory]
    [InlineData("CN=R11, O=Let's Encrypt, C=US", "Let's Encrypt (R11)")]
    [InlineData("CN=Internal CA", "Internal CA")]
    [InlineData("O=Acme", "Acme")]
    [InlineData("O=Same, CN=Same", "Same")]
    [InlineData("", null)]
    public void Issuers_are_shortened(string issuer, string? expected) => Assert.Equal(expected, TlsExpirySource.ShortIssuer(issuer));

    private static TlsExpirySource Source() => new(new TlsProbes
    {
        // The agent's own probe, as cert.status runs it.
        CertificateAsync = async (_, host, port, ct) => await CertificateProbe.ProbeAsync(host, port, ct),
        IsConnected = _ => true,
    }, NoPublicUrl());

    private static PublicUrl NoPublicUrl() => new(new ConfigurationBuilder().Build());

    private static int ClosedPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static X509Certificate2 SelfSigned(string name, int days, string commonName)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={commonName}, O=Rigging Test CA", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(name);
        request.CertificateExtensions.Add(san.Build());
        var now = DateTimeOffset.UtcNow;
        using var created = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(days));
        // Windows' TLS stack needs a key it can find again, which an exported and re-imported PFX gives it.
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
    }

    /// <summary>
    /// A TLS server on loopback (IPv4 and IPv6, one port) that picks its certificate by the SNI name it's sent.
    /// Loopback only, never "any": "localhost" may resolve to either address, and listening beyond this machine would
    /// make Windows Firewall ask about the test host.
    /// </summary>
    private sealed class TlsServer : IAsyncDisposable
    {
        private readonly List<TcpListener> _listeners;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _loop;

        private TlsServer(Func<string?, X509Certificate2> choose)
        {
            _listeners = Listen();
            _loop = Task.WhenAll(_listeners.Select(l => Task.Run(() => LoopAsync(l, choose, _stop.Token))));
        }

        public int Port => ((IPEndPoint)_listeners[0].LocalEndpoint).Port;

        public static TlsServer Start(Func<string?, X509Certificate2> choose) => new(choose);

        // IPv4 loopback on a free port, then IPv6 loopback on the same one. Retried if something else took that port
        // on IPv6 in between; IPv4 only where ::1 doesn't exist (IPv6 off, or a container without it).
        private static List<TcpListener> Listen()
        {
            for (var attempt = 0; ; attempt++)
            {
                var v4 = new TcpListener(IPAddress.Loopback, 0);
                v4.Start();
                if (!Socket.OSSupportsIPv6)
                {
                    return [v4];
                }

                var v6 = new TcpListener(IPAddress.IPv6Loopback, ((IPEndPoint)v4.LocalEndpoint).Port);
                try
                {
                    v6.Start();
                    return [v4, v6];
                }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse && attempt < 10)
                {
                    v4.Stop();
                }
                catch (SocketException e) when (e.SocketErrorCode != SocketError.AddressAlreadyInUse)
                {
                    return [v4];
                }
                catch
                {
                    v4.Stop();
                    throw;
                }
            }
        }

        private static async Task LoopAsync(TcpListener listener, Func<string?, X509Certificate2> choose, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(ct);
                }
                catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException)
                {
                    return;
                }

                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        await using var tls = new SslStream(client.GetStream());
                        try
                        {
                            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                            {
                                ServerCertificateSelectionCallback = (_, name) => choose(string.IsNullOrEmpty(name) ? null : name),
                            }, ct);
                        }
                        catch (Exception e) when (e is IOException or AuthenticationException or OperationCanceledException)
                        {
                            // The probe hangs up as soon as it has seen the certificate.
                        }
                    }
                }, CancellationToken.None);
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            foreach (var listener in _listeners)
            {
                listener.Stop();
            }

            await _loop;
            _stop.Dispose();
        }
    }
}
