using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Rigging.Agent.Network;
using Rigging.Contracts;

namespace Rigging.Tests.Network;

public sealed class RouterOperationsTests : IDisposable
{
    private readonly string _state = Directory.CreateTempSubdirectory("rigging-router-").FullName;
    private readonly FakeUniFi _unifi = new();

    public void Dispose() => Directory.Delete(_state, recursive: true);

    private static PortForwardSpec Https(string ip = "192.168.1.10") => new("HTTPS", "443", ip, "443");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task<PortForwardInfo> Single(RouterOperations router, string name) =>
        (await router.OverviewAsync(new(), Ct)).Forwards.Single(f => f.Forward.Name == name);

    [Fact]
    public async Task Riggings_own_forwards_change_freely_and_others_only_when_confirmed()
    {
        using var router = _unifi.Operations(_state);
        var theirs = _unifi.Add("Game", "25565", "192.168.1.20", "25565");

        Assert.Equal(RouterStates.Applied, (await router.SaveAsync(new(null, null, Https()), Ct)).State);
        var overview = await router.OverviewAsync(new(), Ct);
        Assert.Equal("203.0.113.7", overview.Router!.PublicIp);
        Assert.Equal(ForwardOwner.Rigging, overview.Forwards.Single(f => f.Forward.Name == "HTTPS").Owner);
        var game = overview.Forwards.Single(f => f.Id == theirs);
        Assert.Equal(ForwardOwner.Other, game.Owner);

        var refused = await router.DeleteAsync(new(null, theirs, game.Revision), Ct);
        Assert.Equal(RouterStates.Refused, refused.State);
        Assert.Contains("confirmation", refused.Message, StringComparison.Ordinal);
        var moved = await router.SaveAsync(
            new(null, theirs, game.Forward with { ForwardIp = "192.168.1.21" }, game.Revision, ConfirmNotRiggings: true), Ct);
        Assert.Equal(RouterStates.Applied, moved.State);
        Assert.Equal("wan2", (string?)_unifi.Forwards[theirs]["pfwd_interface"]);
        Assert.Equal(ForwardOwner.Other, (await Single(router, "Game")).Owner);

        var ours = await Single(router, "HTTPS");
        var stale = await router.DeleteAsync(new(null, ours.Id, game.Revision), Ct);
        Assert.Equal(RouterStates.Refused, stale.State);
        Assert.Equal(RouterStates.Applied, (await router.DeleteAsync(new(null, ours.Id, ours.Revision), Ct)).State);
        Assert.Equal(theirs, Assert.Single(_unifi.Forwards).Key);
    }

    [Fact]
    public async Task A_forward_changed_in_UniFi_needs_confirmation_again()
    {
        using var router = _unifi.Operations(_state);
        await router.SaveAsync(new(null, null, Https()), Ct);
        // The same ids on another console (a restored backup) aren't Rigging's there.
        using (var other = _unifi.Operations(_state, "https://192.168.2.1"))
        {
            Assert.Equal(ForwardOwner.Other, (await Single(other, "HTTPS")).Owner);
        }

        // A setting Rigging doesn't manage counts too.
        _unifi.Forwards.Values.Single()["log"] = true;

        var changed = await Single(router, "HTTPS");

        Assert.Equal(ForwardOwner.RiggingChangedElsewhere, changed.Owner);
        Assert.Equal(RouterStates.Refused, (await router.DeleteAsync(new(null, changed.Id, changed.Revision), Ct)).State);

        // An edit made between the agent's two reads isn't overwritten.
        _unifi.AfterNextList = () => _unifi.Forwards.Values.Single()["fwd"] = "192.168.1.99";
        var raced = await router.SaveAsync(
            new(null, changed.Id, changed.Forward with { Name = "Web" }, changed.Revision, ConfirmNotRiggings: true), Ct);
        Assert.Equal(RouterStates.Refused, raced.State);
        Assert.Equal("192.168.1.99", (string?)_unifi.Forwards[changed.Id]["fwd"]);
    }

    [Fact]
    public async Task Bad_or_clashing_forwards_are_refused_and_a_lost_answer_is_unknown()
    {
        using var router = _unifi.Operations(_state);
        _unifi.Add("Old", "400-500", "192.168.1.20", "400-500", "tcp_udp");

        var clash = await router.SaveAsync(new(null, null, Https()), Ct);
        Assert.Contains("already forwarded", clash.Message, StringComparison.Ordinal);
        foreach (var bad in new[]
        {
            Https() with { ExternalPort = "0" }, Https() with { ForwardIp = "10" }, Https() with { ForwardIp = "127.0.0.1" },
            Https() with { Source = "home" }, Https() with { Protocol = "icmp" }, Https() with { Name = " " },
        })
        {
            Assert.Equal(RouterStates.Refused, (await router.SaveAsync(new(null, null, bad), Ct)).State);
        }

        _unifi.Forwards[_unifi.Add("Office", "9000", "192.168.1.20", "9000")]["src"] = "203.0.113.0/24";
        var overlapping = await router.SaveAsync(
            new(null, null, Https() with { ExternalPort = "9000", Source = "203.0.113.7" }), Ct);
        Assert.Contains("already forwarded", overlapping.Message, StringComparison.Ordinal);

        Assert.Equal(2, _unifi.Forwards.Count);
        _unifi.LoseAnswers = true;
        var lost = await router.SaveAsync(new(null, null, Https() with { ExternalPort = "8443" }), Ct);
        Assert.Equal(RouterStates.Unknown, lost.State);
    }

    [Fact]
    public async Task A_self_signed_console_needs_its_fingerprint_pinned_before_the_key_is_sent()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=unifi.local", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var issued = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        // Windows can't serve TLS from an in-memory key, so it's loaded again from PKCS#12.
        using var certificate = X509CertificateLoader.LoadPkcs12(issued.Export(X509ContentType.Pkcs12), null);
        var fingerprint = Convert.ToHexString(SHA256.HashData(certificate.RawData));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var url = $"https://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}";
        var received = new StringBuilder();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var server = ServeAsync(listener, certificate, received, stop.Token);

        async Task<(bool Ok, string Message)> TryAsync(string? pin)
        {
            var (connection, problem) = UniFiRouter.Read(url, FakeUniFi.Key, "default", pin);
            Assert.Null(problem);
            using var unifi = new UniFiRouter(connection!);
            return await unifi.TestAsync(Ct);
        }

        var unpinned = await TryAsync(null);
        var wrong = await TryAsync(new string('A', 64));

        Assert.False(unpinned.Ok || wrong.Ok);
        var shown = string.Join(':', fingerprint.Chunk(2).Select(c => new string(c)));
        Assert.Contains(shown, unpinned.Message, StringComparison.Ordinal);
        Assert.Contains("doesn't match", wrong.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(FakeUniFi.Key, received.ToString(), StringComparison.Ordinal);

        var pinned = await TryAsync(shown.ToLowerInvariant());

        Assert.True(pinned.Ok, pinned.Message);
        Assert.Contains(FakeUniFi.Key, received.ToString(), StringComparison.Ordinal);
        await stop.CancelAsync();
        await server;
    }

    private static async Task ServeAsync(TcpListener listener, X509Certificate2 certificate, StringBuilder received, CancellationToken ct)
    {
        try
        {
            while (true)
            {
                using var client = await listener.AcceptTcpClientAsync(ct);
                await using var tls = new SslStream(client.GetStream());
                try
                {
                    await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, ct);
                    var buffer = new byte[4096];
                    var read = await tls.ReadAsync(buffer, ct);
                    if (read == 0)
                    {
                        continue;
                    }

                    received.Append(Encoding.ASCII.GetString(buffer, 0, read));
                    const string body = """{"meta":{"rc":"ok"},"data":[]}""";
                    await tls.WriteAsync(Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"), ct);
                }
                catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException)
                {
                    // The client refused the certificate.
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Done.
        }
    }
}
