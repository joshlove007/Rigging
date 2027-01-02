using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Rigging.Agent.Health;
using Rigging.Contracts;
using Rigging.Tests.Engine;

namespace Rigging.Tests.Health;

/// <summary>
/// <c>probe.http</c> against listeners on this computer: the agent dials the host's LAN address, which the test sends to
/// 127.0.0.1 and records.
/// </summary>
public sealed class HttpProbeTests
{
    private const string Lan = "192.168.1.10";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ContainerInfo App(string hostIp = "0.0.0.0", int hostPort = 8080, int containerPort = 80,
        string protocol = "tcp", ContainerState state = ContainerState.Running) =>
        FakeDocker.Container("web", "nginx:1", ports: [new PortBinding(hostIp, hostPort, containerPort, protocol)], state: state);

    private static HttpProbe Probe(ContainerInfo container, List<IPEndPoint> dialed, TcpListener? server = null,
        string[]? addresses = null, TimeSpan? timeout = null, string? gateway = null) =>
        new(() => new FakeDocker { Containers = () => [container] }, () => addresses ?? [Lan])
        {
            TargetTimeout = timeout ?? TimeSpan.FromSeconds(5),
            Gateway = _ => Task.FromResult(gateway),
            Connect = async (endpoint, ct) =>
            {
                lock (dialed)
                {
                    dialed.Add(endpoint);
                }

                Assert.NotNull(server);
                var client = new TcpClient();
                await client.ConnectAsync((IPEndPoint)server.LocalEndpoint, ct);
                return client.GetStream();
            },
        };

    // Answers every connection with what `answer` writes, and keeps what each one sent.
    private static TcpListener Serve(ConcurrentQueue<string> requests, Func<Stream, Task> answer)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    var client = await listener.AcceptTcpClientAsync();
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            using (client)
                            {
                                var buffer = new byte[4096];
                                var stream = client.GetStream();
                                var read = await stream.ReadAsync(buffer);
                                requests.Enqueue(Encoding.Latin1.GetString(buffer, 0, read));
                                await answer(stream);
                            }
                        }
                        catch (Exception e) when (e is IOException or SocketException or System.Security.Authentication.AuthenticationException)
                        {
                        }
                    });
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
            }
        });
        return listener;
    }

    private static Func<Stream, Task> Reply(string response) => async stream =>
    {
        await stream.WriteAsync(Encoding.ASCII.GetBytes(response));
        await stream.FlushAsync();
    };

    private static async Task<HttpProbeAnswer> AskAsync(HttpProbe probe, ContainerInfo container, string path = "/", int port = 8080) =>
        Assert.Single((await probe.ProbeAsync([new HttpProbeTarget(container.Id, port, path)], Ct)).Answers);

    [Fact]
    public async Task The_request_is_a_bare_GET_of_the_path_at_the_hosts_own_address()
    {
        var requests = new ConcurrentQueue<string>();
        using var server = Serve(requests, Reply("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret"));
        var container = App();
        var dialed = new List<IPEndPoint>();

        var answer = await AskAsync(Probe(container, dialed, server), container, "/health?full=1");

        Assert.Equal(HttpProbeOutcome.Answered, answer.Outcome);
        Assert.Equal(200, answer.StatusCode);
        Assert.NotNull(answer.Milliseconds);
        Assert.Equal([new IPEndPoint(IPAddress.Parse(Lan), 8080)], dialed);
        Assert.Equal($"GET /health?full=1 HTTP/1.1\r\nHost: {Lan}:8080\r\nConnection: close\r\n\r\n", Assert.Single(requests));
        Assert.DoesNotContain("secret", System.Text.Json.JsonSerializer.Serialize(answer, RiggingJson.Options), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_redirect_is_the_answer_and_is_never_followed()
    {
        using var server = Serve(new(), Reply("HTTP/1.1 302 Found\r\nLocation: http://192.168.1.20/admin\r\n\r\n"));
        var container = App();
        var dialed = new List<IPEndPoint>();

        var answer = await AskAsync(Probe(container, dialed, server), container);

        Assert.Equal(302, answer.StatusCode);
        Assert.Equal(Lan, Assert.Single(dialed).Address.ToString());
    }

    [Theory]
    [InlineData("127.0.0.1", 8080, "tcp", ContainerState.Running, "/")]
    [InlineData("192.168.1.99", 8080, "tcp", ContainerState.Running, "/")]
    [InlineData("::", 8080, "tcp", ContainerState.Running, "/")]
    [InlineData("0.0.0.0", 9999, "tcp", ContainerState.Running, "/")]
    [InlineData("0.0.0.0", 8080, "udp", ContainerState.Running, "/")]
    [InlineData("0.0.0.0", 8080, "tcp", ContainerState.Exited, "/")]
    [InlineData("0.0.0.0", 8080, "tcp", ContainerState.Running, "//192.168.1.20/")]
    [InlineData("0.0.0.0", 8080, "tcp", ContainerState.Running, "http://192.168.1.20/")]
    [InlineData("0.0.0.0", 8080, "tcp", ContainerState.Running, "/a\r\nCookie: x")]
    public async Task Only_a_port_a_running_container_publishes_on_the_LAN_is_asked(
        string hostIp, int hostPort, string protocol, ContainerState state, string path)
    {
        var container = App(hostIp, hostPort, protocol: protocol, state: state);
        var dialed = new List<IPEndPoint>();

        var answer = await AskAsync(Probe(container, dialed), container, path);

        Assert.Equal(HttpProbeOutcome.NotPublished, answer.Outcome);
        Assert.Empty(dialed);
    }

    [Fact]
    public async Task A_container_the_host_does_not_have_is_not_asked()
    {
        var dialed = new List<IPEndPoint>();

        var report = await Probe(App(), dialed).ProbeAsync([new HttpProbeTarget("192.168.1.20", 8080, "/")], Ct);

        Assert.Equal(HttpProbeOutcome.NotPublished, Assert.Single(report.Answers).Outcome);
        Assert.Empty(dialed);
    }

    [Theory]
    [InlineData]
    [InlineData("127.0.0.1", "203.0.113.5", "169.254.169.254", "nas")]
    public async Task Without_a_LAN_address_of_its_own_nothing_is_asked(params string[] addresses)
    {
        var container = App();
        var dialed = new List<IPEndPoint>();

        var answer = await AskAsync(Probe(container, dialed, addresses: addresses), container);

        Assert.Equal(HttpProbeOutcome.NoAddress, answer.Outcome);
        Assert.Empty(dialed);
    }

    private const string Bridge = "172.20.0.1";

    [Theory]
    [InlineData("0.0.0.0")]
    [InlineData("")]
    public async Task Without_a_LAN_address_a_port_on_every_address_is_asked_at_the_hosts_bridge_address(string hostIp)
    {
        var requests = new ConcurrentQueue<string>();
        using var server = Serve(requests, Reply("HTTP/1.1 204 No Content\r\n\r\n"));
        var container = App(hostIp);
        var dialed = new List<IPEndPoint>();
        var probe = Probe(container, dialed, server, addresses: [], gateway: Bridge);

        Assert.Equal(204, (await AskAsync(probe, container)).StatusCode);
        Assert.Equal([new IPEndPoint(IPAddress.Parse(Bridge), 8080)], dialed);
        Assert.Contains($"Host: {Bridge}:8080\r\n", Assert.Single(requests), StringComparison.Ordinal);
    }

    // Through the bridge, nothing says whether one of the host's other addresses is its LAN one.
    [Theory]
    [InlineData("192.168.1.10", HttpProbeOutcome.NoAddress)]
    [InlineData(Bridge, HttpProbeOutcome.NoAddress)]
    [InlineData("::", HttpProbeOutcome.NoAddress)]
    [InlineData("127.0.0.1", HttpProbeOutcome.NotPublished)]
    public async Task Through_the_bridge_a_port_on_one_address_is_not_asked(string hostIp, HttpProbeOutcome outcome)
    {
        var container = App(hostIp);
        var probe = new HttpProbe(() => new FakeDocker { Containers = () => [container] }, () => [])
        {
            Connect = (_, _) => throw new InvalidOperationException("nothing is dialed"),
            Gateway = _ => Task.FromResult<string?>(Bridge),
        };

        Assert.Equal(outcome, (await AskAsync(probe, container)).Outcome);
    }

    [Fact]
    public async Task A_refusal_through_the_bridge_says_nothing_about_the_app()
    {
        var container = App();
        var probe = new HttpProbe(() => new FakeDocker { Containers = () => [container] }, () => [])
        {
            Connect = (_, _) => throw new SocketException((int)SocketError.ConnectionRefused),
            Gateway = _ => Task.FromResult<string?>(Bridge),
        };

        Assert.Equal(HttpProbeOutcome.Unreachable, (await AskAsync(probe, container)).Outcome);
    }

    [Fact]
    public async Task With_a_LAN_address_the_bridge_is_not_looked_for()
    {
        var container = App();
        var probe = new HttpProbe(() => new FakeDocker { Containers = () => [container] }, () => [Lan])
        {
            Connect = (_, _) => throw new SocketException((int)SocketError.ConnectionRefused),
            Gateway = _ => throw new InvalidOperationException("not asked"),
        };

        Assert.Equal(HttpProbeOutcome.Refused, (await AskAsync(probe, container)).Outcome);
    }

    [Theory]
    [InlineData(SocketError.ConnectionRefused, HttpProbeOutcome.Refused)]
    [InlineData(SocketError.HostUnreachable, HttpProbeOutcome.Unreachable)]
    public async Task A_failed_connection_says_which_way_it_failed(SocketError error, HttpProbeOutcome outcome)
    {
        var container = App();
        var probe = new HttpProbe(() => new FakeDocker { Containers = () => [container] }, () => [Lan])
        {
            Connect = (_, _) => throw new SocketException((int)error),
        };

        Assert.Equal(outcome, (await AskAsync(probe, container)).Outcome);
    }

    [Fact]
    public async Task Something_that_does_not_speak_HTTP_is_no_answer_after_both_ways()
    {
        using var server = Serve(new(), Reply("SSH-2.0-OpenSSH_9.9\r\n"));
        var container = App();
        var dialed = new List<IPEndPoint>();

        var answer = await AskAsync(Probe(container, dialed, server), container);

        Assert.Equal(HttpProbeOutcome.NoAnswer, answer.Outcome);
        Assert.Null(answer.StatusCode);
        Assert.Equal(2, dialed.Count);
    }

    [Theory]
    [InlineData("HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 503 Down\r\n\r\n", 503)]
    [InlineData("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 \r\n\r\nHTTP/1.1 200 OK\r\n\r\n", 200)]
    [InlineData("HTTP/1.1 101 Switching Protocols\r\n\r\n", 101)]
    // An interim response and then nothing is no answer.
    [InlineData("HTTP/1.1 103 Early Hints\r\n\r\n", null)]
    public async Task Interim_responses_are_read_past_to_the_answer(string response, int? status)
    {
        using var server = Serve(new(), Reply(response));
        var container = App();

        var answer = await AskAsync(Probe(container, [], server), container);

        Assert.Equal(status, answer.StatusCode);
    }

    [Fact]
    public async Task Endless_interim_responses_are_given_up_on()
    {
        using var server = Serve(new(), async stream =>
        {
            var hint = Encoding.ASCII.GetBytes($"HTTP/1.1 103 Early Hints\r\nLink: {new string('a', 1000)}\r\n\r\n");
            while (true)
            {
                await stream.WriteAsync(hint);
            }
        });
        var container = App();

        var answer = await AskAsync(Probe(container, [], server), container);

        Assert.Equal(HttpProbeOutcome.NoAnswer, answer.Outcome);
    }

    [Fact]
    public async Task A_silent_server_is_given_up_on_after_the_time_limit()
    {
        using var server = Serve(new(), _ => Task.Delay(Timeout.Infinite, Ct));
        var container = App();
        var dialed = new List<IPEndPoint>();

        var answer = await AskAsync(Probe(container, dialed, server, timeout: TimeSpan.FromMilliseconds(300)), container);

        Assert.Equal(HttpProbeOutcome.NoAnswer, answer.Outcome);
        Assert.Single(dialed);
    }

    [Theory]
    [InlineData(80)]
    [InlineData(8443)]
    public async Task A_self_signed_HTTPS_app_answers(int containerPort)
    {
        using var certificate = SelfSigned();
        var requests = new ConcurrentQueue<string>();
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                var client = await listener.AcceptTcpClientAsync(Ct);
                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        await using (var tls = new SslStream(client.GetStream()))
                        {
                            await tls.AuthenticateAsServerAsync(certificate);
                            var buffer = new byte[4096];
                            requests.Enqueue(Encoding.Latin1.GetString(buffer, 0, await tls.ReadAsync(buffer)));
                            await tls.WriteAsync("HTTP/1.1 401 Unauthorized\r\n\r\n"u8.ToArray());
                        }
                    }
                    catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException)
                    {
                        // The plain request that came first.
                    }
                });
            }
        }, Ct);
        var container = App(containerPort: containerPort);
        var dialed = new List<IPEndPoint>();

        var answer = await AskAsync(Probe(container, dialed, listener), container);

        listener.Stop();
        Assert.Equal(401, answer.StatusCode);
        // On a usual TLS port nothing is sent in the clear first.
        Assert.Equal(containerPort == 8443 ? 1 : 2, dialed.Count);
    }

    // What a TLS server says to a plain request on a port nothing marks as TLS; an app may also mean its 400.
    [Theory]
    [InlineData(true, 503)]
    [InlineData(false, 400)]
    public async Task A_400_to_the_plain_request_tries_TLS_and_takes_its_answer(bool speaksTls, int status)
    {
        using var certificate = SelfSigned();
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var connections = 0;
        _ = Task.Run(async () =>
        {
            while (true)
            {
                var client = await listener.AcceptTcpClientAsync(Ct);
                var first = Interlocked.Increment(ref connections) == 1;
                _ = Task.Run(async () =>
                {
                    try
                    {
                        using (client)
                        {
                            Stream stream = client.GetStream();
                            if (!first && speaksTls)
                            {
                                var tls = new SslStream(stream);
                                await tls.AuthenticateAsServerAsync(certificate);
                                stream = tls;
                            }

                            var buffer = new byte[4096];
                            if (await stream.ReadAsync(buffer) > 0)
                            {
                                await stream.WriteAsync(Encoding.ASCII.GetBytes(
                                    !first && speaksTls ? "HTTP/1.1 503 Down\r\n\r\n" : "HTTP/1.1 400 Bad Request\r\n\r\n"));
                            }
                        }
                    }
                    catch (Exception e) when (e is IOException or System.Security.Authentication.AuthenticationException)
                    {
                    }
                });
            }
        }, Ct);
        var container = App(containerPort: 5001);
        var dialed = new List<IPEndPoint>();

        var answer = await AskAsync(Probe(container, dialed, listener), container);

        listener.Stop();
        Assert.Equal(status, answer.StatusCode);
        Assert.Equal(2, dialed.Count);
    }

    [Fact]
    public async Task A_round_that_runs_out_of_time_returns_what_it_has_and_only_one_runs_at_once()
    {
        var quick = App();
        var slow = FakeDocker.Container("slow", "nginx:1", ports: [new PortBinding("0.0.0.0", 8081, 80, "tcp")]);
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var probe = new HttpProbe(() => new FakeDocker { Containers = () => [quick, slow] }, () => [Lan])
        {
            RoundTimeout = TimeSpan.FromSeconds(1),
            Connect = async (endpoint, ct) =>
            {
                if (endpoint.Port == 8081)
                {
                    waiting.TrySetResult();
                    await Task.Delay(Timeout.Infinite, ct);
                }

                throw new SocketException((int)SocketError.ConnectionRefused);
            },
        };
        HttpProbeTarget[] targets = [new(quick.Id, 8080, "/"), new(slow.Id, 8081, "/")];

        var first = probe.ProbeAsync(targets, Ct);
        await waiting.Task.WaitAsync(Ct);

        Assert.Empty((await probe.ProbeAsync(targets, Ct)).Answers);
        Assert.Equal(8080, Assert.Single((await first).Answers).Target.Port);
        // The next round runs again.
        Assert.Single((await probe.ProbeAsync([targets[0]], Ct)).Answers);
    }

    [Theory]
    [InlineData("HTTP/1.1 200 ", 200)]
    [InlineData("HTTP/1.0 503\r", 503)]
    [InlineData("HTTP/1.1 204", 204)]
    [InlineData("HTTP/2 200 OK", null)]
    [InlineData("HTTP/1.1 2000", null)]
    [InlineData("HTTP/1.1 099 ", null)]
    [InlineData("HTTP/1.1 600 ", null)]
    [InlineData("HTTP/1.1  200", null)]
    [InlineData("HTTP/1.1 20", null)]
    [InlineData("", null)]
    public void Only_an_HTTP_1_status_line_counts(string line, int? code) =>
        Assert.Equal(code, HttpProbe.Status(Encoding.ASCII.GetBytes(line)));

    private static X509Certificate2 SelfSigned()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=nas.example.com", key, HashAlgorithmName.SHA256);
        var now = DateTimeOffset.UtcNow;
        using var created = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
    }
}
