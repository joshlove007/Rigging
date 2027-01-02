using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Net.Http.Json;
using System.Reflection;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;

namespace Rigging.Tests.AgentInventory;

public sealed class DockerClientTests
{
    [Fact]
    public async Task Every_request_the_agent_makes_is_a_GET_without_a_body()
    {
        var (operations, docker) = Samples.Operations();
        using (operations)
        {
            var ct = TestContext.Current.CancellationToken;
            await operations.HostFactsAsync(ct);
            await operations.InventoryListAsync(ct);
            await operations.InventoryGetAsync("sonarr", ct);
        }

        Assert.NotEmpty(docker.Requests);
        Assert.All(docker.Requests, r =>
        {
            Assert.Equal(HttpMethod.Get, r.Method);
            Assert.False(r.HasContent);
        });
    }

    [Fact]
    public void The_client_has_no_way_to_choose_a_method_or_send_a_body()
    {
        var methods = typeof(DockerClient).GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly);
        Type[] forbidden = [typeof(HttpMethod), typeof(HttpContent), typeof(HttpRequestMessage), typeof(JsonContent)];

        Assert.DoesNotContain(methods.SelectMany(m => m.GetParameters()), p => forbidden.Contains(p.ParameterType));
        Assert.Equal(
            ["ApiPrefix", "Dispose", "FromEnvironment", "GetJsonAsync", "get_Endpoint"],
            methods.Where(m => m.IsPublic || m.IsAssembly).Select(m => m.Name).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(typeof(DockerClient).GetFields(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance),
            f => f.IsPublic || f.IsAssembly);
    }

    [Theory]
    [InlineData("1.52", "/v1.47/")]
    [InlineData("1.47", "/v1.47/")]
    [InlineData("1.43", "/v1.43/")]
    public async Task Speaks_the_daemons_api_version_capped_at_the_newest_known(string server, string expectedPrefix)
    {
        var fake = new FakeDocker(server);
        using var client = new DockerClient(fake, "fake");

        await client.GetJsonAsync("/version", DockerJson.Default.DockerVersionInfo, TestContext.Current.CancellationToken);

        Assert.Equal("/_ping", fake.Requests[0].PathAndQuery);
        Assert.StartsWith(expectedPrefix, fake.Requests[1].PathAndQuery, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("version")]
    [InlineData("//evil/version")]
    [InlineData("/containers/../images/json")]
    [InlineData("/volumes/..")]
    [InlineData("/volumes/%2E%2E")]
    [InlineData("/volumes/./x")]
    [InlineData("/volumes//x")]
    [InlineData(@"/volumes/a\..\b")]
    public async Task Rejects_paths_that_arent_plain_api_paths(string path)
    {
        using var client = new DockerClient(new FakeDocker("1.47"), "fake");

        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.GetJsonAsync(path, DockerJson.Default.DockerVersionInfo, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Names_with_double_dots_inside_are_plain_names()
    {
        var fake = new FakeDocker("1.47");
        using var client = new DockerClient(fake, "fake");

        var volume = await client.GetJsonAsync("/volumes/media..old", DockerJson.Default.DockerVolume, TestContext.Current.CancellationToken);

        Assert.Equal("none", volume?.Options?.Type);
        Assert.Equal("/v1.47/volumes/media..old", fake.Requests[^1].PathAndQuery);
    }

    [Fact]
    public async Task A_daemon_that_never_answers_times_out()
    {
        using var client = new DockerClient(new StubHandler(async (_, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }), "fake", TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAsync<TimeoutException>(() =>
            client.GetJsonAsync("/version", DockerJson.Default.DockerVersionInfo, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_body_that_stalls_times_out()
    {
        using var client = new DockerClient(StubHandler.Answering(() => new StreamContent(new EndlessStream(stall: true))), "fake", TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAsync<TimeoutException>(() =>
            client.GetJsonAsync("/version", DockerJson.Default.DockerVersionInfo, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_callers_cancellation_is_not_reported_as_a_timeout()
    {
        using var client = new DockerClient(StubHandler.Answering(() => new StreamContent(new EndlessStream(stall: true))), "fake");
        using var cancel = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        var e = await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.GetJsonAsync("/version", DockerJson.Default.DockerVersionInfo, cancel.Token));
        Assert.IsNotType<TimeoutException>(e);
    }

    [Fact]
    public async Task A_connection_dropped_mid_body_is_a_connection_failure()
    {
        var ct = TestContext.Current.CancellationToken;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var server = TruncatingServerAsync(listener, ct);
        var handler = new SocketsHttpHandler
        {
            ConnectCallback = async (_, token) =>
            {
                var tcp = new TcpClient();
                await tcp.ConnectAsync((IPEndPoint)listener.LocalEndpoint, token);
                return tcp.GetStream();
            },
        };
        using var client = new DockerClient(handler, "fake");
        using var operations = new AgentOperations(client, TimeProvider.System);

        var e = await Assert.ThrowsAsync<HttpRequestException>(() => operations.InventoryListAsync(ct));
        await server;

        Assert.Equal(HttpRequestError.ResponseEnded, e.HttpRequestError);
        Assert.Null(e.StatusCode);
        Assert.IsAssignableFrom<IOException>(e.InnerException);
    }

    // The way to the host's published ports for probe.http: only a bridge network's gateway is the host.
    [Theory]
    [InlineData("bridge", false, "172.20.0.1", "172.20.0.1")]
    [InlineData("macvlan", false, "192.168.1.1", null)]
    [InlineData("ipvlan", false, "192.168.1.1", null)]
    [InlineData("bridge", true, "172.20.0.1", null)]
    [InlineData("bridge", false, "", null)]
    [InlineData("bridge", false, "203.0.113.1", null)]
    [InlineData("bridge", false, "192.168.1.1", null, "true")]
    [InlineData("bridge", false, "192.168.1.1", null, "1")]
    [InlineData("bridge", false, "172.20.0.1", "172.20.0.1", "false")]
    // Docker told to send the bridge's containers elsewhere: the gateway isn't the bridge's own address.
    [InlineData("bridge", false, "192.168.1.254", null, null, "192.168.1.1")]
    [InlineData("bridge", false, "172.20.0.1", null, null, "")]
    [InlineData("bridge", false, "172.20.0.1", "172.20.0.1", null, "172.20.0.1/16")]
    public async Task The_hosts_address_is_the_gateway_of_a_bridge_the_agent_is_on(
        string driver, bool isolated, string gateway, string? expected, string? inhibited = null, string? bridgeAddress = null)
    {
        var id = "0123456789ab" + new string('0', 52);
        var self = $$$$$"""{"Id":"{{{{{id}}}}}","NetworkSettings":{"Networks":{"mine":{"Gateway":"{{{{{gateway}}}}}"}}}}""";
        var options = inhibited is null ? "null" : $$"""{"com.docker.network.bridge.inhibit_ipv4":"{{inhibited}}"}""";
        var networks = $$"""[{"Name":"mine","Driver":"{{driver}}","Internal":{{(isolated ? "true" : "false")}},"Options":{{options}},"IPAM":{"Config":[{"Gateway":"{{bridgeAddress ?? gateway}}"}]} },{"Name":"other","Driver":"bridge"}]""";
        using var client = new DockerClient(new StubHandler((request, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(request.RequestUri!.AbsolutePath.EndsWith("/networks", StringComparison.Ordinal) ? networks : self),
        })), "fake");
        using var operations = new AgentOperations(client, TimeProvider.System) { OwnHostName = () => id[..12], DefaultGateways = () => [] };
        var ct = TestContext.Current.CancellationToken;

        Assert.Equal(expected, await operations.HostGatewayAsync(ct));

        // Not in a container Docker knows (a hostname that isn't its id): nothing is guessed.
        using var outside = new AgentOperations(client, TimeProvider.System) { OwnHostName = () => "nas" };
        Assert.Null(await outside.HostGatewayAsync(ct));
    }

    // Answers /_ping and the container list properly, then promises a 100-byte body for the container's inspect and
    // hangs up after 10 bytes. The inventory must fail as a whole, not report the container from its list entry.
    private static async Task TruncatingServerAsync(TcpListener listener, CancellationToken ct)
    {
        var list = $"[{{\"Id\":\"{Samples.SonarrId}\",\"Names\":[\"/sonarr\"]}}]";
        string[] answers =
        [
            "HTTP/1.1 200 OK\r\nApi-Version: 1.47\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
            $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {list.Length}\r\nConnection: close\r\n\r\n{list}",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"Id\":\"ab\"",
        ];
        foreach (var answer in answers)
        {
            using var connection = await listener.AcceptTcpClientAsync(ct);
            var stream = connection.GetStream();
            var request = new byte[4096];
            var received = 0;
            while (!Encoding.ASCII.GetString(request, 0, received).Contains("\r\n\r\n", StringComparison.Ordinal))
                received += await stream.ReadAsync(request.AsMemory(received), ct);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(answer), ct);
        }
    }

    [Fact]
    public async Task Oversized_bodies_are_refused_with_or_without_a_length()
    {
        var ct = TestContext.Current.CancellationToken;
        using var announced = new DockerClient(StubHandler.Answering(() => new ByteArrayContent(new byte[2048])), "fake", maxBodyBytes: 1024);
        using var streamed = new DockerClient(StubHandler.Answering(() => new StreamContent(new EndlessStream(stall: false))), "fake", maxBodyBytes: 1024);

        await Assert.ThrowsAsync<InvalidDataException>(() => announced.GetJsonAsync("/version", DockerJson.Default.DockerVersionInfo, ct));
        await Assert.ThrowsAsync<InvalidDataException>(() => streamed.GetJsonAsync("/version", DockerJson.Default.DockerVersionInfo, ct));
    }

    [Theory]
    [InlineData("unix:///var/run/docker.sock", false, "/var/run/docker.sock")]
    [InlineData("unix:///run/user/1000/docker.sock", false, "/run/user/1000/docker.sock")]
    [InlineData("npipe:////./pipe/docker_engine", true, "docker_engine")]
    [InlineData(@"npipe://\\.\pipe\dockerDesktopLinuxEngine", true, "dockerDesktopLinuxEngine")]
    public void Reads_local_DOCKER_HOST_values(string dockerHost, bool pipe, string address) =>
        Assert.Equal(new DockerEndpoint(pipe, address), DockerEndpoint.Parse(dockerHost));

    [Theory]
    [InlineData("tcp://192.168.0.10:2375")]
    [InlineData("ssh://alex@nas")]
    [InlineData("unix://")]
    [InlineData("npipe://docker_engine")]
    [InlineData("npipe:////other-host/pipe/docker_engine")]
    [InlineData(@"npipe://\\other-host\pipe\docker_engine")]
    [InlineData("npipe:////./pipe/")]
    [InlineData("npipe:////./pipe/a/b")]
    [InlineData("npipe://x//./pipe/docker_engine")]
    public void Refuses_remote_or_malformed_DOCKER_HOST_values(string dockerHost) =>
        Assert.Throws<NotSupportedException>(() => DockerEndpoint.Parse(dockerHost));
}

/// <summary>A Docker stand-in: /_ping answers normally, everything else comes from the given function.</summary>
internal sealed class StubHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> answer) : HttpMessageHandler
{
    public static StubHandler Answering(Func<HttpContent> content) =>
        new((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content() }));

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        request.RequestUri!.AbsolutePath == "/_ping"
            ? Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("OK") })
            : answer(request, cancellationToken);
}

/// <summary>A response body with no length that either never ends or never sends anything.</summary>
internal sealed class EndlessStream(bool stall) : Stream
{
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (stall)
            await Task.Delay(Timeout.Infinite, cancellationToken);
        buffer.Span.Fill((byte)' ');
        return buffer.Length;
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
