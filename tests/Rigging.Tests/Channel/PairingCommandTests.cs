using System.Net;
using Rigging.Agent.Channel;
using Rigging.Web.Agents;

namespace Rigging.Tests.Channel;

public sealed class PairingCommandTests
{
    [Theory]
    [InlineData("http://127.0.0.1:8080")]
    [InlineData("http://127.1.2.3")]
    [InlineData("http://localhost:8080")]
    [InlineData("http://rigging.localhost")]
    [InlineData("http://[::1]:8080")]
    [InlineData("http://0.0.0.0:8080")]
    public void No_command_points_a_container_at_a_loopback_address(string url)
    {
        Assert.Null(PairingCommands.Linux("agent", url, "CODE"));
        var desktop = PairingCommands.DockerDesktop("agent", url, "CODE");
        Assert.Contains("--url http://host.docker.internal", desktop, StringComparison.Ordinal);
        Assert.DoesNotContain("127.0.0.1", desktop, StringComparison.Ordinal);
    }

    [Fact]
    public void Docker_desktop_keeps_the_port_and_needs_no_sudo_or_folder()
    {
        Assert.Equal(
            "docker pull agent; docker rm -f rigging-agent; docker run -d --name rigging-agent --restart unless-stopped --group-add 0 " +
            "-v //var/run/docker.sock:/var/run/docker.sock:ro -v rigging-agent-state:/state agent run --url http://host.docker.internal:8080 --code CODE; " +
            "docker logs -f rigging-agent",
            PairingCommands.DockerDesktop("agent", "http://localhost:8080", "CODE"));
        Assert.Null(PairingCommands.DockerDesktop("agent", "https://localhost:8443", "CODE"));
        Assert.Contains("--url https://rigging.example.com ", PairingCommands.DockerDesktop("agent", "https://rigging.example.com", "CODE") + " ", StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_first_start_pairs_and_a_restart_doesnt_send_the_code_again()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var ct = TestContext.Current.CancellationToken;
        var folder = Directory.CreateTempSubdirectory("rigging-agent-test-");
        try
        {
            var state = new AgentState(folder.FullName);
            var code = await AgentTestHost.NewCodeAsync(app);
            var http = app.CreateClient();
            var output = new StringWriter();

            Assert.Equal(0, await ChannelCommands.PairOnStartAsync(http, "https://rigging.example.com", code.Code, state, TimeProvider.System, output, ct));
            var paired = state.ReadPairing()!;
            Assert.Contains(paired.Fingerprint, output.ToString(), StringComparison.Ordinal);

            output.GetStringBuilder().Clear();
            Assert.Equal(0, await ChannelCommands.PairOnStartAsync(http, "https://rigging.example.com", code.Code, state, TimeProvider.System, output, ct));
            Assert.Empty(output.ToString());

            // A code Rigging turns down is remembered too, and the earlier pairing stays.
            Assert.Equal(0, await ChannelCommands.PairOnStartAsync(http, "https://rigging.example.com", "0000-0000-0000", state, TimeProvider.System, output, ct));
            Assert.Contains("Make a new command", output.ToString(), StringComparison.Ordinal);
            Assert.Equal(paired, state.ReadPairing());
            output.GetStringBuilder().Clear();
            Assert.Equal(0, await ChannelCommands.PairOnStartAsync(http, "https://rigging.example.com", "0000-0000-0000", state, TimeProvider.System, output, ct));
            Assert.Empty(output.ToString());
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task A_code_that_didnt_get_through_is_tried_again()
    {
        var folder = Directory.CreateTempSubdirectory("rigging-agent-test-");
        try
        {
            var state = new AgentState(folder.FullName);
            using var http = new HttpClient(new Unreachable());
            var ct = TestContext.Current.CancellationToken;

            Assert.Equal(1, await ChannelCommands.PairOnStartAsync(http, "http://rigging.example.com", "0000-0000-0000", state, TimeProvider.System, TextWriter.Null, ct));
            Assert.False(File.Exists(state.CodePath));
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    private sealed class Unreachable : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new HttpRequestException("no route", null, (HttpStatusCode?)null);
    }
}
