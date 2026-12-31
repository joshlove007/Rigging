using System.Net;
using System.Text.RegularExpressions;
using Rigging.Agent.Channel;
using Rigging.Contracts;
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
        foreach (var windows in new[] { true, false })
        {
            var desktop = PairingCommands.DockerDesktop("agent", url, "CODE", windows);
            Assert.Contains("--url 'http://host.docker.internal", desktop, StringComparison.Ordinal);
            Assert.DoesNotContain("127.0.0.1", desktop, StringComparison.Ordinal);
        }
    }

    private const string Composed = "docker ps -aq --filter 'name=^/rigging-agent$' --filter 'name=^/rigging-docker-proxy$' "
        + "--filter label=com.docker.compose.project";

    private const string Volume = "docker volume create --driver local --opt type=tmpfs --opt device=tmpfs "
        + "--opt 'o=size=1k,uid=0,gid=0,mode=0711,noexec,nosuid,nodev' rigging-docker-proxy";

    private static readonly string Proxy = "docker run -d --name rigging-docker-proxy --restart unless-stopped --user 0:0 "
        + "--network none --read-only --cap-drop ALL --security-opt no-new-privileges --label io.rigging.proxy=1 "
        + "-v //var/run/docker.sock:/var/run/docker.sock:ro -v rigging-docker-proxy:/proxy " + SocketProxyRules.Image
        + " '-proxysocketendpoint=/proxy/docker.sock' '-proxysocketendpointfilemode=0666' "
        + string.Join(" ", SocketProxyRules.Read.Select(r => $"'{r}'"));

    private const string Run = "docker run -d --name rigging-agent --restart unless-stopped -v rigging-docker-proxy:/proxy:ro "
        + "-e DOCKER_HOST=unix:///proxy/docker.sock -v rigging-agent-state:/state agent run --url 'http://host.docker.internal:8080' --code CODE";

    private const string Left = "Nothing was changed: Docker Compose runs the rigging-agent here. In its Compose folder run: " +
        "docker compose run --rm rigging-agent pair --url http://host.docker.internal:8080 --code CODE   and then: docker compose restart rigging-agent";

    [Fact]
    public void Docker_desktop_keeps_the_port_and_needs_no_sudo_or_folder()
    {
        // Nothing is removed unless the pulls worked and Compose doesn't run what's there.
        Assert.Equal(
            "docker pull agent; if ($LASTEXITCODE -eq 0) { docker pull " + SocketProxyRules.Image + " }; " +
            "if ($LASTEXITCODE -eq 0) { $composed = " + Composed + "; if ($LASTEXITCODE -eq 0) { " +
            "if ($composed) { Write-Host '" + Left + "' } else { docker rm -f rigging-agent rigging-docker-proxy 2>$null; " +
            Volume + "; " + Proxy + "; if ($LASTEXITCODE -eq 0) { " + Run + "; " +
            "if ($LASTEXITCODE -eq 0) { docker logs -f rigging-agent } } } } }",
            PairingCommands.DockerDesktop("agent", "http://localhost:8080", "CODE", windows: true));
        Assert.Equal(
            "docker pull agent && docker pull " + SocketProxyRules.Image + " && composed=$(" + Composed + ") && " +
            "if [ -n \"$composed\" ]; then echo '" + Left + "'; " +
            "else docker rm -f rigging-agent rigging-docker-proxy >/dev/null 2>&1; " +
            Volume + " >/dev/null && " + Proxy + " >/dev/null && " + Run + " && docker logs -f rigging-agent; fi",
            PairingCommands.DockerDesktop("agent", "http://localhost:8080", "CODE", windows: false));
        Assert.Null(PairingCommands.DockerDesktop("agent", "https://localhost:8443", "CODE", windows: true));
        Assert.Contains("--url 'https://rigging.example.com' ",
            PairingCommands.DockerDesktop("agent", "https://rigging.example.com", "CODE", windows: false), StringComparison.Ordinal);
    }

    [Fact]
    public void Linux_removes_nothing_after_a_failed_pull_or_from_under_compose()
    {
        var command = PairingCommands.Linux("agent", "http://[fd00::1]:8080", "CODE")!;

        // Under Compose nothing is changed, so the state folder is only made once that's ruled out.
        Assert.StartsWith("sudo docker pull agent && sudo docker pull " + SocketProxyRules.Image + " && composed=$(sudo " + Composed
            + ") && if [ -n \"$composed\" ]; then echo '", command, StringComparison.Ordinal);
        Assert.Contains("'; else sudo install -d -o 1654 -m 700 /var/lib/rigging-agent && "
            + "{ sudo docker rm -f rigging-agent rigging-docker-proxy >/dev/null 2>&1; sudo docker volume create ",
            command, StringComparison.Ordinal);
        // An IPv6 address is a glob to zsh unless it's quoted.
        Assert.EndsWith("run --url 'http://[fd00::1]:8080' --code CODE && sudo docker logs -f rigging-agent; }; fi", command, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_agent_only_reaches_Docker_through_a_proxy_with_the_rules_asked_for(bool allowChanges)
    {
        foreach (var command in new[]
        {
            PairingCommands.Linux("agent", "https://rigging.example.com", "CODE", allowChanges)!,
            PairingCommands.DockerDesktop("agent", "https://rigging.example.com", "CODE", windows: true, allowChanges)!,
            PairingCommands.DockerDesktop("agent", "https://rigging.example.com", "CODE", windows: false, allowChanges)!,
        })
        {
            // Docker's socket is mounted once, into the proxy.
            Assert.Single(Regex.Matches(command, Regex.Escape("docker.sock:/var/run/docker.sock")));
            Assert.DoesNotContain("--group-add", command, StringComparison.Ordinal);
            Assert.Contains("-e DOCKER_HOST=unix:///proxy/docker.sock", command, StringComparison.Ordinal);
            Assert.All(SocketProxyRules.Read, rule => Assert.Contains($"'{rule}'", command, StringComparison.Ordinal));
            Assert.All(SocketProxyRules.Write,
                rule => Assert.Equal(allowChanges, command.Contains($"'{rule}'", StringComparison.Ordinal)));
        }
    }

    // CI runs tests/proxy-rules/add-host-proxy.sh and then adds the rules to what it made; it must be what the command does.
    [Fact]
    public void The_proxy_CI_starts_is_the_one_the_command_starts()
    {
        var lines = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "proxy-rules", "add-host-proxy.sh"))
            .Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();
        var command = PairingCommands.Linux("agent", "https://rigging.example.com", "CODE")!;
        Assert.Equal(2, lines.Count);
        Assert.All(lines, line => Assert.Contains($"sudo {line} >/dev/null && ", command, StringComparison.Ordinal));
    }

    [Fact]
    public void The_command_for_a_host_already_added_carries_the_whole_script()
    {
        var linux = PairingCommands.AllowChanges(sudo: true);
        Assert.StartsWith("sudo sh <<'RIGGING'\n", linux, StringComparison.Ordinal);
        Assert.EndsWith("\nmain </dev/null\nRIGGING\n", linux, StringComparison.Ordinal);
        Assert.DoesNotContain("\r", linux, StringComparison.Ordinal);
        Assert.StartsWith("sh <<'RIGGING'\n", PairingCommands.AllowChanges(sudo: false), StringComparison.Ordinal);
        // The script's own two rules are the ones CI proves.
        Assert.Contains($"post='{SocketProxyRules.Write[0]}'", linux, StringComparison.Ordinal);
        Assert.Contains($"delete='{SocketProxyRules.Write[1]}'", linux, StringComparison.Ordinal);
        // Its own end marker appears nowhere inside it, or the paste would stop early.
        Assert.Single(Regex.Matches(linux, "^RIGGING$", RegexOptions.Multiline));

        var windows = PairingCommands.AllowChangesWindows();
        Assert.Contains("\n& {\n", windows, StringComparison.Ordinal);
        Assert.EndsWith("\n}\n", windows, StringComparison.Ordinal);
        // An old console ends a pasted block at a blank line, and completes at a tab.
        Assert.DoesNotContain("\r", windows, StringComparison.Ordinal);
        Assert.DoesNotContain("\n\n", windows, StringComparison.Ordinal);
        Assert.DoesNotContain("\t", windows, StringComparison.Ordinal);
        // "exit" would close the window it was pasted into.
        Assert.DoesNotMatch(@"(?m)(^|[;{]) *exit\b", windows);
        Assert.Contains($"$post = '{SocketProxyRules.Write[0]}'", windows, StringComparison.Ordinal);
        Assert.Contains($"$delete = '{SocketProxyRules.Write[1]}'", windows, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_refused_code_with_no_earlier_pairing_keeps_run_up()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var ct = TestContext.Current.CancellationToken;
        var folder = Directory.CreateTempSubdirectory("rigging-agent-test-");
        try
        {
            string[] args = ["--url", "https://rigging.example.com", "--code", "0000-0000-0000", "--state", folder.FullName];
            using var unreachable = new HttpClient(new Unreachable());
            // The first start asks Rigging; after Docker restarts it, the answer is remembered and nothing is sent.
            foreach (var http in new[] { app.CreateClient(), unreachable })
            {
                var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var run = ChannelCommands.RunAsync(args, http, () =>
                {
                    waiting.SetResult();
                    return stopped.Task;
                });

                await waiting.Task.WaitAsync(TimeSpan.FromSeconds(30), ct);
                Assert.False(run.IsCompleted);
                stopped.SetResult();
                Assert.Equal(0, await run);
            }
        }
        finally
        {
            folder.Delete(recursive: true);
        }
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
