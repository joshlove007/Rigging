using System.Net.Http.Json;
using System.Reflection;
using Rigging.Agent.Docker;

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
            ["Dispose", "FromEnvironment", "GetJsonAsync", "get_Endpoint"],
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
    public async Task Rejects_paths_that_arent_plain_api_paths(string path)
    {
        using var client = new DockerClient(new FakeDocker("1.47"), "fake");

        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.GetJsonAsync(path, DockerJson.Default.DockerVersionInfo, TestContext.Current.CancellationToken));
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
    [InlineData("ssh://josh@nas")]
    [InlineData("unix://")]
    [InlineData("npipe://docker_engine")]
    public void Refuses_remote_or_malformed_DOCKER_HOST_values(string dockerHost) =>
        Assert.Throws<NotSupportedException>(() => DockerEndpoint.Parse(dockerHost));
}
