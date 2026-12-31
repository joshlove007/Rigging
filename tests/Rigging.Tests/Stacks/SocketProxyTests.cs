using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Tests.Stacks;

/// <summary>
/// The agent's own Docker clients through the real socket proxy, with the rules in <c>tests/proxy-rules</c>. CI runs
/// these from <c>tests/proxy-rules/run.sh</c>, which starts the proxy, sets <c>DOCKER_HOST</c> to it and names a
/// running container; anywhere else they're skipped.
/// </summary>
[Trait("Needs", "Docker")]
public sealed class SocketProxyTests
{
    private const string Why = "Run by tests/proxy-rules/run.sh, which starts the socket proxy (it needs Docker).";
    private static readonly bool Enabled = Environment.GetEnvironmentVariable("RIGGING_PROXY_TESTS") == "1";

    [Fact]
    public async Task The_agent_reads_and_probes_through_the_proxy()
    {
        Assert.SkipUnless(Enabled, Why);
        var ct = TestContext.Current.CancellationToken;
        var name = Environment.GetEnvironmentVariable("RIGGING_PROXY_CONTAINER")!;
        using var operations = AgentOperations.FromEnvironment();

        var facts = await operations.HostFactsAsync(ct);
        Assert.NotEqual("unknown", facts.DockerVersion);
        var snapshot = await operations.InventoryListAsync(ct);
        Assert.NotNull(snapshot.Networks);
        var container = Assert.Single(snapshot.Containers, c => c.Name == name);
        Assert.True(container.Inspected);
        Assert.NotNull(await operations.WritableLayerAsync(name, ct));

        using var writes = DockerWriteClient.FromEnvironment();
        var calls = await writes.ProbeAsync(ct);
        Assert.All(calls, c => Assert.Equal(ProbeStates.Allowed, c.State));
    }
}
