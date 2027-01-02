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

        var stats = await operations.AppStatsAsync(new AppStatsArgs(Project: container.Compose!.Project), ct);
        Assert.False(stats.Blocked);
        var used = Assert.Single(stats.Containers);
        Assert.NotNull(used.CpuPercent);
        Assert.True(used.MemoryBytes > 0);
        var disk = await operations.DiskUsageAsync(true, ct);
        Assert.False(disk.Blocked);

        using var writes = DockerWriteClient.FromEnvironment();
        var calls = await writes.ProbeAsync(ct);
        Assert.All(calls, c => Assert.Equal(ProbeStates.Allowed, c.State));
    }

    [Fact]
    public async Task The_agents_write_client_stops_starts_and_restarts_through_the_proxy()
    {
        Assert.SkipUnless(Enabled, Why);
        var ct = TestContext.Current.CancellationToken;
        var name = Environment.GetEnvironmentVariable("RIGGING_PROXY_CONTAINER")!;
        using var operations = AgentOperations.FromEnvironment();
        using var writes = DockerWriteClient.FromEnvironment();
        var id = (await operations.InventoryGetAsync(name, ct))!.Id;

        foreach (var (write, after) in new[]
        {
            (ContainerWrite.Stop, ContainerState.Exited),
            (ContainerWrite.Start, ContainerState.Running),
            (ContainerWrite.Restart, ContainerState.Running),
        })
        {
            Assert.Equal(WriteOutcome.Done, (await writes.WriteAsync(write, id, ct)).Outcome);
            Assert.Equal(after, (await operations.InventoryGetAsync(id, ct))!.State);
        }
    }

    [Fact]
    public async Task The_agents_write_client_removes_a_project_through_the_proxy()
    {
        Assert.SkipUnless(Enabled, Why);
        var ct = TestContext.Current.CancellationToken;
        var name = Environment.GetEnvironmentVariable("RIGGING_PROXY_REMOVE")!;
        using var operations = AgentOperations.FromEnvironment();
        using var writes = DockerWriteClient.FromEnvironment();
        var container = (await operations.InventoryGetAsync(name, ct))!;
        var network = Assert.Single(await operations.ProjectNetworksAsync(container.Compose!.Project, ct));

        // A running container isn't deleted: the agent never sends force.
        Assert.Equal(WriteOutcome.Failed, (await writes.WriteAsync(ContainerWrite.Remove, container.Id, ct)).Outcome);
        Assert.Equal(WriteOutcome.Done, (await writes.WriteAsync(ContainerWrite.Stop, container.Id, ct)).Outcome);
        Assert.Equal(WriteOutcome.Done, (await writes.WriteAsync(ContainerWrite.Remove, container.Id, ct)).Outcome);
        Assert.Equal(WriteOutcome.Done, (await writes.WriteAsync(ContainerWrite.RemoveNetwork, network.Id, ct)).Outcome);
        Assert.Null(await operations.InventoryGetAsync(name, ct));
    }
}
