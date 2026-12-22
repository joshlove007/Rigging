using System.Net.Sockets;
using System.Text.Json;
using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Tests.AgentInventory;

/// <summary>Reads the real local Docker (GET only). Skipped when there's no Docker to talk to.</summary>
[Trait("Needs", "Docker")]
[Collection(DockerHostGroup.Name)]
public sealed class LocalDockerTests
{
    [Fact]
    public async Task Lists_the_local_docker_inventory()
    {
        var ct = TestContext.Current.CancellationToken;
        using var operations = AgentOperations.FromEnvironment();
        HostFacts facts;
        try
        {
            facts = await operations.HostFactsAsync(ct);
        }
        catch (Exception e) when (e is HttpRequestException or SocketException or IOException or TimeoutException or TaskCanceledException)
        {
            Assert.Skip($"Docker isn't reachable at {operations.DockerEndpoint}.");
            return;
        }

        var snapshot = await operations.InventoryListAsync(ct);

        Assert.NotEqual("unknown", facts.DockerVersion);
        Assert.All(snapshot.Containers, c =>
        {
            Assert.Matches("^[0-9a-f]{64}$", c.Id);
            Assert.NotEmpty(c.Name);
        });
        Assert.NotEmpty(JsonSerializer.Serialize(snapshot, RiggingJson.Options));
        if (snapshot.Containers.Count > 0)
        {
            var first = snapshot.Containers[0];
            Assert.Equal(first.Id, (await operations.InventoryGetAsync(first.Name, ct))?.Id);
        }
    }
}
