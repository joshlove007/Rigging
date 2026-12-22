using System.Net;
using Rigging.Agent;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Tests.AgentInventory;

/// <summary>One odd name, volume or container must never cost the whole inventory.</summary>
public sealed class InventoryResilienceTests
{
    [Fact]
    public async Task Names_with_double_dots_are_listed_and_inspected()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            var ct = TestContext.Current.CancellationToken;
            var listed = (await operations.InventoryListAsync(ct)).Containers.Single(c => c.Id == Samples.AppV2Id);
            var got = await operations.InventoryGetAsync("app..v2", ct);

            Assert.Equal("app..v2", listed.Name);
            Assert.Equal(listed.Id, got?.Id);
            Assert.Contains(listed.Mounts, m => m is { VolumeName: "media..old", VolumeType: "none", Source: "/mnt/old-disk/media", ReadOnly: true });
        }
    }

    [Fact]
    public async Task A_volume_docker_fails_on_is_reported_without_its_options()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            var app = await operations.InventoryGetAsync(Samples.AppV2Id, TestContext.Current.CancellationToken);

            Assert.Contains(app!.Mounts, m => m is { VolumeName: "flaky", VolumeDriver: "local", VolumeType: null, Source: null });
        }
    }

    [Fact]
    public async Task A_container_docker_fails_to_inspect_is_reported_from_the_list()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            var snapshot = await operations.InventoryListAsync(TestContext.Current.CancellationToken);

            var broken = snapshot.Containers.Single(c => c.Id == Samples.HalfBrokenId);
            Assert.Equal("half-broken", broken.Name);
            Assert.Equal(ContainerState.Running, broken.State);
            Assert.Equal("unknown", broken.RestartPolicy);
            Assert.Equal("sha256:2222222222222222222222222222222222222222222222222222222222222222", broken.Image.Digest);
            Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1764590400), broken.Created);
            Assert.Equal(["com.docker.compose.project", "com.docker.compose.service", "secret"], broken.LabelKeys);
            Assert.DoesNotContain("secret", broken.AllowedLabels.Keys);
            Assert.Contains(snapshot.Containers, c => c.Name == "sonarr");
        }
    }

    [Fact]
    public async Task The_cli_turns_a_hung_docker_into_a_clean_error()
    {
        var hung = new StubHandler(async (_, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });
        using var operations = new AgentOperations(new DockerClient(hung, "fake", TimeSpan.FromMilliseconds(200)), TimeProvider.System);
        using var output = new StringWriter();
        using var error = new StringWriter();

        var exit = await AgentProgram.RunAsync(operations, ops => ReadCommands.InventoryAsync(ops, json: false, output, CancellationToken.None), error);

        Assert.Equal(1, exit);
        Assert.StartsWith("rigging-agent: can't read from Docker at fake: Docker didn't answer GET", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_cli_turns_an_oversized_answer_into_a_clean_error()
    {
        var huge = StubHandler.Answering(() => new StreamContent(new EndlessStream(stall: false)));
        using var operations = new AgentOperations(new DockerClient(huge, "fake", maxBodyBytes: 1024), TimeProvider.System);
        using var error = new StringWriter();

        var exit = await AgentProgram.RunAsync(operations, ops => ReadCommands.FactsAsync(ops, TextWriter.Null, CancellationToken.None), error);

        Assert.Equal(1, exit);
        Assert.Contains("is larger than 1024 bytes", error.ToString(), StringComparison.Ordinal);
    }
}
