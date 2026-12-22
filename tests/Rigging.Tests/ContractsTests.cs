using System.Text.Json;
using Rigging.Contracts;

namespace Rigging.Tests;

public sealed class ContractsTests
{
    [Fact]
    public void Inventory_round_trips_with_camelCase_and_string_enums()
    {
        var container = new ContainerInfo(
            "abc", "sonarr", ContainerState.Running, HealthState.Healthy, "unless-stopped", DateTimeOffset.UnixEpoch,
            new ImageInfo("lscr.io/linuxserver/sonarr:latest", "sha256:01"),
            new ComposeInfo("arr", "sonarr", "/volume1/docker/arr", ["/volume1/docker/arr/compose.yaml"], "hash"),
            [new PortBinding("0.0.0.0", 8989, 8989, "tcp")],
            [new NetworkAttachment("bridge", "172.17.0.2", [])],
            [new MountInfo(MountKind.Bind, "/config", "/volume1/docker/sonarr", null, null, null, false)],
            ["com.docker.compose.project"],
            new Dictionary<string, string> { ["com.docker.compose.project"] = "arr" },
            new RiskFlags(false, false, false, false, false, []));

        var json = JsonSerializer.Serialize(container, RiggingJson.Options);
        var back = JsonSerializer.Deserialize<ContainerInfo>(json, RiggingJson.Options);

        Assert.Contains("\"state\":\"running\"", json, StringComparison.Ordinal);
        Assert.Contains("\"kind\":\"bind\"", json, StringComparison.Ordinal);
        Assert.Equal("sonarr", back!.Name);
        Assert.False(back.Ports[0].IsLoopback);
        Assert.True(back.Networks[0].IsDefaultBridge);
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.0.0.53", true)]
    [InlineData("::1", true)]
    [InlineData("0.0.0.0", false)]
    [InlineData("::", false)]
    [InlineData("192.168.0.113", false)]
    public void Loopback_bindings_are_recognised(string hostIp, bool loopback) =>
        Assert.Equal(loopback, new PortBinding(hostIp, 1, 1, "tcp").IsLoopback);
}
