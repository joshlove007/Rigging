using System.Text.Json;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Tests.AgentInventory;

public sealed class ContainerMappingTests
{
    private static readonly Dictionary<string, DockerVolume> SonarrVolumes = new(StringComparer.Ordinal)
    {
        ["arr_media"] = Samples.Volume("volume-arr_media.json"),
        ["arr_cache"] = Samples.Volume("volume-arr_cache.json"),
    };

    [Fact]
    public void Maps_a_running_compose_container()
    {
        var info = ContainerMapper.Map(Samples.Container("container-sonarr.json"), SonarrVolumes, "sha256:abc");

        Assert.Equal(Samples.SonarrId, info.Id);
        Assert.Equal("sonarr", info.Name);
        Assert.Equal(ContainerState.Running, info.State);
        Assert.Equal(HealthState.Healthy, info.Health);
        Assert.Equal("unless-stopped", info.RestartPolicy);
        Assert.Equal(new DateTimeOffset(2026, 11, 30, 18, 4, 12, TimeSpan.Zero).AddTicks(7_341_173), info.Created);
        Assert.Equal(new ImageInfo("lscr.io/linuxserver/sonarr:latest", "sha256:abc"), info.Image);

        Assert.NotNull(info.Compose);
        Assert.Equal("arr", info.Compose.Project);
        Assert.Equal("sonarr", info.Compose.Service);
        Assert.Equal("/volume1/docker/arr", info.Compose.WorkingDir);
        Assert.Equal(["/volume1/docker/arr/compose.yaml", "/volume1/docker/arr/compose.override.yaml"], info.Compose.ConfigFiles);
        Assert.Equal("9c1d5e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5", info.Compose.ConfigHash);

        var network = Assert.Single(info.Networks);
        Assert.Equal("arr_default", network.Name);
        Assert.Equal("172.19.0.2", network.IpAddress);
        Assert.Equal(["sonarr", "tv", "4f1c2b9a8e7d"], network.Aliases);

        Assert.Equal(
        [
            new MountInfo(MountKind.Volume, "/cache", null, "arr_cache", "local", null, true),
            new MountInfo(MountKind.Bind, "/config", "/volume1/docker/sonarr", null, null, null, false),
            new MountInfo(MountKind.Volume, "/data", ":/volume1/media", "arr_media", "local", "nfs", false),
            new MountInfo(MountKind.Tmpfs, "/run", null, null, null, null, false),
        ], info.Mounts);

        Assert.False(info.Risk.Privileged || info.Risk.HostNetwork || info.Risk.HostPid || info.Risk.DockerSocketMounted || info.Risk.Devices);
        Assert.Empty(info.Risk.CapAdd);
    }

    [Fact]
    public void Reports_label_keys_but_only_allowed_values_that_pass_their_checks()
    {
        var sonarr = ContainerMapper.Map(Samples.Container("container-sonarr.json"), SonarrVolumes, null);
        var monitor = ContainerMapper.Map(Samples.Container("container-risky.json"), SonarrVolumes, null);

        Assert.Contains("maintainer", sonarr.LabelKeys);
        Assert.Contains("org.opencontainers.image.source", sonarr.LabelKeys);
        Assert.Equal(
        [
            "com.docker.compose.config-hash", "com.docker.compose.project", "com.docker.compose.project.config_files",
            "com.docker.compose.project.working_dir", "com.docker.compose.service", "io.rigging.app", "io.rigging.managed",
            "io.rigging.plan", "org.opencontainers.image.title", "org.opencontainers.image.version",
        ], sonarr.AllowedLabels.Keys.Order(StringComparer.Ordinal));
        Assert.Equal("4.0.11.2680-ls263", sonarr.AllowedLabels["org.opencontainers.image.version"]);

        // Every allowed key on the risky container carries a bad value, except the service name.
        Assert.Equal(13, monitor.LabelKeys.Count);
        Assert.Equal(new Dictionary<string, string> { ["com.docker.compose.service"] = "monitor" }, monitor.AllowedLabels);
        Assert.Null(monitor.Compose);
    }

    [Fact]
    public void Maps_risk_flags_and_a_pinned_image()
    {
        var info = ContainerMapper.Map(Samples.Container("container-risky.json"), SonarrVolumes, "sha256:ignored");

        Assert.Equal(ContainerState.Exited, info.State);
        Assert.Equal(HealthState.None, info.Health);
        Assert.Equal("on-failure:3", info.RestartPolicy);
        Assert.Equal("sha256:1111111111111111111111111111111111111111111111111111111111111111", info.Image.Digest);
        Assert.True(info.Risk.Privileged);
        Assert.True(info.Risk.HostNetwork);
        Assert.True(info.Risk.HostPid);
        Assert.True(info.Risk.DockerSocketMounted);
        Assert.True(info.Risk.Devices);
        Assert.Equal(["NET_ADMIN", "SYS_PTRACE"], info.Risk.CapAdd);
        Assert.Equal("host", Assert.Single(info.Networks).Name);
    }

    [Fact]
    public void Untrusted_names_are_kept_as_data_and_escaped_in_json()
    {
        var info = ContainerMapper.Map(Samples.Container("container-risky.json"), SonarrVolumes, null);

        Assert.Equal("Monitor\u202Egnp.exe", info.Name);
        var json = JsonSerializer.Serialize(info, RiggingJson.Options);
        Assert.DoesNotContain("\u202E", json, StringComparison.Ordinal);
        Assert.Contains("\\u202E", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Published_ports_report_the_address_they_are_bound_to()
    {
        // A stopped container: its configured bindings, since Docker has no live ones for it.
        var stopped = ContainerMapper.Map(Samples.Container("container-risky.json"), SonarrVolumes, null);

        Assert.Equal(
        [
            new PortBinding("192.168.0.113", 53, 53, "udp"),
            new PortBinding("0.0.0.0", 8080, 80, "tcp"),
            new PortBinding("::", 8443, 443, "tcp"),
            new PortBinding("127.0.0.1", 9090, 9090, "tcp"),
            new PortBinding("::1", 9090, 9090, "tcp"),
            new PortBinding("0.0.0.0", 0, 9100, "tcp"),
        ], stopped.Ports);
        Assert.Equal([false, false, false, true, true, false], stopped.Ports.Select(p => p.IsLoopback));
    }

    [Fact]
    public void A_running_container_reports_its_live_bindings_including_IPv6_and_not_unpublished_ports()
    {
        var running = ContainerMapper.Map(Samples.Container("container-sonarr.json"), SonarrVolumes, null);

        Assert.Equal([new PortBinding("0.0.0.0", 8989, 8989, "tcp"), new PortBinding("::", 8989, 8989, "tcp")], running.Ports);
    }

    [Fact]
    public void Live_bindings_win_over_configured_ones()
    {
        var container = Parse("""
            {
              "Id": "abc", "Name": "/web",
              "HostConfig": { "PortBindings": { "80/tcp": [ { "HostIp": "", "HostPort": "" } ] } },
              "NetworkSettings": { "Ports": { "80/tcp": [ { "HostIp": "0.0.0.0", "HostPort": "32768" } ], "443/tcp": null } }
            }
            """);

        Assert.Equal([new PortBinding("0.0.0.0", 32768, 80, "tcp")], ContainerMapper.MapPorts(container));
    }

    [Fact]
    public void Local_volume_devices_that_look_like_credentials_are_dropped()
    {
        var container = Parse("""
            { "Id": "abc", "Name": "/web", "Mounts": [
              { "Type": "volume", "Name": "share", "Destination": "/share", "Driver": "local", "RW": true },
              { "Type": "volume", "Name": "plugin", "Destination": "/plugin", "Driver": "rclone", "RW": true } ] }
            """);
        var volumes = new Dictionary<string, DockerVolume>(StringComparer.Ordinal)
        {
            ["share"] = JsonSerializer.Deserialize("""{ "Driver": "local", "Options": { "type": "cifs", "device": "//josh:hunter2@nas/share", "o": "password=x" } }""", DockerJson.Default.DockerVolume)!,
            ["plugin"] = JsonSerializer.Deserialize("""{ "Driver": "rclone", "Options": { "type": "s3", "device": "/never/read" } }""", DockerJson.Default.DockerVolume)!,
        };

        var mounts = ContainerMapper.Map(container, volumes, null).Mounts;

        Assert.Equal(new MountInfo(MountKind.Volume, "/plugin", null, "plugin", "rclone", null, false), mounts[0]);
        Assert.Equal(new MountInfo(MountKind.Volume, "/share", null, "share", "local", "cifs", false), mounts[1]);
    }

    [Theory]
    [InlineData("lscr.io/linuxserver/sonarr:latest", "sha256:" + Hex.A)]
    [InlineData("linuxserver/sonarr", "sha256:" + Hex.B)]
    [InlineData("docker.io/linuxserver/sonarr:4", "sha256:" + Hex.B)]
    [InlineData("localbuild:dev", null)]
    public void Picks_the_digest_for_the_reference_repository(string reference, string? expected) =>
        Assert.Equal(expected, ImageDigests.FromRepoDigests(reference,
            [$"lscr.io/linuxserver/sonarr@sha256:{Hex.A}", $"linuxserver/sonarr@sha256:{Hex.B}"]));

    private static DockerContainer Parse(string json) => JsonSerializer.Deserialize(json, DockerJson.Default.DockerContainer)!;

    private static class Hex
    {
        public const string A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        public const string B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    }
}
