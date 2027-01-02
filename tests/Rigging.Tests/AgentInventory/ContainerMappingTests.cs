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

    private static readonly DateTimeOffset VolumeMade = new(2026, 11, 30, 18, 4, 10, TimeSpan.Zero);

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
        Assert.Equal("/path/to/docker/arr", info.Compose.WorkingDir);
        Assert.Equal(["/path/to/docker/arr/compose.yaml", "/path/to/docker/arr/compose.override.yaml"], info.Compose.ConfigFiles);
        Assert.Equal("9c1d5e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5", info.Compose.ConfigHash);

        var network = Assert.Single(info.Networks);
        Assert.Equal("arr_default", network.Name);
        Assert.Equal("172.19.0.2", network.IpAddress);
        Assert.Equal(["sonarr", "tv", "4f1c2b9a8e7d"], network.Aliases);

        Assert.Equal(
        [
            new MountInfo(MountKind.Volume, "/cache", null, "arr_cache", "local", null, true, VolumeMade),
            new MountInfo(MountKind.Bind, "/config", "/path/to/docker/sonarr", null, null, null, false),
            new MountInfo(MountKind.Volume, "/data", ":/path/to/media", "arr_media", "local", "nfs", false, VolumeMade),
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
            "com.docker.compose.config-hash", "com.docker.compose.depends_on", "com.docker.compose.oneoff", "com.docker.compose.project",
            "com.docker.compose.project.config_files",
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
    public void A_container_rigging_recreated_names_its_files_in_riggings_label()
    {
        var container = JsonSerializer.Deserialize<DockerContainer>(
            """
            {"Id":"abc","Name":"/x","Config":{"Labels":{"com.docker.compose.project":"arr","com.docker.compose.service":"sonarr",
             "com.docker.compose.project.config_files":"-","io.rigging.files":"/path/to/docker/arr/compose.yaml",
             "com.docker.compose.depends_on":"","io.rigging.depends_on":"db:service_healthy:false"}}}
            """, DockerJson.Default.DockerContainer)!;

        var info = ContainerMapper.Map(container, SonarrVolumes, null);
        Assert.Equal(["/path/to/docker/arr/compose.yaml"], info.Compose!.ConfigFiles);
        Assert.Equal("db:service_healthy:false", info.AllowedLabels["com.docker.compose.depends_on"]);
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
    public void Maps_the_ways_a_container_loosens_its_isolation()
    {
        var container = JsonSerializer.Deserialize<DockerContainer>(
            """
            {"Id":"abc","Name":"/x","HostConfig":{"IpcMode":"host","UsernsMode":"host","CgroupnsMode":"host",
             "PidMode":"container:abc123","DeviceCgroupRules":["c *:* rmw"],
             "SecurityOpt":["seccomp=unconfined","apparmor:unconfined","label=type:spc_t","no-new-privileges"],
             "MaskedPaths":[],"ReadonlyPaths":[]}}
            """, JsonSerializerOptions.Web)!;

        var risk = ContainerMapper.Map(container, SonarrVolumes, null).Risk;
        Assert.True(risk is { HostIpc: true, HostUserns: true, HostCgroup: true, ContainerPid: true, Devices: true, HostPid: false });
        Assert.Equal(["AppArmor unconfined", "SELinux confinement off", "seccomp unconfined", "unmasked system paths"], risk.Unconfined);
        Assert.Contains("host IPC", risk.Loosened());

        // With cgroup 1, sharing the host's cgroup namespace is Docker's default.
        Assert.False(ContainerMapper.Map(container, SonarrVolumes, null, cgroupHostIsDefault: true).Risk.HostCgroup);
        Assert.Empty(ContainerMapper.Map(Samples.Container("container-published.json"), SonarrVolumes, null).Risk.Loosened());

        // As inspect reports an ordinary container, a privileged one, and one joined to another's network and IPC.
        RiskFlags Risk(string hostConfig) => ContainerMapper.Map(JsonSerializer.Deserialize<DockerContainer>(
            $$"""{"Id":"abc","Name":"/x","HostConfig":{{hostConfig}}}""", JsonSerializerOptions.Web)!, SonarrVolumes, null).Risk;
        Assert.Empty(Risk("""{"MaskedPaths":["/proc/kcore"],"ReadonlyPaths":["/proc/sys"],"IpcMode":"private"}""").Loosened());
        Assert.Empty(Risk("""{"Privileged":true,"MaskedPaths":null,"ReadonlyPaths":null}""").Loosened());
        Assert.Equal(["unmasked system paths"], Risk("""{"MaskedPaths":["/proc/kcore"],"ReadonlyPaths":[]}""").Loosened());
        var joined = Risk("""{"NetworkMode":"container:vaultwarden","IpcMode":"container:abc123"}""");
        Assert.Equal(("vaultwarden", "abc123"), (joined.NetworkContainer, joined.IpcContainer));
        Assert.Equal(["another container's network", "another container's IPC"], joined.Loosened());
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
        // A stopped bridge-network container: its configured bindings, since Docker has no live ones for it.
        var stopped = ContainerMapper.Map(Samples.Container("container-published.json"), SonarrVolumes, null);

        Assert.Equal(
        [
            new PortBinding("192.168.1.10", 53, 53, "udp"),
            new PortBinding("0.0.0.0", 8080, 80, "tcp"),
            new PortBinding("::", 8443, 443, "tcp"),
            new PortBinding("127.0.0.1", 9090, 9090, "tcp"),
            new PortBinding("::1", 9090, 9090, "tcp"),
            new PortBinding("0.0.0.0", 0, 9100, "tcp"),
        ], stopped.Ports);
        Assert.Equal([false, false, false, true, true, false], stopped.Ports.Select(p => p.IsLoopback));
    }

    [Fact]
    public void Host_networking_publishes_no_ports_whatever_is_configured()
    {
        var host = ContainerMapper.Map(Samples.Container("container-risky.json"), SonarrVolumes, null);

        Assert.Empty(host.Ports);
        Assert.True(host.Risk.HostNetwork);
    }

    [Theory]
    [InlineData("running")]
    [InlineData("paused")]
    public void A_running_containers_empty_live_map_is_the_truth(string status)
    {
        var container = Parse($$"""
            {
              "Id": "abc", "Name": "/web", "State": { "Status": "{{status}}" },
              "HostConfig": { "NetworkMode": "bridge", "PortBindings": { "80/tcp": [ { "HostIp": "", "HostPort": "8080" } ] } },
              "NetworkSettings": { "Ports": {} }
            }
            """);

        Assert.Empty(ContainerMapper.MapPorts(container));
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
              "Id": "abc", "Name": "/web", "State": { "Status": "running" },
              "HostConfig": { "PortBindings": { "80/tcp": [ { "HostIp": "", "HostPort": "" } ] } },
              "NetworkSettings": { "Ports": { "80/tcp": [ { "HostIp": "0.0.0.0", "HostPort": "32768" } ], "443/tcp": null } }
            }
            """);

        Assert.Equal([new PortBinding("0.0.0.0", 32768, 80, "tcp")], ContainerMapper.MapPorts(container));
    }

    [Fact]
    public void Exposed_ports_come_from_the_container_and_only_valid_ones_are_kept()
    {
        var container = Parse("""
            {
              "Id": "abc", "Name": "/web",
              "Config": { "ExposedPorts": { "8080/tcp": {}, "53/udp": {}, "80": {}, "0/tcp": {}, "70000/tcp": {}, "x/tcp": {}, "9/foo": {} } }
            }
            """);

        var info = ContainerMapper.Map(container, SonarrVolumes, null, imageExposedPorts: ["1234/tcp"]);

        Assert.Equal([new ExposedPort(53, "udp"), new ExposedPort(80, "tcp"), new ExposedPort(8080, "tcp")], info.ExposedPorts);
        Assert.Empty(info.Ports);
    }

    [Fact]
    public async Task The_image_exposed_ports_are_used_only_when_the_container_lists_none()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            var ct = TestContext.Current.CancellationToken;
            var appV2 = await operations.InventoryGetAsync("app..v2", ct);
            var sonarr = await operations.InventoryGetAsync("sonarr", ct);

            Assert.Equal([new ExposedPort(3000, "tcp"), new ExposedPort(3000, "udp")], appV2?.ExposedPorts);
            Assert.Equal([new ExposedPort(8989, "tcp"), new ExposedPort(9898, "tcp")], sonarr?.ExposedPorts);
        }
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
            ["share"] = JsonSerializer.Deserialize("""{ "Driver": "local", "Options": { "type": "cifs", "device": "//alex:hunter2@nas/share", "o": "password=x" } }""", DockerJson.Default.DockerVolume)!,
            ["plugin"] = JsonSerializer.Deserialize("""{ "Driver": "rclone", "Options": { "type": "s3", "device": "/never/read" } }""", DockerJson.Default.DockerVolume)!,
        };

        var mounts = ContainerMapper.Map(container, volumes, null).Mounts;

        Assert.Equal(new MountInfo(MountKind.Volume, "/plugin", null, "plugin", "rclone", null, false), mounts[0]);
        Assert.Equal(new MountInfo(MountKind.Volume, "/share", null, "share", "local", "cifs", false), mounts[1]);
    }

    [Theory]
    [InlineData("/var/run", true)]
    [InlineData("/var/run/", true)]
    [InlineData("/run", true)]
    [InlineData("/var", true)]
    [InlineData("/", true)]
    [InlineData("/var/run/docker.sock", true)]
    [InlineData("/var/run/.", true)]
    [InlineData("/var//run", true)]
    [InlineData("/var/run/../run", true)]
    [InlineData("/var/./run/docker.sock", true)]
    [InlineData("/srv/../var/run", true)]
    [InlineData("/../../var/run", true)]
    [InlineData("/var/running", false)]
    [InlineData("/var/run/../running", false)]
    [InlineData("/var/run/docker", false)]
    [InlineData("/run/user/1000", false)]
    [InlineData("/srv/data", false)]
    [InlineData(@"C:\Labs", false)]
    public void A_bind_of_a_folder_holding_the_socket_counts_as_mounting_it(string source, bool flagged)
    {
        var info = ContainerMapper.Map(BindOf(source, "/mnt/x"), SonarrVolumes, null);

        Assert.Equal(flagged, info.Risk.DockerSocketMounted);
    }

    [Fact]
    public void The_socket_named_by_DOCKER_HOST_counts_too()
    {
        var sockets = ContainerMapper.DaemonSockets("unix:///home/alex/.docker/run/docker.sock");
        var container = BindOf("/home/alex/.docker", "/mnt/x");

        Assert.True(ContainerMapper.Map(container, SonarrVolumes, null, sockets).Risk.DockerSocketMounted);
        Assert.False(ContainerMapper.Map(container, SonarrVolumes, null).Risk.DockerSocketMounted);
        Assert.Equal(ContainerMapper.DefaultDaemonSockets, ContainerMapper.DaemonSockets("tcp://10.0.0.1:2375"));
    }

    [Fact]
    public void The_DOCKER_HOST_socket_is_normalised_too()
    {
        var sockets = ContainerMapper.DaemonSockets("unix:///home/alex/./.docker//run/../run/docker.sock");

        Assert.Contains("/home/alex/.docker/run/docker.sock", sockets);
        Assert.True(ContainerMapper.Map(BindOf("/home/alex/.docker", "/mnt/x"), SonarrVolumes, null, sockets).Risk.DockerSocketMounted);
    }

    [Theory]
    [InlineData("/var/run/.", "/var/run")]
    [InlineData("/var//run/", "/var/run")]
    [InlineData("/var/run/../run", "/var/run")]
    [InlineData("/var/./run/docker.sock", "/var/run/docker.sock")]
    [InlineData("/..", "/")]
    [InlineData("/../../a/..", "/")]
    [InlineData("//", "/")]
    [InlineData(@"C:\Labs\.\x", @"C:\Labs\.\x")]
    [InlineData("relative/./x", "relative/./x")]
    public void Paths_are_normalised_lexically(string path, string expected) =>
        Assert.Equal(expected, ContainerMapper.NormalizePath(path));

    [Theory]
    [InlineData("bind", "/var/run", true)]
    [InlineData("rbind,ro", "/run", true)]
    [InlineData("ro, bind", "/", true)]
    [InlineData("bind", "/var/run/docker.sock", true)]
    [InlineData("bind", "/var/run/.", true)]
    [InlineData("bind", "/var//run", true)]
    [InlineData("bind", "/var/run/../run", true)]
    [InlineData("bind", "/var/./run/docker.sock", true)]
    [InlineData("bind", "/srv/api", false)]
    [InlineData("bind", "/var/run/../../srv/api", false)]
    [InlineData("addr=10.0.0.5,nfsvers=4", "/var/run", false)]
    [InlineData(null, "/var/run", false)]
    public void A_local_volume_bound_to_a_socket_folder_counts_as_mounting_the_socket(string? mountOptions, string device, bool flagged)
    {
        var container = Parse("""
            { "Id": "abc", "Name": "/web", "Mounts": [
              { "Type": "volume", "Name": "api", "Source": "/var/lib/docker/volumes/api/_data", "Destination": "/api", "Driver": "local", "RW": true } ] }
            """);
        var volume = JsonSerializer.Deserialize(
            JsonSerializer.Serialize(new { Driver = "local", Options = new Dictionary<string, string?> { ["type"] = "none", ["o"] = mountOptions, ["device"] = device } }),
            DockerJson.Default.DockerVolume)!;

        var info = ContainerMapper.Map(container, new Dictionary<string, DockerVolume> { ["api"] = volume }, null);

        Assert.Equal(flagged, info.Risk.DockerSocketMounted);
    }

    [Fact]
    public void Bind_volume_options_are_read_for_the_bind_flag_only()
    {
        var volume = JsonSerializer.Deserialize("""
            { "Driver": "local", "Options": { "type": "cifs", "device": "//nas/run", "o": "bind,username=alex,password=CANARY-OPT-bind" } }
            """, DockerJson.Default.DockerVolume)!;
        var container = Parse("""
            { "Id": "abc", "Name": "/web", "Mounts": [ { "Type": "volume", "Name": "share", "Destination": "/share", "Driver": "local", "RW": true } ] }
            """);

        var json = JsonSerializer.Serialize(ContainerMapper.Map(container, new Dictionary<string, DockerVolume> { ["share"] = volume }, null), RiggingJson.Options);

        Assert.True(volume.Options!.IsBind);
        Assert.DoesNotContain("CANARY", json, StringComparison.Ordinal);
        Assert.DoesNotContain("password", json, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("""[ { "Driver": "nvidia", "Count": -1, "DeviceIDs": null, "Capabilities": [ [ "gpu" ] ], "Options": { "token": "CANARY-DEVOPT-1" } } ]""", true)]
    [InlineData("""[ {}, {} ]""", true)]
    [InlineData("[]", false)]
    [InlineData("null", false)]
    public void Gpu_device_requests_count_as_devices(string deviceRequests, bool devices)
    {
        var container = Parse($$"""
            { "Id": "abc", "Name": "/ml", "HostConfig": { "Devices": [], "DeviceRequests": {{deviceRequests}}, "Privileged": false } }
            """);

        var info = ContainerMapper.Map(container, new Dictionary<string, DockerVolume>(), null);

        Assert.Equal(devices, info.Risk.Devices);
        Assert.False(info.Risk.Privileged);
        Assert.DoesNotContain("CANARY", JsonSerializer.Serialize(info, RiggingJson.Options), StringComparison.Ordinal);
    }

    [Fact]
    public void Exit_codes_are_reported_for_exited_containers_only()
    {
        var exited = ContainerMapper.Map(Samples.Container("container-risky.json"), SonarrVolumes, null);
        var running = ContainerMapper.Map(Samples.Container("container-sonarr.json"), SonarrVolumes, null);

        Assert.Equal(137L, exited.ExitCode);
        Assert.Equal("on-failure:3", exited.RestartPolicy);
        Assert.Null(running.ExitCode);
        Assert.Contains("\"exitCode\":137", JsonSerializer.Serialize(exited, RiggingJson.Options), StringComparison.Ordinal);
        Assert.DoesNotContain("exitCode", JsonSerializer.Serialize(running, RiggingJson.Options), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("always", "always")]
    [InlineData("unless-stopped", "unless-stopped")]
    [InlineData("", "no")]
    [InlineData("on-failure", "on-failure")]
    [InlineData("CANARY-policy", "unknown")]
    [InlineData("always\u001b[2J", "unknown")]
    public void Restart_policies_are_reported_only_in_dockers_own_forms(string name, string expected)
    {
        var container = Parse(JsonSerializer.Serialize(new
        {
            Id = "abc",
            Name = "/one-shot",
            State = new { Status = "exited", ExitCode = 0 },
            HostConfig = new { RestartPolicy = new { Name = name, MaximumRetryCount = 0 } },
        }));

        var info = ContainerMapper.Map(container, SonarrVolumes, null);

        Assert.Equal(expected, info.RestartPolicy);
        Assert.Equal(0L, info.ExitCode);
    }

    [Theory]
    [InlineData(1_000_000_000, "on-failure:1000000000")]
    [InlineData(int.MaxValue, "on-failure:2147483647")]
    public void Large_retry_counts_survive_the_records_check(int retries, string expected)
    {
        var container = Parse(JsonSerializer.Serialize(new
        {
            Id = "abc",
            Name = "/retry",
            State = new { Status = "exited", ExitCode = 1 },
            HostConfig = new { RestartPolicy = new { Name = "on-failure", MaximumRetryCount = retries } },
        }));

        Assert.Equal(expected, ContainerMapper.Map(container, SonarrVolumes, null).RestartPolicy);
    }

    [Theory]
    [InlineData("on-failure:2147483647", true)]
    [InlineData("on-failure:1000000000", true)]
    [InlineData("on-failure:2147483648", false)]
    [InlineData("on-failure:9999999999", false)]
    [InlineData("on-failure:10000000000", false)]
    [InlineData("on-failure:0", false)]
    [InlineData("on-failure:01", false)]
    [InlineData("on-failure:", false)]
    public void Retry_counts_are_checked_as_numbers(string policy, bool allowed) =>
        Assert.Equal(allowed, LabelPolicy.IsRestartPolicy(policy));

    [Fact]
    public void Windows_sized_exit_codes_are_kept_whole()
    {
        // 0xC0000135 (STATUS_DLL_NOT_FOUND), as Docker on Windows reports it.
        var container = Parse("""
            { "Id": "abc", "Name": "/win", "State": { "Status": "exited", "ExitCode": 3221225781 },
              "HostConfig": { "RestartPolicy": { "Name": "no" } } }
            """);

        var info = ContainerMapper.Map(container, SonarrVolumes, null);

        Assert.Equal(3_221_225_781L, info.ExitCode);
        Assert.Contains("\"exitCode\":3221225781", JsonSerializer.Serialize(info, RiggingJson.Options), StringComparison.Ordinal);
        Assert.Equal(3_221_225_781L, JsonSerializer.Deserialize<ContainerInfo>(JsonSerializer.Serialize(info, RiggingJson.Options), RiggingJson.Options)!.ExitCode);
    }

    [Theory]
    [InlineData(ContainerState.Running, "on-failure:0", 1L, "unknown", null)]
    [InlineData(ContainerState.Restarting, "always", 1L, "always", null)]
    [InlineData(ContainerState.Dead, "on-failure:3", 3L, "on-failure:3", 3L)]
    [InlineData(ContainerState.Exited, "no\n", 0L, "unknown", 0L)]
    public void The_record_itself_drops_odd_restart_policies_and_stray_exit_codes(
        ContainerState state, string restartPolicy, long exitCode, string expectedPolicy, long? expectedExitCode)
    {
        var info = new ContainerInfo("id", "n", state, HealthState.None, restartPolicy, DateTimeOffset.UnixEpoch,
            new ImageInfo("x", null), null, [], [], [], [], new Dictionary<string, string>(),
            new RiskFlags(false, false, false, false, false, []), exitCode);

        Assert.Equal(expectedPolicy, info.RestartPolicy);
        Assert.Equal(expectedExitCode, info.ExitCode);
    }

    [Theory]
    [InlineData(@"\\.\pipe\custom_docker", true)]
    [InlineData("//./pipe/CUSTOM_DOCKER", true)]
    [InlineData(@"\\.\pipe\other", false)]
    [InlineData(@"\\host\pipe\custom_docker", false)]
    public void A_mount_of_the_configured_named_pipe_counts_as_the_socket(string source, bool flagged)
    {
        // The destination is the pipe's name inside the container, which says nothing about what it reaches.
        var sockets = ContainerMapper.DaemonSockets("npipe:////./pipe/custom_docker");
        var container = Parse(JsonSerializer.Serialize(new
        {
            Id = "abc",
            Name = "/win",
            Mounts = new[] { new { Type = "npipe", Source = source, Destination = @"\\.\pipe\custom_docker", RW = true } },
        }));

        Assert.Contains(@"\\.\pipe\custom_docker", sockets);
        Assert.Equal(flagged, ContainerMapper.Map(container, SonarrVolumes, null, sockets).Risk.DockerSocketMounted);
        Assert.False(ContainerMapper.Map(container, SonarrVolumes, null).Risk.DockerSocketMounted);
    }

    [Fact]
    public void Volumes_are_not_mistaken_for_socket_folders()
    {
        var container = Parse("""
            { "Id": "abc", "Name": "/web", "Mounts": [
              { "Type": "volume", "Name": "run", "Source": "/var/run", "Destination": "/data", "Driver": "local", "RW": true } ] }
            """);

        Assert.False(ContainerMapper.Map(container, SonarrVolumes, null).Risk.DockerSocketMounted);
    }

    [Theory]
    [InlineData("lscr.io/linuxserver/sonarr:latest", "sha256:" + Hex.A)]
    [InlineData("linuxserver/sonarr", "sha256:" + Hex.B)]
    [InlineData("docker.io/linuxserver/sonarr:4", "sha256:" + Hex.B)]
    [InlineData("localbuild:dev", null)]
    public void Picks_the_digest_for_the_reference_repository(string reference, string? expected) =>
        Assert.Equal(expected, ImageDigests.FromRepoDigests(reference,
            [$"lscr.io/linuxserver/sonarr@sha256:{Hex.A}", $"linuxserver/sonarr@sha256:{Hex.B}"]));

    [Theory]
    [InlineData("nginx")]
    [InlineData("nginx:1.27")]
    [InlineData("docker.io/nginx:1.27")]
    [InlineData("docker.io/library/nginx")]
    [InlineData("index.docker.io/nginx")]
    public void Official_hub_images_match_however_they_are_written(string reference) =>
        Assert.Equal("sha256:" + Hex.A, ImageDigests.FromRepoDigests(reference, [$"nginx@sha256:{Hex.A}", $"someone/nginx@sha256:{Hex.B}"]));

    private static DockerContainer Parse(string json) => JsonSerializer.Deserialize(json, DockerJson.Default.DockerContainer)!;

    [Fact]
    public async Task The_inventory_lists_the_hosts_networks_with_their_subnets()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            var snapshot = await operations.InventoryListAsync(TestContext.Current.CancellationToken);

            Assert.NotNull(snapshot.Networks);
            Assert.Equal(["bridge", "host", "none", "odd", "vpn_bridge"], snapshot.Networks.Select(n => n.Name));
            Assert.Equal(["172.10.0.0/16", "fd12:3456:789a::/64"], snapshot.Networks.Single(n => n.Name == "vpn_bridge").Subnets);
            // Host bits are cleared and anything that isn't a subnet is dropped.
            Assert.Equal(["192.168.1.0/24"], snapshot.Networks.Single(n => n.Name == "odd").Subnets);
            Assert.Empty(snapshot.Networks.Single(n => n.Name == "none").Subnets);
        }
    }

    private static DockerContainer BindOf(string source, string destination) => Parse(JsonSerializer.Serialize(new
    {
        Id = "abc",
        Name = "/web",
        Mounts = new[] { new { Type = "bind", Source = source, Destination = destination, RW = true } },
    }));

    private static class Hex
    {
        public const string A = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        public const string B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    }
}
