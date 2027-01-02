using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Rigging.Agent.Docker;
using Rigging.Contracts;

namespace Rigging.Agent.Inventory;

/// <summary>Turns Docker's container inspect answer into the redacted <see cref="ContainerInfo"/> (docs/design.md §6.1).</summary>
internal static class ContainerMapper
{
    // Compose's labels; their values arrive already checked by LabelPolicy, and ComposeInfo checks them again.
    private const string ComposeProject = "com.docker.compose.project";
    private const string ComposeService = "com.docker.compose.service";
    private const string ComposeWorkingDir = "com.docker.compose.project.working_dir";
    private const string ComposeConfigFiles = "com.docker.compose.project.config_files";
    private const string ComposeConfigHash = "com.docker.compose.config-hash";

    // Rigging's own note of the files and dependencies, for containers it recreated from a config it piped to Compose.
    private const string RiggingFiles = "io.rigging.files";
    private const string RiggingDependsOn = "io.rigging.depends_on";

    /// <summary>
    /// The labels, with the dependencies put back on a container Rigging recreated: Compose, told not to touch a
    /// service's dependencies, drops those it wasn't recreating from its own label.
    /// </summary>
    internal static IReadOnlyDictionary<string, string> Restored(IReadOnlyDictionary<string, string> allowed) =>
        !allowed.ContainsKey(ComposeConfigFiles) && allowed.TryGetValue(RiggingDependsOn, out var all)
            ? new Dictionary<string, string>(allowed, StringComparer.Ordinal) { ["com.docker.compose.depends_on"] = all }
            : allowed;

    /// <param name="container">The container inspect answer.</param>
    /// <param name="volumes">Inspected <c>local</c> volumes by name; missing ones are reported without type and device.</param>
    /// <param name="imageDigest">The image's digest when known (from its <c>RepoDigests</c>).</param>
    /// <param name="daemonSockets">Where the Docker socket lives on the host; <see cref="DefaultDaemonSockets"/> by default.</param>
    /// <param name="imageExposedPorts">The image's <c>ExposedPorts</c> keys, used when the container lists none.</param>
    public static ContainerInfo Map(
        DockerContainer container, IReadOnlyDictionary<string, DockerVolume> volumes, string? imageDigest, IReadOnlyList<string>? daemonSockets = null,
        IReadOnlyList<string>? imageExposedPorts = null, bool cgroupHostIsDefault = false)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(volumes);

        var labels = container.Config?.Labels ?? new ContainerLabels([], new Dictionary<string, string>());
        var reference = container.Config?.Image ?? container.Image ?? "";
        var mounts = container.Mounts ?? [];
        var allowed = Restored(labels.Allowed);

        return new ContainerInfo(
            container.Id,
            container.Name.TrimStart('/'),
            MapState(container.State?.Status),
            MapHealth(container.State?.Health?.Status),
            MapRestartPolicy(container.HostConfig?.RestartPolicy),
            ParseCreated(container.Created),
            new ImageInfo(reference, ImageDigests.FromReference(reference) ?? imageDigest),
            MapCompose(allowed),
            MapPorts(container),
            MapNetworks(container.NetworkSettings?.Networks),
            [.. mounts.OrderBy(m => m.Destination, StringComparer.Ordinal).Select(m => MapMount(m, volumes))],
            labels.Keys,
            allowed,
            MapRisk(container.HostConfig, mounts, volumes, daemonSockets ?? DefaultDaemonSockets, cgroupHostIsDefault),
            container.State?.ExitCode,
            ExposedPorts: MapExposedPorts(container.Config?.ExposedPorts is { Count: > 0 } own ? own : imageExposedPorts),
            Runtime: MapRuntime(container));
    }

    /// <summary>
    /// What the container list alone says about a container that couldn't be inspected: id, name, state, image and
    /// labels (keys, and the allowed values that pass their checks, so its compose project still groups it). Everything
    /// that needs the inspect (ports, networks, mounts, risk) is left empty, the restart policy and health are unknown, and
    /// <see cref="ContainerInfo.Inspected"/> is false so nobody reads the empty risk as "safe".
    /// </summary>
    public static ContainerInfo FromSummary(DockerContainerSummary summary)
    {
        ArgumentNullException.ThrowIfNull(summary);
        var created = summary.Created is > 0 and < 253402300800 ? DateTimeOffset.FromUnixTimeSeconds(summary.Created) : DateTimeOffset.UnixEpoch;
        var name = summary.Names is [var first, ..] ? first.TrimStart('/') : summary.Id[..Math.Min(12, summary.Id.Length)];
        return Uninspected(summary.Id, name, summary.State, HealthState.Unknown, created, summary.Image, summary.Labels);
    }

    /// <summary>
    /// A container whose risk can't be told because a local volume it uses couldn't be inspected (a bind-backed volume
    /// can hand over the Docker socket). Reported like one that couldn't be inspected at all (<see cref="FromSummary"/>),
    /// except that its health, which the container inspect did say, is kept.
    /// </summary>
    public static ContainerInfo Uninspected(DockerContainer container)
    {
        ArgumentNullException.ThrowIfNull(container);
        return Uninspected(container.Id, container.Name.TrimStart('/'), container.State?.Status,
            MapHealth(container.State?.Health?.Status), ParseCreated(container.Created), container.Config?.Image ?? container.Image,
            container.Config?.Labels);
    }

    private static ContainerInfo Uninspected(
        string id, string name, string? state, HealthState health, DateTimeOffset created, string? image, ContainerLabels? labels)
    {
        labels ??= new ContainerLabels([], new Dictionary<string, string>());
        return new(id, name, MapState(state), health, "unknown", created,
            new ImageInfo(image ?? "", ImageDigests.FromReference(image ?? "")),
            MapCompose(labels.Allowed), [], [], [], labels.Keys, Restored(labels.Allowed),
            new RiskFlags(false, false, false, false, false, []),
            Inspected: false);
    }

    // Docker writes 0001-01-01T00:00:00Z for "never".
    private static ContainerRuntime MapRuntime(DockerContainer container) => new(
        Math.Max(0, container.RestartCount ?? 0),
        container.State?.OomKilled ?? false,
        Moment(container.State?.StartedAt),
        Moment(container.State?.FinishedAt),
        !string.IsNullOrEmpty(container.State?.Error));

    private static DateTimeOffset? Moment(string? text) =>
        DateTimeOffset.TryParse(text, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var at)
        && at.Year > 1 ? at : null;

    private static ContainerState MapState(string? status) => status switch
    {
        "created" => ContainerState.Created,
        "running" => ContainerState.Running,
        "paused" => ContainerState.Paused,
        "restarting" => ContainerState.Restarting,
        "exited" => ContainerState.Exited,
        "dead" => ContainerState.Dead,
        _ => ContainerState.Unknown,
    };

    private static HealthState MapHealth(string? status) => status switch
    {
        "starting" => HealthState.Starting,
        "healthy" => HealthState.Healthy,
        "unhealthy" => HealthState.Unhealthy,
        _ => HealthState.None,
    };

    private static string MapRestartPolicy(DockerRestartPolicy? policy) => policy switch
    {
        null or { Name: null or "" } => "no",
        { Name: "on-failure", MaximumRetryCount: > 0 } => string.Create(CultureInfo.InvariantCulture, $"on-failure:{policy.MaximumRetryCount}"),
        _ => policy.Name,
    };

    private static DateTimeOffset ParseCreated(string? created) =>
        DateTimeOffset.TryParse(created, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)
            ? at.ToUniversalTime()
            : DateTimeOffset.UnixEpoch;

    private static ComposeInfo? MapCompose(IReadOnlyDictionary<string, string> allowed)
    {
        if (!allowed.TryGetValue(ComposeProject, out var project)
            || !allowed.TryGetValue(ComposeService, out var service))
            return null;

        return new ComposeInfo(
            project,
            service,
            allowed.GetValueOrDefault(ComposeWorkingDir),
            allowed.TryGetValue(ComposeConfigFiles, out var files) || allowed.TryGetValue(RiggingFiles, out files) ? files.Split(',') : [],
            allowed.GetValueOrDefault(ComposeConfigHash));
    }

    /// <summary>
    /// Published ports. A running or paused container's actual bindings are in <c>NetworkSettings.Ports</c>, and
    /// they're the truth even when empty; any other container has none there, so its configured
    /// <c>HostConfig.PortBindings</c> are reported instead. Host networking publishes nothing (Docker ignores the
    /// bindings; the risk flag covers it). An empty host address means every IPv4 address. Exposed but unpublished
    /// ports (a null binding list) aren't published; <see cref="MapExposedPorts"/> reports them.
    /// </summary>
    internal static IReadOnlyList<PortBinding> MapPorts(DockerContainer container)
    {
        if (container.HostConfig?.NetworkMode == "host")
            return [];
        var source = container.State?.Status is "running" or "paused"
            ? container.NetworkSettings?.Ports
            : container.HostConfig?.PortBindings;
        if (source is null)
            return [];

        var ports = new List<PortBinding>();
        foreach (var (key, bindings) in source)
        {
            if (bindings is null || !TryParsePortKey(key, out var containerPort, out var protocol))
                continue;
            foreach (var binding in bindings)
            {
                var hostIp = string.IsNullOrEmpty(binding.HostIp) ? "0.0.0.0" : binding.HostIp;
                ports.Add(new PortBinding(hostIp, ParseHostPort(binding.HostPort), containerPort, protocol));
            }
        }

        return [.. ports.Distinct().OrderBy(p => p.ContainerPort).ThenBy(p => p.Protocol, StringComparer.Ordinal)
            .ThenBy(p => p.HostIp, StringComparer.Ordinal).ThenBy(p => p.HostPort)];
    }

    /// <summary>
    /// Exposed ports from <c>ExposedPorts</c> keys ("8989/tcp", "53/udp" or a bare "80"). Keys that aren't a port from 1
    /// to 65535 over tcp, udp or sctp are dropped.
    /// </summary>
    internal static IReadOnlyList<ExposedPort> MapExposedPorts(IReadOnlyList<string>? keys) =>
        [.. (keys ?? [])
            .Select(key => TryParsePortKey(key, out var port, out var protocol) && port is > 0 and <= 65535
                && protocol is "tcp" or "udp" or "sctp" ? new ExposedPort(port, protocol) : null)
            .OfType<ExposedPort>()
            .Distinct()
            .OrderBy(p => p.Port).ThenBy(p => p.Protocol, StringComparer.Ordinal)];

    // "80/tcp", "53/udp", or a bare "80".
    private static bool TryParsePortKey(string key, out int port, out string protocol)
    {
        var slash = key.IndexOf('/', StringComparison.Ordinal);
        protocol = slash < 0 ? "tcp" : key[(slash + 1)..];
        return int.TryParse(slash < 0 ? key : key[..slash], NumberStyles.None, CultureInfo.InvariantCulture, out port);
    }

    // "8080", a range "8000-8010" (its first port), or empty when Docker picks one at start (reported as 0).
    private static int ParseHostPort(string? hostPort)
    {
        var text = hostPort ?? "";
        var dash = text.IndexOf('-', StringComparison.Ordinal);
        return int.TryParse(dash < 0 ? text : text[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : 0;
    }

    private static IReadOnlyList<NetworkAttachment> MapNetworks(IReadOnlyDictionary<string, DockerNetworkEndpoint>? networks) =>
        networks is null
            ? []
            : [.. networks.OrderBy(n => n.Key, StringComparer.Ordinal).Select(n => new NetworkAttachment(
                n.Key,
                NullIfEmpty(n.Value.IPAddress) ?? NullIfEmpty(n.Value.GlobalIPv6Address),
                [.. (n.Value.Aliases ?? []).Concat(n.Value.DNSNames ?? []).Distinct(StringComparer.Ordinal)],
                NullIfEmpty(n.Value.GlobalIPv6Address)))];

    /// <summary>
    /// The host's networks from <c>/networks</c>, by name, each with its IPAM subnets in canonical CIDR form. A subnet
    /// that isn't an address and prefix length is dropped; host bits are cleared (<c>10.1.2.3/8</c> is <c>10.0.0.0/8</c>).
    /// </summary>
    internal static IReadOnlyList<NetworkInfo>? MapHostNetworks(IReadOnlyList<DockerNetwork>? networks) =>
        networks is null
            ? null
            : [.. networks
                .Where(n => !string.IsNullOrEmpty(n?.Name))
                .Select(n => new NetworkInfo(
                    n.Name!,
                    [.. (n.IPAM?.Config ?? []).Select(c => ParseSubnet(c?.Subnet)).OfType<string>().Distinct(StringComparer.Ordinal)],
                    n.Driver))
                .OrderBy(n => n.Name, StringComparer.Ordinal)];

    private static string? ParseSubnet(string? subnet)
    {
        var slash = subnet?.IndexOf('/', StringComparison.Ordinal) ?? -1;
        if (slash < 0
            || !IPAddress.TryParse(subnet.AsSpan(0, slash), out var address)
            || !int.TryParse(subnet.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var prefix)
            || prefix > (address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128))
        {
            return null;
        }

        var bytes = address.GetAddressBytes();
        for (var bit = prefix; bit < bytes.Length * 8; bit++)
            bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
        return new IPNetwork(new IPAddress(bytes), prefix).ToString();
    }

    private static MountInfo MapMount(DockerMount mount, IReadOnlyDictionary<string, DockerVolume> volumes)
    {
        var readOnly = !mount.RW;
        switch (mount.Type)
        {
            case "bind":
                return new MountInfo(MountKind.Bind, mount.Destination, mount.Source, null, null, null, readOnly);
            case "volume":
                var local = mount is { Driver: "local", Name: not null } && volumes.TryGetValue(mount.Name, out var volume)
                    ? volume
                    : null;
                return new MountInfo(
                    MountKind.Volume, mount.Destination, CheckedDevice(local?.Options?.Device), mount.Name, mount.Driver,
                    CheckedVolumeType(local?.Options?.Type), readOnly,
                    DateTimeOffset.TryParse(local?.CreatedAt, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var made)
                        ? made : null);
            case "tmpfs":
                return new MountInfo(MountKind.Tmpfs, mount.Destination, null, null, null, null, readOnly);
            default:
                return new MountInfo(MountKind.Other, mount.Destination, null, null, null, null, readOnly);
        }
    }

    // A local volume's device is a path or a share ("/dev/sdb1", ":/export", "//nas/share"); anything URL- or
    // credential-shaped is dropped.
    private static string? CheckedDevice(string? device) =>
        device is { Length: > 0 and <= 512 } && !device.Contains("://", StringComparison.Ordinal)
        && !device.Contains('@', StringComparison.Ordinal) && device.All(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != UnicodeCategory.Format)
            ? device
            : null;

    private static string? CheckedVolumeType(string? type) =>
        type is { Length: > 0 and <= 32 } && type.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-') ? type : null;

    /// <summary>The usual places of the Docker socket on a Linux host.</summary>
    public static readonly IReadOnlyList<string> DefaultDaemonSockets = ["/var/run/docker.sock", "/run/docker.sock"];

    /// <summary>
    /// The default socket paths, plus the socket <c>DOCKER_HOST</c> names: a <c>unix://</c> path, or a Windows named pipe
    /// (as <c>\\.\pipe\name</c>) for <c>npipe://</c>.
    /// </summary>
    public static IReadOnlyList<string> DaemonSockets(string? dockerHost)
    {
        string? configured = null;
        if (dockerHost is not null && dockerHost.StartsWith("unix:///", StringComparison.Ordinal))
            configured = NormalizePath(dockerHost["unix://".Length..]);
        else if (dockerHost is not null && dockerHost.StartsWith("npipe://", StringComparison.Ordinal))
            configured = NormalizePipe(dockerHost["npipe://".Length..]);
        return configured is null ? DefaultDaemonSockets : [.. DefaultDaemonSockets.Append(configured).Distinct(StringComparer.Ordinal)];
    }

    private static RiskFlags MapRisk(
        DockerHostConfig? host, IReadOnlyList<DockerMount> mounts, IReadOnlyDictionary<string, DockerVolume> volumes,
        IReadOnlyList<string> daemonSockets, bool cgroupHostIsDefault) => new(
        host?.Privileged ?? false,
        host?.NetworkMode == "host",
        host?.PidMode == "host",
        mounts.Any(m => IsDockerSocket(NormalizePath(m.Source)) || IsDockerSocket(NormalizePath(m.Destination))
            || (NormalizePath(HostPath(m, volumes)) is { } path
                && (IsDockerSocket(path) || daemonSockets.Any(socket => ContainsPath(path, socket))))
            || IsConfiguredPipe(m.Source, daemonSockets)),
        host?.Devices is { Count: > 0 } || host?.HasDeviceRequests == true || host?.DeviceCgroupRules is { Count: > 0 },
        host?.CapAdd ?? [],
        HostIpc: host?.IpcMode == "host",
        HostUserns: host?.UsernsMode == "host",
        HostCgroup: host?.CgroupnsMode == "host" && !cgroupHostIsDefault,
        ContainerPid: host?.PidMode?.StartsWith("container:", StringComparison.Ordinal) == true,
        Unconfined: Unconfined(host),
        NetworkContainer: Joined(host?.NetworkMode),
        IpcContainer: Joined(host?.IpcMode));

    private static string? Joined(string? mode) =>
        mode?.StartsWith("container:", StringComparison.Ordinal) == true ? mode["container:".Length..] : null;

    // The security profiles --security-opt turns off or swaps: "seccomp=unconfined" (or the old "seccomp:unconfined").
    // A seccomp profile of the container's own counts too, since it can allow anything. Null when nothing is loosened.
    private static IReadOnlyList<string>? Unconfined(DockerHostConfig? host)
    {
        var found = new SortedSet<string>(StringComparer.Ordinal);
        // "systempaths=unconfined" never reaches SecurityOpt: Docker gets empty path lists instead.
        if (host is { Privileged: false } && (host.MaskedPaths is { Count: 0 } || host.ReadonlyPaths is { Count: 0 }))
        {
            found.Add("unmasked system paths");
        }

        foreach (var option in host?.SecurityOpt ?? [])
        {
            var at = option.IndexOfAny(['=', ':']);
            if (at < 0)
            {
                continue;
            }

            var (key, value) = (option[..at], option[(at + 1)..]);
            var off = value == "unconfined";
            var words = key switch
            {
                "seccomp" when off => "seccomp unconfined",
                "seccomp" when value != "builtin" => "its own seccomp profile",
                "apparmor" when off => "AppArmor unconfined",
                "label" when value == "disable" => "SELinux labels off",
                "label" when value is "type:spc_t" => "SELinux confinement off",
                _ => null,
            };
            if (words is not null)
            {
                found.Add(words);
            }
        }

        return found.Count == 0 ? null : [.. found];
    }

    // The host path a mount exposes: a bind's source, or the device of a local volume mounted with "o=bind". Ordinary
    // named volumes live in Docker's own storage and have none.
    private static string? HostPath(DockerMount mount, IReadOnlyDictionary<string, DockerVolume> volumes) => mount switch
    {
        { Type: "bind" } => mount.Source,
        { Type: "volume", Driver: "local", Name: { } name } when volumes.TryGetValue(name, out var volume)
            && volume.Options is { IsBind: true, Device: { } device } => device,
        _ => null,
    };

    // Whether the (normalised) host path is the socket or a folder above it, compared by whole path components, so
    // "/var/run" and "/" contain "/var/run/docker.sock" but "/var/running" doesn't.
    private static bool ContainsPath(string path, string socket) =>
        path.StartsWith('/')
        && (path == "/" || socket == path || socket.StartsWith(path + "/", StringComparison.Ordinal));

    /// <summary>
    /// Lexically normalises an absolute Unix path (without following symlinks): repeated separators collapse,
    /// <c>.</c> components go, and <c>..</c> removes the component before it (never going above <c>/</c>). Anything
    /// that isn't an absolute Unix path (a Windows path, say) comes back unchanged.
    /// </summary>
    [return: NotNullIfNotNull(nameof(path))]
    internal static string? NormalizePath(string? path)
    {
        if (path is null || !path.StartsWith('/'))
            return path;

        var parts = new List<string>();
        foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == "..")
            {
                if (parts.Count > 0)
                    parts.RemoveAt(parts.Count - 1);
            }
            else if (part != ".")
            {
                parts.Add(part);
            }
        }

        return "/" + string.Join('/', parts);
    }

    // A mount source that is the daemon's pipe from DOCKER_HOST (\\.\pipe\name or //./pipe/name). Only the source counts:
    // the destination is a name inside the container and says nothing about what it reaches. Pipe names aren't
    // case-sensitive.
    private static bool IsConfiguredPipe(string? path, IReadOnlyList<string> daemonSockets) =>
        NormalizePipe(path) is { } pipe && daemonSockets.Contains(pipe, StringComparer.OrdinalIgnoreCase);

    /// <summary>A local named-pipe path in the form <c>\\.\pipe\name</c>, or null when it isn't one.</summary>
    internal static string? NormalizePipe(string? path)
    {
        const string localPipes = @"\\.\pipe\";
        var pipe = path?.Replace('/', '\\');
        return pipe is not null && pipe.StartsWith(localPipes, StringComparison.OrdinalIgnoreCase)
            && pipe.Length > localPipes.Length && !pipe[localPipes.Length..].Contains('\\', StringComparison.Ordinal)
            ? localPipes + pipe[localPipes.Length..]
            : null;
    }

    private static bool IsDockerSocket(string? path) =>
        path is not null
        && (path.EndsWith("docker.sock", StringComparison.OrdinalIgnoreCase)
            || path.EndsWith("docker_engine", StringComparison.OrdinalIgnoreCase));

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;
}
