using System.Globalization;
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

    /// <param name="container">The container inspect answer.</param>
    /// <param name="volumes">Inspected <c>local</c> volumes by name; missing ones are reported without type and device.</param>
    /// <param name="imageDigest">The image's digest when known (from its <c>RepoDigests</c>).</param>
    public static ContainerInfo Map(DockerContainer container, IReadOnlyDictionary<string, DockerVolume> volumes, string? imageDigest)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(volumes);

        var labels = container.Config?.Labels ?? new ContainerLabels([], new Dictionary<string, string>());
        var reference = container.Config?.Image ?? container.Image ?? "";
        var mounts = container.Mounts ?? [];

        return new ContainerInfo(
            container.Id,
            container.Name.TrimStart('/'),
            MapState(container.State?.Status),
            MapHealth(container.State?.Health?.Status),
            MapRestartPolicy(container.HostConfig?.RestartPolicy),
            ParseCreated(container.Created),
            new ImageInfo(reference, ImageDigests.FromReference(reference) ?? imageDigest),
            MapCompose(labels.Allowed),
            MapPorts(container),
            MapNetworks(container.NetworkSettings?.Networks),
            [.. mounts.OrderBy(m => m.Destination, StringComparer.Ordinal).Select(m => MapMount(m, volumes))],
            labels.Keys,
            labels.Allowed,
            MapRisk(container.HostConfig, mounts));
    }

    /// <summary>
    /// What the container list alone says about a container that couldn't be inspected: id, name, state, image and
    /// labels (keys, and the allowed values that pass their checks, so its compose project still groups it). Everything
    /// that needs the inspect (ports, networks, mounts, risk) is left empty, the restart policy is "unknown", and
    /// <see cref="ContainerInfo.Inspected"/> is false so nobody reads the empty risk as "safe".
    /// </summary>
    public static ContainerInfo FromSummary(DockerContainerSummary summary)
    {
        ArgumentNullException.ThrowIfNull(summary);
        var reference = summary.Image ?? "";
        var labels = summary.Labels ?? new ContainerLabels([], new Dictionary<string, string>());
        var created = summary.Created is > 0 and < 253402300800 ? DateTimeOffset.FromUnixTimeSeconds(summary.Created) : DateTimeOffset.UnixEpoch;
        return new ContainerInfo(
            summary.Id,
            summary.Names is [var first, ..] ? first.TrimStart('/') : summary.Id[..Math.Min(12, summary.Id.Length)],
            MapState(summary.State),
            HealthState.None,
            "unknown",
            created,
            new ImageInfo(reference, ImageDigests.FromReference(reference)),
            MapCompose(labels.Allowed), [], [], [], labels.Keys, labels.Allowed,
            new RiskFlags(false, false, false, false, false, []),
            Inspected: false);
    }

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
            allowed.TryGetValue(ComposeConfigFiles, out var files) ? files.Split(',') : [],
            allowed.GetValueOrDefault(ComposeConfigHash));
    }

    /// <summary>
    /// Published ports. A running container's actual bindings are in <c>NetworkSettings.Ports</c>; a stopped one has
    /// none there, so its configured <c>HostConfig.PortBindings</c> are reported instead. An empty host address means
    /// every IPv4 address. Exposed but unpublished ports (a null binding list) aren't reported.
    /// </summary>
    internal static IReadOnlyList<PortBinding> MapPorts(DockerContainer container)
    {
        var live = container.NetworkSettings?.Ports;
        var source = live is not null && live.Values.Any(b => b is { Count: > 0 }) ? live : container.HostConfig?.PortBindings;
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
                [.. (n.Value.Aliases ?? []).Concat(n.Value.DNSNames ?? []).Distinct(StringComparer.Ordinal)]))];

    private static MountInfo MapMount(DockerMount mount, IReadOnlyDictionary<string, DockerVolume> volumes)
    {
        var readOnly = !mount.RW;
        switch (mount.Type)
        {
            case "bind":
                return new MountInfo(MountKind.Bind, mount.Destination, mount.Source, null, null, null, readOnly);
            case "volume":
                var options = mount is { Driver: "local", Name: not null } && volumes.TryGetValue(mount.Name, out var volume)
                    ? volume.Options
                    : null;
                return new MountInfo(
                    MountKind.Volume, mount.Destination, CheckedDevice(options?.Device), mount.Name, mount.Driver,
                    CheckedVolumeType(options?.Type), readOnly);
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

    private static RiskFlags MapRisk(DockerHostConfig? host, IReadOnlyList<DockerMount> mounts) => new(
        host?.Privileged ?? false,
        host?.NetworkMode == "host",
        host?.PidMode == "host",
        mounts.Any(m => IsDockerSocket(m.Source) || IsDockerSocket(m.Destination)),
        host?.Devices is { Count: > 0 },
        host?.CapAdd ?? []);

    private static bool IsDockerSocket(string? path) =>
        path is not null
        && (path.EndsWith("docker.sock", StringComparison.OrdinalIgnoreCase)
            || path.EndsWith("docker_engine", StringComparison.OrdinalIgnoreCase));

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;
}
