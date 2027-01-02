namespace Rigging.Contracts;

// What the agent reports about a host and its containers (docs/design.md §6.1). Everything here is redacted by
// construction: there is no field for environment variables, commands, file contents or arbitrary label values, so
// nothing secret can be serialized by accident. Names and labels are untrusted text written by whoever made the
// container; show them as text only.

/// <summary>Facts about the host the agent runs on (<c>host.facts</c>).</summary>
public sealed record HostFacts(
    string AgentVersion,
    string OperatingSystem,
    string Architecture,
    string DockerVersion,
    string? ComposeVersion,
    long? DiskFreeBytes,
    DateTimeOffset At,
    HostHealth? Health = null,
    IReadOnlyList<string>? Addresses = null);

/// <summary>
/// What the agent can read about the host's health without any new rights: the free space of each folder it has
/// mounted, the host's memory from its own <c>/proc</c>, and Docker's <c>/info</c>. Null from an older agent.
/// </summary>
/// <param name="Disks">One per filesystem; the first is Docker's own data folder (the agent's container root).</param>
/// <param name="DockerTime">The Docker daemon's clock, as <c>/info</c> reports it.</param>
public sealed record HostHealth(
    IReadOnlyList<DiskSpace> Disks,
    long? MemoryTotalBytes,
    long? MemoryAvailableBytes,
    string? DockerRootDir,
    DateTimeOffset? DockerTime,
    long? UnusedImageBytes = null);

/// <summary>A filesystem the agent can see.</summary>
/// <param name="Path">Where it's mounted in the agent's container.</param>
/// <param name="HostPath">The folder on the host, when Docker says.</param>
/// <param name="DockerData">It holds Docker's images and containers.</param>
public sealed record DiskSpace(string Path, string? HostPath, long FreeBytes, long TotalBytes, bool DockerData);

/// <summary>One full inventory of a host (<c>inventory.list</c>).</summary>
/// <param name="Networks">
/// The host's Docker networks, or null when they aren't known: an older agent that doesn't report them, or Docker
/// failed to list them.
/// </param>
/// <param name="Secrets">
/// The agent's secret store, metadata only; null from an older agent that doesn't have one.
/// </param>
public sealed record InventorySnapshot(
    DateTimeOffset At,
    IReadOnlyList<ContainerInfo> Containers,
    IReadOnlyList<NetworkInfo>? Networks = null,
    SecretStoreInfo? Secrets = null);

/// <summary>
/// A Docker network on the host and the subnets of its IPAM config, IPv4 and IPv6, in CIDR form
/// (<c>172.10.0.0/16</c>). The name is untrusted text; options and labels aren't reported.
/// </summary>
public sealed record NetworkInfo(string Name, IReadOnlyList<string> Subnets, string? Driver = null);

/// <param name="Inspected">
/// False when Rigging couldn't fully inspect the container: Docker listed it but the inspect failed, or one of its local
/// volumes couldn't be inspected. Then its ports, networks, mounts and risk aren't known (they're empty, not "safe").
/// Its id, name, state, created time, image and allowed labels are real; its health is known only when the container
/// inspect itself worked (<see cref="HealthState.Unknown"/> otherwise), and its restart policy is "unknown".
/// </param>
/// <param name="ExposedPorts">
/// The ports the container exposes (<c>Config.ExposedPorts</c>, or its image's when the container lists none), published
/// or not. Empty when it exposes none, wasn't inspected, or came from an agent that didn't report them.
/// </param>
public sealed record ContainerInfo(
    string Id,
    string Name,
    ContainerState State,
    HealthState Health,
    string RestartPolicy,
    DateTimeOffset Created,
    ImageInfo Image,
    ComposeInfo? Compose,
    IReadOnlyList<PortBinding> Ports,
    IReadOnlyList<NetworkAttachment> Networks,
    IReadOnlyList<MountInfo> Mounts,
    IReadOnlyList<string> LabelKeys,
    IReadOnlyDictionary<string, string> AllowedLabels,
    RiskFlags Risk,
    long? ExitCode = null,
    bool Inspected = true,
    IReadOnlyList<ExposedPort>? ExposedPorts = null,
    ContainerRuntime? Runtime = null)
{
    /// <summary>Never null: an older agent's snapshot, without the field, reads as exposing nothing.</summary>
    public IReadOnlyList<ExposedPort> ExposedPorts { get; } = ExposedPorts ?? [];

    /// <summary>
    /// Docker's restart policy: <c>no</c>, <c>always</c>, <c>unless-stopped</c>, <c>on-failure</c> or
    /// <c>on-failure:N</c>, or <c>unknown</c> (not inspected, or anything else, which is dropped).
    /// </summary>
    public string RestartPolicy { get; } = LabelPolicy.IsRestartPolicy(RestartPolicy) ? RestartPolicy : "unknown";

    /// <summary>
    /// The exit code of an exited or dead container; null for any other state, or when it isn't known. A long, because
    /// Windows exit codes are unsigned 32-bit values such as 3221225781 (0xC0000135).
    /// </summary>
    public long? ExitCode { get; } = State is ContainerState.Exited or ContainerState.Dead ? ExitCode : null;

    /// <summary>Values of allow-listed labels that passed their check (<see cref="LabelPolicy"/>); always filtered.</summary>
    public IReadOnlyDictionary<string, string> AllowedLabels { get; } = LabelPolicy.Filter(AllowedLabels);

    /// <summary>Compose metadata, or null when its project or service name fails the label checks.</summary>
    public ComposeInfo? Compose { get; } = Compose is not null && Compose.IsValid ? Compose : null;
}

/// <summary>
/// What Docker says about a container's runs (FEAT-009): restarts under its policy, whether the last stop was the
/// kernel's out-of-memory killer, when it last started and stopped, and whether Docker's last try to start it failed
/// (only that it did: Docker's message can hold host paths). Null from agents older than this.
/// </summary>
public sealed record ContainerRuntime(
    int RestartCount, bool OomKilled, DateTimeOffset? StartedAt, DateTimeOffset? FinishedAt, bool StartFailed = false);

public enum ContainerState { Created, Running, Paused, Restarting, Exited, Dead, Unknown }

/// <summary><see cref="None"/>: the image has no health check. <see cref="Unknown"/>: Docker couldn't be asked (the
/// container was listed but not inspected).</summary>
public enum HealthState { None, Starting, Healthy, Unhealthy, Unknown }

/// <summary>The image reference as configured, and its digest when Docker knows it.</summary>
public sealed record ImageInfo(string Reference, string? Digest);

/// <summary>Compose metadata, from the allow-listed <c>com.docker.compose.*</c> labels.</summary>
public sealed record ComposeInfo(
    string Project,
    string Service,
    string? WorkingDir,
    IReadOnlyList<string> ConfigFiles,
    string? ConfigHash)
{
    // The same checks as the labels these values come from (LabelPolicy); a value that fails is dropped.
    public string? WorkingDir { get; } = LabelPolicy.Allows("com.docker.compose.project.working_dir", WorkingDir) ? WorkingDir : null;

    public IReadOnlyList<string> ConfigFiles { get; } =
        [.. (ConfigFiles ?? []).Where(f => LabelPolicy.Allows("com.docker.compose.project.config_files", f))];

    public string? ConfigHash { get; } = LabelPolicy.Allows("com.docker.compose.config-hash", ConfigHash) ? ConfigHash : null;

    /// <summary>False when the project or service name fails its check; <see cref="ContainerInfo"/> then drops it.</summary>
    public bool IsValid =>
        LabelPolicy.Allows("com.docker.compose.project", Project) && LabelPolicy.Allows("com.docker.compose.service", Service);
}

/// <summary>
/// A published port. <see cref="HostIp"/> is the address it's bound to on the host ("0.0.0.0", "::", "127.0.0.1", or a
/// specific address). Anything not loopback is reachable from outside the host.
/// </summary>
public sealed record PortBinding(string HostIp, int HostPort, int ContainerPort, string Protocol)
{
    /// <summary>True only for a parseable loopback address (any spelling, including IPv4-mapped IPv6).</summary>
    public bool IsLoopback =>
        System.Net.IPAddress.TryParse(HostIp, out var ip)
        && System.Net.IPAddress.IsLoopback(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip);
}

/// <summary>A port the container exposes (<c>EXPOSE 8989</c>); only <see cref="PortBinding"/> says it's published.</summary>
public sealed record ExposedPort(int Port, string Protocol);

/// <summary>
/// A network the container is on, with its address there: <see cref="IpAddress"/> is the IPv4 address, or the IPv6 one
/// when the network gives it no IPv4. <see cref="Ipv6Address"/> is its global IPv6 address, when the network has IPv6.
/// </summary>
public sealed record NetworkAttachment(string Name, string? IpAddress, IReadOnlyList<string> Aliases, string? Ipv6Address = null)
{
    public bool IsDefaultBridge => Name == "bridge";
}

public enum MountKind { Bind, Volume, Tmpfs, Other }

/// <summary>
/// A mount. For volumes, <see cref="VolumeName"/> and <see cref="VolumeDriver"/> are set, and for <c>local</c> volumes
/// with options <see cref="VolumeType"/> and <see cref="Source"/> (the device path) too. For binds, <see cref="Source"/>
/// is the host path.
/// </summary>
/// <param name="VolumeCreatedAt">When a <c>local</c> volume was made, so an older volume's backups aren't taken for its own.</param>
public sealed record MountInfo(
    MountKind Kind,
    string Destination,
    string? Source,
    string? VolumeName,
    string? VolumeDriver,
    string? VolumeType,
    bool ReadOnly,
    DateTimeOffset? VolumeCreatedAt = null);

public sealed record RiskFlags(
    bool Privileged,
    bool HostNetwork,
    bool HostPid,
    bool DockerSocketMounted,
    bool Devices,
    IReadOnlyList<string> CapAdd,
    bool HostIpc = false,
    bool HostUserns = false,
    bool HostCgroup = false,
    bool ContainerPid = false,
    IReadOnlyList<string>? Unconfined = null,
    string? NetworkContainer = null,
    string? IpcContainer = null)
{
    /// <summary>
    /// The other ways a container steps out of Docker's isolation, in words: the host's IPC, user or cgroup namespace,
    /// another container's processes, network or IPC, or a security profile turned off. Empty from an agent that didn't
    /// report them. <see cref="NetworkContainer"/> and <see cref="IpcContainer"/> name the container joined.
    /// </summary>
    public IReadOnlyList<string> Loosened() =>
    [
        .. new[]
        {
            HostIpc ? "host IPC" : null,
            HostUserns ? "host user namespace" : null,
            HostCgroup ? "host cgroups" : null,
            ContainerPid ? "another container's processes" : null,
            NetworkContainer is null ? null : "another container's network",
            IpcContainer is null ? null : "another container's IPC",
        }.OfType<string>(),
        .. Unconfined ?? [],
    ];
}

/// <summary>What <c>cert.status</c> found when it opened a TLS connection to an address.</summary>
/// <param name="NotBefore">When the certificate started to be valid; null from agents older than this field.</param>
public sealed record CertificateStatus(
    string Host,
    int Port,
    bool Reachable,
    string? Issuer,
    IReadOnlyList<string> Names,
    DateTimeOffset? NotAfter,
    bool ChainValid,
    string? Problem,
    DateTimeOffset? NotBefore = null);
