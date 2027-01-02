using System.Text.Json;
using System.Text.Json.Serialization;
using Rigging.Contracts;

namespace Rigging.Agent.Docker;

// The few fields of Docker's answers the inventory uses. Anything not declared here (environment, command, entrypoint,
// arguments, label values, volume options other than type and device) is skipped by the parser and never held.

internal sealed class DockerVersionInfo
{
    public string? Version { get; init; }
    public string? ApiVersion { get; init; }
}

/// <summary>From <c>/info</c>: the host's operating system and architecture, as the daemon sees them.</summary>
internal sealed class DockerSystemInfo
{
    public string? OperatingSystem { get; init; }
    public string? Architecture { get; init; }
    public string? DockerRootDir { get; init; }

    /// <summary>"1" or "2". With cgroup 1, sharing the host's cgroup namespace is Docker's default.</summary>
    public string? CgroupVersion { get; init; }

    public long? MemTotal { get; init; }
    public string? SystemTime { get; init; }
}

internal sealed class DockerContainerSummary
{
    public string Id { get; init; } = "";
    public IReadOnlyList<string>? Names { get; init; }
    public string? Image { get; init; }
    public string? State { get; init; }
    public long Created { get; init; }

    [JsonConverter(typeof(ContainerLabelsConverter))]
    public ContainerLabels? Labels { get; init; }
}

/// <summary>The parts of <c>/containers/{id}/stats</c> that say how busy and how big a container is.</summary>
internal sealed class DockerStats
{
    [JsonPropertyName("cpu_stats")]
    public DockerCpuStats? Cpu { get; init; }

    /// <summary>The sample before, about a second earlier: CPU use is the difference between the two.</summary>
    [JsonPropertyName("precpu_stats")]
    public DockerCpuStats? PreviousCpu { get; init; }

    [JsonPropertyName("memory_stats")]
    public DockerMemoryStats? Memory { get; init; }
}

internal sealed class DockerCpuStats
{
    [JsonPropertyName("cpu_usage")]
    public DockerCpuUsage? Usage { get; init; }

    /// <summary>The whole host's CPU time, every processor together.</summary>
    [JsonPropertyName("system_cpu_usage")]
    public ulong? System { get; init; }
}

internal sealed class DockerCpuUsage
{
    [JsonPropertyName("total_usage")]
    public ulong? Total { get; init; }
}

internal sealed class DockerMemoryStats
{
    [JsonPropertyName("usage")]
    public ulong? Usage { get; init; }

    [JsonPropertyName("limit")]
    public ulong? Limit { get; init; }

    /// <summary>The cgroup's own counters, for the file cache that can be dropped at any time.</summary>
    [JsonPropertyName("stats")]
    public IReadOnlyDictionary<string, ulong>? Stats { get; init; }
}

/// <summary>The parts of <c>/system/df</c> that say what takes the room. Volume options and build commands aren't read.</summary>
internal sealed class DockerDiskUsage
{
    /// <summary>What every image's layers take together, each layer once.</summary>
    public long LayersSize { get; init; }

    public IReadOnlyList<DockerDiskImage>? Images { get; init; }
    public IReadOnlyList<DockerDiskVolume>? Volumes { get; init; }
    public IReadOnlyList<DockerBuildCache>? BuildCache { get; init; }
}

internal sealed class DockerDiskImage
{
    public string? Id { get; init; }
    public IReadOnlyList<string>? RepoTags { get; init; }
    public IReadOnlyList<string>? RepoDigests { get; init; }
    public long Size { get; init; }

    /// <summary>What it shares with other images; -1 when Docker didn't work it out.</summary>
    public long SharedSize { get; init; } = -1;

    /// <summary>How many containers use it; -1 when Docker didn't count.</summary>
    public long Containers { get; init; } = -1;
}

internal sealed class DockerDiskVolume
{
    public string? Name { get; init; }

    [JsonConverter(typeof(ContainerLabelsConverter))]
    public ContainerLabels? Labels { get; init; }

    public DockerVolumeUsage? UsageData { get; init; }
}

internal sealed class DockerVolumeUsage
{
    public long Size { get; init; } = -1;
    public long RefCount { get; init; } = -1;
}

internal sealed class DockerBuildCache
{
    public long Size { get; init; }
    public bool InUse { get; init; }
    public bool Shared { get; init; }
}

internal sealed class DockerContainer
{
    public string Id { get; init; } = "";
    public string Name { get; init; } = "";
    public string? Created { get; init; }

    /// <summary>The image id (<c>sha256:…</c>); the reference as configured is <see cref="DockerConfig.Image"/>.</summary>
    public string? Image { get; init; }

    public DockerState? State { get; init; }

    /// <summary>How often Docker restarted it under its restart policy since it was made.</summary>
    public int? RestartCount { get; init; }

    public DockerConfig? Config { get; init; }
    public DockerHostConfig? HostConfig { get; init; }
    public DockerNetworkSettings? NetworkSettings { get; init; }
    public IReadOnlyList<DockerMount>? Mounts { get; init; }
}

/// <summary>One entry of <c>/containers/{id}/changes</c> (<c>docker diff</c>).</summary>
internal sealed class DockerChange
{
    public string Path { get; init; } = "";

    /// <summary>0 changed, 1 added, 2 deleted.</summary>
    public int Kind { get; init; }
}

internal sealed class DockerState
{
    public string? Status { get; init; }
    public long? ExitCode { get; init; }

    [System.Text.Json.Serialization.JsonPropertyName("OOMKilled")]
    public bool? OomKilled { get; init; }

    public string? StartedAt { get; init; }
    public string? FinishedAt { get; init; }

    /// <summary>Why the last start failed, empty otherwise. Only whether there is one is reported.</summary>
    public string? Error { get; init; }
    public DockerHealth? Health { get; init; }
}

internal sealed class DockerHealth
{
    public string? Status { get; init; }
}

internal sealed class DockerConfig
{
    public string? Image { get; init; }

    [JsonConverter(typeof(ContainerLabelsConverter))]
    public ContainerLabels? Labels { get; init; }

    /// <summary>The keys of <c>ExposedPorts</c> ("8989/tcp"); their values are always empty objects.</summary>
    [JsonConverter(typeof(PropertyNamesConverter))]
    public IReadOnlyList<string>? ExposedPorts { get; init; }
}

internal sealed class DockerHostConfig
{
    public bool Privileged { get; init; }
    public string? NetworkMode { get; init; }
    public string? PidMode { get; init; }
    public string? IpcMode { get; init; }
    public string? UsernsMode { get; init; }
    public string? CgroupnsMode { get; init; }

    /// <summary><c>--security-opt</c> values; only whether they loosen a profile is kept (a seccomp one is whole JSON).</summary>
    public IReadOnlyList<string>? SecurityOpt { get; init; }

    /// <summary>
    /// What Docker hides or makes read-only inside the container. Empty (not missing) on a container that isn't
    /// privileged means <c>--security-opt systempaths=unconfined</c>, which Docker and Compose don't keep in
    /// <see cref="SecurityOpt"/>.
    /// </summary>
    public IReadOnlyList<string>? MaskedPaths { get; init; }

    public IReadOnlyList<string>? ReadonlyPaths { get; init; }

    public IReadOnlyList<string>? DeviceCgroupRules { get; init; }
    public IReadOnlyList<string>? CapAdd { get; init; }
    public IReadOnlyList<DockerDevice>? Devices { get; init; }

    /// <summary>Whether there are device requests (<c>--gpus</c>); the requests themselves aren't kept.</summary>
    [JsonPropertyName("DeviceRequests")]
    [JsonConverter(typeof(NonEmptyArrayConverter))]
    public bool HasDeviceRequests { get; init; }
    public DockerRestartPolicy? RestartPolicy { get; init; }
    public IReadOnlyDictionary<string, IReadOnlyList<DockerPortBinding>?>? PortBindings { get; init; }
}

internal sealed class DockerDevice
{
    public string? PathOnHost { get; init; }
}

internal sealed class DockerRestartPolicy
{
    public string? Name { get; init; }
    public int MaximumRetryCount { get; init; }
}

internal sealed class DockerPortBinding
{
    public string? HostIp { get; init; }
    public string? HostPort { get; init; }
}

internal sealed class DockerNetworkSettings
{
    public IReadOnlyDictionary<string, IReadOnlyList<DockerPortBinding>?>? Ports { get; init; }
    public IReadOnlyDictionary<string, DockerNetworkEndpoint>? Networks { get; init; }
}

internal sealed class DockerNetworkEndpoint
{
    public string? IPAddress { get; init; }
    public string? GlobalIPv6Address { get; init; }

    /// <summary>The host's address on this network. Empty on an internal one.</summary>
    public string? Gateway { get; init; }
    public IReadOnlyList<string>? Aliases { get; init; }
    public IReadOnlyList<string>? DNSNames { get; init; }
}

internal sealed class DockerMount
{
    public string? Type { get; init; }
    public string? Name { get; init; }
    public string? Source { get; init; }
    public string Destination { get; init; } = "";
    public string? Driver { get; init; }
    public bool RW { get; init; }
}

internal sealed class DockerVolume
{
    public string? CreatedAt { get; init; }
    public string? Driver { get; init; }
    public DockerVolumeOptions? Options { get; init; }
}

/// <summary>
/// Only <c>type</c>, <c>device</c>, and whether <c>o</c> asks for a bind mount. The rest of <c>o</c> can hold
/// credentials (CIFS) and is never kept.
/// </summary>
internal sealed class DockerVolumeOptions
{
    [JsonPropertyName("type")]
    public string? Type { get; init; }

    [JsonPropertyName("device")]
    public string? Device { get; init; }

    /// <summary>True when the mount options include <c>bind</c> or <c>rbind</c>: <see cref="Device"/> is a host path.</summary>
    [JsonPropertyName("o")]
    [JsonConverter(typeof(BindOptionConverter))]
    public bool IsBind { get; init; }
}

internal sealed class DockerImage
{
    public string? Id { get; init; }
    public IReadOnlyList<string>? RepoDigests { get; init; }
    public DockerImageConfig? Config { get; init; }
}

/// <summary>Only the image's exposed ports; its environment, command and labels are skipped.</summary>
internal sealed class DockerImageConfig
{
    [JsonConverter(typeof(PropertyNamesConverter))]
    public IReadOnlyList<string>? ExposedPorts { get; init; }
}

/// <summary>
/// From <c>/networks</c>: a network's name and its IPAM subnets. Of its options only whether its gateway address is on the
/// host is read, and of its labels Compose's project; neither is ever reported.
/// </summary>
internal sealed class DockerNetwork
{
    public string? Id { get; init; }
    public string? Name { get; init; }

    /// <summary>Only Compose's project label is read, to tell which project made it. Never reported.</summary>
    public IReadOnlyDictionary<string, string>? Labels { get; init; }
    public string? Driver { get; init; }
    public bool Internal { get; init; }
    public IReadOnlyDictionary<string, string>? Options { get; init; }
    public DockerIpam? IPAM { get; init; }
}

internal sealed class DockerIpam
{
    public IReadOnlyList<DockerIpamConfig>? Config { get; init; }
}

internal sealed class DockerIpamConfig
{
    public string? Subnet { get; init; }

    /// <summary>The address the bridge itself has. Some Docker versions write it with the prefix length.</summary>
    public string? Gateway { get; init; }
}

/// <summary>A container's label keys, and the values of the allow-listed labels that passed their checks.</summary>
internal sealed record ContainerLabels(IReadOnlyList<string> Keys, IReadOnlyDictionary<string, string> Allowed);

/// <summary>
/// Reads a label map one pair at a time and keeps only the keys and the allowed values (<see cref="LabelPolicy"/>), so
/// other label values are never stored anywhere.
/// </summary>
internal sealed class ContainerLabelsConverter : JsonConverter<ContainerLabels>
{
    public override ContainerLabels Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
            throw new JsonException("Labels must be an object.");

        var keys = new SortedSet<string>(StringComparer.Ordinal);
        var allowed = new SortedDictionary<string, string>(StringComparer.Ordinal);
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            var key = reader.GetString()!;
            reader.Read();
            keys.Add(key);
            if (reader.TokenType == JsonTokenType.String && LabelPolicy.AllowedKeys.Contains(key))
            {
                var value = reader.GetString()!;
                if (LabelPolicy.Allows(key, value))
                    allowed[key] = value;
            }
            else
            {
                reader.Skip();
            }
        }

        if (reader.TokenType != JsonTokenType.EndObject)
            throw new JsonException("Labels must be an object.");
        return new ContainerLabels([.. keys], new Dictionary<string, string>(allowed, StringComparer.Ordinal));
    }

    public override void Write(Utf8JsonWriter writer, ContainerLabels value, JsonSerializerOptions options) =>
        throw new NotSupportedException("Docker labels are only read.");
}

/// <summary>Reads a volume's <c>o</c> option only far enough to tell whether it's a bind mount, then drops it.</summary>
internal sealed class BindOptionConverter : JsonConverter<bool>
{
    public override bool Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            reader.Skip();
            return false;
        }

        return reader.GetString()!.Split(',').Any(option => option.Trim() is "bind" or "rbind");
    }

    public override void Write(Utf8JsonWriter writer, bool value, JsonSerializerOptions options) =>
        throw new NotSupportedException("Docker volume options are only read.");
}

/// <summary>Reads only whether an array has any items; the items are skipped, never parsed.</summary>
internal sealed class NonEmptyArrayConverter : JsonConverter<bool>
{
    public override bool HandleNull => true;

    public override bool Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            reader.Skip();
            return false;
        }

        reader.Read();
        var any = reader.TokenType != JsonTokenType.EndArray;
        while (reader.TokenType != JsonTokenType.EndArray)
        {
            reader.Skip();
            reader.Read();
        }

        return any;
    }

    public override void Write(Utf8JsonWriter writer, bool value, JsonSerializerOptions options) =>
        throw new NotSupportedException("Docker answers are only read.");
}

/// <summary>Reads only an object's property names; the values are skipped, never parsed. Null reads as null.</summary>
internal sealed class PropertyNamesConverter : JsonConverter<IReadOnlyList<string>>
{
    public override IReadOnlyList<string> Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
            throw new JsonException("Expected an object.");

        var names = new List<string>();
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            names.Add(reader.GetString()!);
            reader.Read();
            reader.Skip();
        }

        if (reader.TokenType != JsonTokenType.EndObject)
            throw new JsonException("Expected an object.");
        return names;
    }

    public override void Write(Utf8JsonWriter writer, IReadOnlyList<string> value, JsonSerializerOptions options) =>
        throw new NotSupportedException("Docker answers are only read.");
}

[JsonSerializable(typeof(DockerStats))]
[JsonSerializable(typeof(DockerDiskUsage))]
[JsonSerializable(typeof(DockerVersionInfo))]
[JsonSerializable(typeof(DockerSystemInfo))]
[JsonSerializable(typeof(IReadOnlyList<DockerContainerSummary>))]
[JsonSerializable(typeof(DockerContainer))]
[JsonSerializable(typeof(IReadOnlyList<DockerChange>))]
[JsonSerializable(typeof(DockerVolume))]
[JsonSerializable(typeof(DockerImage))]
[JsonSerializable(typeof(IReadOnlyList<DockerNetwork>))]
internal sealed partial class DockerJson : JsonSerializerContext;
