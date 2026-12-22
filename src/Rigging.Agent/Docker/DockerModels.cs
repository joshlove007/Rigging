using System.Text.Json;
using System.Text.Json.Serialization;
using Rigging.Contracts;

namespace Rigging.Agent.Docker;

// The few fields of Docker's answers the inventory uses. Anything not declared here (environment, command, entrypoint,
// arguments, label values, volume options other than type and device) is skipped by the parser and never held.

internal sealed class DockerVersionInfo
{
    public string? Version { get; init; }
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

internal sealed class DockerContainer
{
    public string Id { get; init; } = "";
    public string Name { get; init; } = "";
    public string? Created { get; init; }

    /// <summary>The image id (<c>sha256:…</c>); the reference as configured is <see cref="DockerConfig.Image"/>.</summary>
    public string? Image { get; init; }

    public DockerState? State { get; init; }
    public DockerConfig? Config { get; init; }
    public DockerHostConfig? HostConfig { get; init; }
    public DockerNetworkSettings? NetworkSettings { get; init; }
    public IReadOnlyList<DockerMount>? Mounts { get; init; }
}

internal sealed class DockerState
{
    public string? Status { get; init; }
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
}

internal sealed class DockerHostConfig
{
    public bool Privileged { get; init; }
    public string? NetworkMode { get; init; }
    public string? PidMode { get; init; }
    public IReadOnlyList<string>? CapAdd { get; init; }
    public IReadOnlyList<DockerDevice>? Devices { get; init; }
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
    public string? Driver { get; init; }
    public DockerVolumeOptions? Options { get; init; }
}

/// <summary>Only <c>type</c> and <c>device</c>; the <c>o</c> option can hold credentials (CIFS) and is never read.</summary>
internal sealed class DockerVolumeOptions
{
    [JsonPropertyName("type")]
    public string? Type { get; init; }

    [JsonPropertyName("device")]
    public string? Device { get; init; }
}

internal sealed class DockerImage
{
    public IReadOnlyList<string>? RepoDigests { get; init; }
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

[JsonSerializable(typeof(DockerVersionInfo))]
[JsonSerializable(typeof(IReadOnlyList<DockerContainerSummary>))]
[JsonSerializable(typeof(DockerContainer))]
[JsonSerializable(typeof(DockerVolume))]
[JsonSerializable(typeof(DockerImage))]
internal sealed partial class DockerJson : JsonSerializerContext;
