using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Rigging.Agent.Secrets;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Stacks;

/// <summary>A compose file of a registered project, by host path, with its content's HMAC under the registry key.</summary>
internal sealed record RegistryFile(string Path, string Hash);

/// <summary>One service: the image repository and digest recorded at adoption, and the containers it then had.</summary>
internal sealed record RegistryService(
    string Name, string Repository, string? Digest, string? PreviousDigest, IReadOnlyList<string> ContainerIds);

/// <summary>One project the agent may act on (docs/design-host-control.md A.3).</summary>
/// <param name="Folders">The bind sources found at adoption; a later write can't add others.</param>
/// <param name="Volumes">The named volumes found at adoption.</param>
internal sealed record RegistryEntry(
    string Project,
    string Source,
    string Executor,
    DateTimeOffset AdoptedAt,
    IReadOnlyList<RegistryFile> Files,
    IReadOnlyList<string> Folders,
    IReadOnlyList<string> Volumes,
    IReadOnlyList<RegistryService> Services);

/// <summary>
/// <c>/state/projects.json</c>: the projects the agent may act on, owner-only, with an HMAC whose key is the reserved
/// secret-store entry <c>rigging/registry-hmac</c>, made by the agent itself. What the HMAC protects, honestly:
/// corruption, half-written files and casual edits, not someone who can already read the agent's state folder. A file
/// whose HMAC doesn't check out is reported as damaged and nothing is written over it.
/// </summary>
internal sealed class ProjectRegistry(string stateDirectory, SecretStore store)
{
    public const string FileName = "projects.json";
    internal const string KeyName = SecretStore.ReservedPrefix + "registry-hmac";
    private const int Version = 1;
    private static readonly SecretUse Use = new("agent", "registry", "Project registry");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly Lock _gate = new();

    public string FilePath { get; } = Path.Combine(Path.GetFullPath(stateDirectory), FileName);

    private sealed record Envelope(int Version, string Body, string Hmac);

    /// <summary>The entries, or the problem that stops them being trusted.</summary>
    public (IReadOnlyList<RegistryEntry> Entries, string? Problem) Read()
    {
        lock (_gate)
        {
            return ReadLocked();
        }
    }

    public RegistryEntry? Find(string project) => Read().Entries.FirstOrDefault(e => e.Project == project);

    /// <summary>
    /// Changes the entries in one locked read and write. <paramref name="change"/> gets the entries now and gives
    /// the new list.
    /// </summary>
    /// <exception cref="AgentRefusal">The registry is damaged or the secret store can't be used.</exception>
    public void Change(Func<IReadOnlyList<RegistryEntry>, IReadOnlyList<RegistryEntry>> change)
    {
        lock (_gate)
        {
            var (entries, problem) = ReadLocked();
            if (problem is not null)
            {
                throw new AgentRefusal(problem);
            }

            var key = Key(create: true)!;
            var body = JsonSerializer.Serialize(change(entries), Json);
            var envelope = new Envelope(Version, body, Sign(key, body));
            KeyFiles.WriteOwnerOnly(FilePath, JsonSerializer.Serialize(envelope, Json));
        }
    }

    /// <summary>The HMAC of a compose file's bytes under the registry key, so the registry never holds them in plain.</summary>
    public string FileHash(byte[] content) => Convert.ToHexStringLower(HMACSHA256.HashData(Key(create: true)!, content));

    private (IReadOnlyList<RegistryEntry>, string?) ReadLocked()
    {
        if (!File.Exists(FilePath))
        {
            return ([], null);
        }

        const string damaged = "The agent's project registry was changed or damaged, so the agent won't act on it. Restore the state folder from a backup, or remove projects.json and adopt the projects again.";
        try
        {
            var envelope = JsonSerializer.Deserialize<Envelope>(File.ReadAllText(FilePath), Json);
            if (envelope is not { Version: Version, Body: not null, Hmac: not null })
            {
                return ([], damaged);
            }

            if (Key(create: false) is not { } key)
            {
                return ([], store.Info().State == SecretStoreStates.Open ? damaged
                    : "The agent's secret store is locked, so its project registry can't be checked. Unlock it with the recovery key.");
            }

            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Sign(key, envelope.Body)), Encoding.ASCII.GetBytes(envelope.Hmac)))
            {
                return ([], damaged);
            }

            return (JsonSerializer.Deserialize<List<RegistryEntry>>(envelope.Body, Json) ?? [], null);
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            return ([], damaged);
        }
    }

    private byte[]? Key(bool create)
    {
        if (store.Get(KeyName) is { } item)
        {
            return Convert.FromBase64String(item.Value);
        }

        if (!create)
        {
            return null;
        }

        var key = RandomNumberGenerator.GetBytes(32);
        store.ChangeReserved(new Dictionary<string, SecretPut?> { [KeyName] = new(SecretKinds.Other, Convert.ToBase64String(key), [Use]) });
        return key;
    }

    private static string Sign(byte[] key, string body) => Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(body)));
}
