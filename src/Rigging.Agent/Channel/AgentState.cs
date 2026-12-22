using System.Text.Json;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Channel;

/// <summary>What <c>pair</c> saves: the pinned control-plane key and this host's id.</summary>
internal sealed record PairingInfo(string HostId, string ControlPlaneKey, string Url, string Fingerprint, DateTimeOffset PairedAt);

/// <summary>
/// The agent's state folder (docs/design.md §3): <c>--state</c>, else <c>RIGGING_STATE</c>, else <c>/state</c>. Keys
/// and <c>pairing.json</c> are owner-only files.
/// </summary>
internal sealed class AgentState(string directory)
{
    public string Directory { get; } = Path.GetFullPath(directory);

    public string SigningKeyPath => Path.Combine(Directory, "agent.key");

    public string SealingKeyPath => Path.Combine(Directory, "agent-sealing.key");

    public string PairingPath => Path.Combine(Directory, "pairing.json");

    public string PairingJournalPath => Path.Combine(Directory, "journal", "pairing.log");

    public static AgentState Resolve(string? argument) =>
        new(argument ?? (Environment.GetEnvironmentVariable("RIGGING_STATE") is { Length: > 0 } env ? env : "/state"));

    public PairingInfo? ReadPairing()
    {
        if (!File.Exists(PairingPath))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<PairingInfo>(File.ReadAllText(PairingPath), RiggingJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public void WritePairing(PairingInfo pairing) =>
        KeyFiles.WriteOwnerOnly(PairingPath, JsonSerializer.Serialize(pairing, RiggingJson.Options));

    public SigningKey LoadSigningKey() => SigningKey.FromPem(File.ReadAllText(SigningKeyPath));

    /// <summary>Appends a line to the pairing journal, which is only ever added to.</summary>
    public void AppendJournal(string line)
    {
        var path = PairingJournalPath;
        System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var options = new FileStreamOptions { Mode = FileMode.Append, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using var writer = new StreamWriter(path, new System.Text.UTF8Encoding(false), options);
        writer.Write(line.ReplaceLineEndings(" ") + "\n");
    }

    /// <summary>Creates the folder, owner-only on Unix.</summary>
    public void Create()
    {
        if (OperatingSystem.IsWindows())
        {
            System.IO.Directory.CreateDirectory(Directory);
        }
        else
        {
            System.IO.Directory.CreateDirectory(Directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
    }
}
