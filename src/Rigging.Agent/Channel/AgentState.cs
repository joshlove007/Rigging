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

    /// <summary>
    /// Checks the folder can be used before anything irreversible happens: it exists (or can be created), this user
    /// can create and delete a file in it, and it can hold <c>journal/</c>. Null when it can, otherwise what to do.
    /// </summary>
    public string? CheckWritable()
    {
        try
        {
            Create();
            if (Tighten() is { } problem)
            {
                return problem + "\nThe code wasn't sent, so it's still valid.";
            }

            Probe(Directory);
            var journal = Path.GetDirectoryName(PairingJournalPath)!;
            System.IO.Directory.CreateDirectory(journal);
            if (Tighten() is { } journalProblem)
            {
                return journalProblem + "\nThe code wasn't sent, so it's still valid.";
            }

            Probe(journal);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            var uid = CurrentUid();
            return $"""
                The state folder {Directory} isn't writable by this agent (uid {uid}). The code wasn't sent, so it's still valid.
                On the host, create the folder you mount at {Directory} with this owner, then run pair again:

                    sudo install -d -o {uid} -m 700 <host folder>

                For example: sudo install -d -o {uid} -m 700 /var/lib/rigging-agent
                """;
        }
    }

    /// <summary>
    /// On Unix, takes group and other permissions off the state folder and <c>journal/</c> (when they exist), keeping
    /// the owner's bits as they are, so no other local user can unlink or replace the key files. Null when that's done
    /// (or nothing needed doing), otherwise what's wrong and how to fix it.
    /// </summary>
    public string? Tighten()
    {
        if (OperatingSystem.IsWindows())
        {
            return null;
        }

        foreach (var folder in new[] { Directory, Path.GetDirectoryName(PairingJournalPath)! })
        {
            if (!System.IO.Directory.Exists(folder))
            {
                continue;
            }

            var mode = File.GetUnixFileMode(folder);
            var ownerOnly = mode & (UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            if (mode == ownerOnly)
            {
                continue;
            }

            try
            {
                File.SetUnixFileMode(folder, ownerOnly);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                var uid = CurrentUid();
                var octal = Convert.ToString((int)mode, 8);
                return $"""
                    The folder {folder} is open to other users (mode {octal}), and this agent (uid {uid}) can't restrict it because it doesn't own it.
                    Another user could replace the agent's keys. On the host, give the folder you mount at {Directory} to this user and close it:

                        sudo chown -R {uid} <host folder> && sudo chmod 700 <host folder>
                    """;
            }
        }

        return null;
    }

    /// <summary>
    /// Replaces the files together: each is written to a temp file first, and if any step fails the files already
    /// replaced are put back, so a failed save leaves the folder as it was. A null content removes that file.
    /// Cancelling works until the files start being swapped in; after that the swap finishes.
    /// </summary>
    public static void ReplaceAll(IReadOnlyList<(string Path, string? Content)> files, CancellationToken ct)
    {
        var staged = new List<(string Path, string? Temp)>();
        var backups = new List<(string Path, string Backup)>();
        var placed = new List<string>();
        try
        {
            foreach (var (path, content) in files)
            {
                ct.ThrowIfCancellationRequested();
                staged.Add((path, content is null ? null : KeyFiles.WriteTemp(path, content)));
            }

            ct.ThrowIfCancellationRequested();
            foreach (var (path, temp) in staged)
            {
                if (File.Exists(path))
                {
                    var backup = Path.Combine(Path.GetDirectoryName(path)!, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.old");
                    File.Move(path, backup);
                    backups.Add((path, backup));
                }

                if (temp is not null)
                {
                    File.Move(temp, path);
                    placed.Add(path);
                }
            }
        }
        catch
        {
            placed.ForEach(File.Delete);
            backups.ForEach(b => File.Move(b.Backup, b.Path, overwrite: true));
            staged.Where(s => s.Temp is not null).ToList().ForEach(s => File.Delete(s.Temp!));
            throw;
        }

        backups.ForEach(b => File.Delete(b.Backup));
    }

    public static string PairingJson(PairingInfo pairing) => JsonSerializer.Serialize(pairing, RiggingJson.Options);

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

    /// <summary>The effective uid from /proc/self/status (what file access is checked against), else the user name.</summary>
    internal static string CurrentUid()
    {
        try
        {
            foreach (var line in File.ReadLines("/proc/self/status"))
            {
                if (line.StartsWith("Uid:", StringComparison.Ordinal)
                    && line[4..].Split(['\t', ' '], StringSplitOptions.RemoveEmptyEntries) is { Length: > 1 } ids)
                {
                    return ids[1];
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return Environment.UserName;
    }

    private static void Probe(string folder)
    {
        var probe = Path.Combine(folder, $".probe-{Guid.NewGuid():N}");
        using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write))
        {
        }

        File.Delete(probe);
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
