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

    public string LockPath => Path.Combine(Directory, "pair.lock");

    /// <summary>The hash of the last one-command pairing code Rigging answered.</summary>
    public string CodePath => Path.Combine(Directory, "pair-code");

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

            if (CheckEntries() is { } untrusted)
            {
                return untrusted + "\nThe code wasn't sent, so it's still valid.";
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
    /// the owner's bits as they are, so no other local user can unlink or replace the key files. Each must first be a
    /// real folder (not a link) owned by this agent, so a folder that isn't the agent's is never changed. Null when
    /// that's done (or nothing needed doing), otherwise what's wrong and how to fix it.
    /// </summary>
    public string? Tighten()
    {
        if (OperatingSystem.IsWindows())
        {
            return null;
        }

        foreach (var folder in new[] { Directory, Path.GetDirectoryName(PairingJournalPath)! })
        {
            if (Untrusted(folder, folder: true, checkMode: false) is { } reason)
            {
                return Refusal(folder, reason);
            }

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
    /// <returns>
    /// Old copies that couldn't be removed once the new files were in place. The replacement still counts as done.
    /// </returns>
    public static IReadOnlyList<string> ReplaceAll(
        IReadOnlyList<(string Path, string? Content)> files, CancellationToken ct, Action<string>? deleteBackup = null)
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

        var leftovers = new List<string>();
        foreach (var (_, backup) in backups)
        {
            try
            {
                (deleteBackup ?? File.Delete)(backup);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                leftovers.Add(backup);
            }
        }

        return leftovers;
    }

    /// <summary>
    /// Takes the state folder's pairing lock (<c>pair.lock</c>, held open with no sharing; a <c>flock</c> on Linux).
    /// Dispose the stream to release it. Null with a message when another process holds it.
    /// </summary>
    public (FileStream? Lock, string? Problem) TryLock()
    {
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        try
        {
            return (new FileStream(LockPath, options), null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, $"""
                Couldn't lock {LockPath}: {ex.Message}
                Another rigging-agent pair is probably running for {Directory}. Wait for it to finish, then try again. The code wasn't sent, so it's still valid.
                """);
        }
    }

    public static string PairingJson(PairingInfo pairing) => JsonSerializer.Serialize(pairing, RiggingJson.Options);

    public SigningKey LoadSigningKey() => SigningKey.FromPem(File.ReadAllText(SigningKeyPath));

    /// <summary>
    /// Appends a line to the pairing journal, which is only ever added to. On Linux it re-checks the journal entries
    /// and opens the file without following a link.
    /// </summary>
    public void AppendJournal(string line)
    {
        var path = PairingJournalPath;
        System.IO.Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var text = new System.Text.UTF8Encoding(false).GetBytes(line.ReplaceLineEndings(" ") + "\n");
        if (OperatingSystem.IsLinux())
        {
            if ((Untrusted(Path.GetDirectoryName(path)!, folder: true) ?? Untrusted(path, folder: false)) is { } reason)
            {
                throw new IOException($"{path} can't be trusted: it's {reason}.");
            }

            using var stream = UnixFiles.AppendNoFollow(path);
            stream.Write(text);
            return;
        }

        var options = new FileStreamOptions { Mode = FileMode.Append, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using var file = new FileStream(path, options);
        file.Write(text);
    }

    /// <summary>
    /// After <see cref="Tighten"/>, checks the state folder itself and the entries the agent trusts (<c>pairing.json</c>,
    /// its keys, <c>journal/</c> and the pairing journal), since any of them could have been planted while the folder
    /// was open, and whoever owns the folder controls what's in it. Each that exists
    /// must be a regular file or folder (not a link), owned by this user, and not writable by group or others. Null
    /// when they are, otherwise what's wrong and how to fix it.
    /// </summary>
    public string? CheckEntries()
    {
        if (OperatingSystem.IsWindows())
        {
            return null;
        }

        var journal = Path.GetDirectoryName(PairingJournalPath)!;
        var settings = Path.Combine(Directory, Settings.AgentSettings.Folder);
        // Plans written by older agents still say which DNS records are Rigging's.
        var plans = Path.Combine(Directory, "plans");
        var secrets = Path.Combine(Directory, Secrets.SecretStore.Folder);
        var backup = Path.Combine(Directory, Settings.SecretMigration.BackupFolder);
        List<(string Path, bool Folder)> entries =
        [
            (Directory, true), (PairingPath, false), (SigningKeyPath, false), (SealingKeyPath, false), (journal, true),
            (PairingJournalPath, false), (LockPath, false), (CodePath, false), (settings, true), (plans, true), (secrets, true), (backup, true),
            (Path.Combine(Directory, Secrets.SecretStore.KeyFileName), false),
            (Path.Combine(Directory, Stacks.ProjectRegistry.FileName), false),
            (Path.Combine(journal, Stacks.StackJournal.FileName), false),
            (Path.Combine(Directory, Edge.EdgeOperations.Folder), true),
        ];

        // Settings, secrets and record ownership are read from these, only once their folder is known not to be a link.
        foreach (var folder in new[] { settings, plans, secrets, backup })
        {
            if (Untrusted(folder, folder: true) is null && System.IO.Directory.Exists(folder))
            {
                entries.AddRange(System.IO.Directory.EnumerateFileSystemEntries(folder).Select(p => (p, false)));
            }
        }

        foreach (var (path, folder) in entries)
        {
            if (Untrusted(path, folder) is { } reason)
            {
                return Refusal(path, reason);
            }
        }

        return null;
    }

    private string Refusal(string path, string reason)
    {
        var uid = CurrentUid();
        return $"""
            {path} can't be trusted: it's {reason}. If it isn't this agent's, someone else controls the agent's keys.
            Check it, then on the host give the folder you mount at {Directory} to this agent and close it to others:

                sudo chown -R {uid} <host folder> && sudo chmod -R go-w <host folder>

            or remove it and pair again.
            """;
    }

    /// <summary>
    /// Why an existing entry can't be trusted, or null when it can (or doesn't exist). Without
    /// <paramref name="checkMode"/>, only its type and owner count.
    /// </summary>
    private static string? Untrusted(string path, bool folder, bool checkMode = true)
    {
        FileSystemInfo info = folder ? new DirectoryInfo(path) : new FileInfo(path);
        if (info.LinkTarget is not null)
        {
            return "a symbolic link";
        }

        if (!OperatingSystem.IsLinux())
        {
            // Other Unix systems: no owner check, but type and permissions still count.
            var present = folder ? System.IO.Directory.Exists(path) : File.Exists(path);
            return checkMode && present && !OperatingSystem.IsWindows()
                && (File.GetUnixFileMode(path) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0
                    ? "writable by group or others"
                    : null;
        }

        var entry = UnixFiles.Lstat(path);
        var euid = UnixFiles.EffectiveUid();
        return entry.Kind switch
        {
            UnixFiles.Kind.Missing => null,
            UnixFiles.Kind.Link => "a symbolic link",
            UnixFiles.Kind.File when folder => "a file where a folder belongs",
            UnixFiles.Kind.Directory when !folder => "a folder where a file belongs",
            UnixFiles.Kind.Other => "not a regular file or folder",
            _ when entry.Uid != euid => $"owned by uid {entry.Uid}, not this agent (uid {euid})",
            _ when checkMode && (entry.Mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0 => "writable by group or others",
            _ => null,
        };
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
