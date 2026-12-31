using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Backups;

/// <summary>A backup Rigging wouldn't start or finish, with why, in words for the page and the audit log.</summary>
internal sealed class BackupRefusedException(string reason) : IOException(reason);

/// <summary>How much space is free where the backups go. A service so a test can say the disk is nearly full.</summary>
internal class BackupDisk
{
    /// <summary>Free bytes on the volume holding <paramref name="folder"/>, or null when that can't be told.</summary>
    public virtual long? FreeBytes(string folder)
    {
        try
        {
            return new DriveInfo(Path.GetPathRoot(Path.GetFullPath(folder))!).AvailableFreeSpace;
        }
        catch (Exception exception) when (exception is IOException or ArgumentException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}

/// <summary>One backup as the page lists it: its name, size and when it was made (UTC), never its path.</summary>
internal sealed record BackupFile(string Name, long Size, DateTimeOffset Created);

/// <summary>
/// Copies of Rigging's own database in <c>&lt;DataPath&gt;/backups</c> (ported from HomePort's <c>DatabaseBackups</c>),
/// made with SQLite's online backup, so a copy is consistent while Rigging keeps running. A backup holds exactly what
/// the database holds and nothing more: password hashes, settings and the secrets stored in it, which stay encrypted
/// with the Data Protection keys in <c>&lt;DataPath&gt;/keys</c>. The keys aren't copied, and nor is anything an agent
/// keeps on its host (its secret store and state). Only names matching <see cref="IsBackupName"/> are listed or deleted.
/// </summary>
internal static partial class DatabaseBackups
{
    public const string FolderName = "backups";

    public static string DatabasePath(RiggingDb db) =>
        Path.GetFullPath(new SqliteConnectionStringBuilder(db.Database.GetConnectionString()).DataSource);

    public static string Folder(string databasePath) => Path.Combine(Path.GetDirectoryName(databasePath)!, FolderName);

    /// <summary><c>rigging-20261231064000.db</c>, or with <c>-2</c> to <c>-99</c> for more than one in a second.</summary>
    public static bool IsBackupName(string? name) => name is not null && BackupName().IsMatch(name);

    /// <summary>When a backup was made, from its name (UTC).</summary>
    public static DateTimeOffset? Stamp(string name) =>
        name.Length >= 22 && DateTimeOffset.TryParseExact(name.AsSpan(8, 14), "yyyyMMddHHmmss", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time) ? time : null;

    private static int Number(string name) =>
        name.LastIndexOf('-') is var dash and > 8 && int.TryParse(name.AsSpan(dash + 1, name.Length - dash - 4), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : 1;

    /// <summary>Newest first, by the time in the name and then its number, so the order never depends on file times.</summary>
    public static List<BackupFile> List(string folder)
    {
        var directory = new DirectoryInfo(folder);
        if (!directory.Exists || directory.LinkTarget is not null)
        {
            return [];
        }

        return
        [
            .. directory.EnumerateFiles("rigging-*.db")
                .Where(file => IsBackupName(file.Name) && file.LinkTarget is null)
                .Select(file => new BackupFile(file.Name, file.Length, Stamp(file.Name) ?? file.LastWriteTimeUtc))
                .OrderByDescending(file => file.Created)
                .ThenByDescending(file => Number(file.Name)),
        ];
    }

    /// <summary>
    /// Backs the database at <paramref name="source"/> up now, into the backups folder beside it (private to Rigging's
    /// user). The copy is written under a temporary name that's never listed and then given its own, never overwriting
    /// a backup, so an unfinished or failed one never shows.
    /// </summary>
    public static async Task<BackupFile> CreateAsync(string source, TimeProvider time, BackupDisk disk, CancellationToken ct)
    {
        // A link here could send the database's copy (password hashes, encrypted secrets) somewhere Rigging doesn't own.
        if (new DirectoryInfo(Folder(source)).LinkTarget is not null)
        {
            throw new BackupRefusedException("the backups folder is a link to somewhere else; make it a plain folder");
        }

        var folder = DataSetup.OwnerOnlyDirectory(Folder(source)).FullName;

        // Room for the copy (the database and what its write-ahead log still holds) and a margin, so a backup never
        // fills the volume Rigging's own database lives on.
        var needed = Size(source) + Size(source + "-wal") + MinimumFree;
        if (disk.FreeBytes(folder) is { } free && free < needed)
        {
            throw new BackupRefusedException($"only {Mb(free)} MB is free and a backup needs about {Mb(needed)} MB");
        }

        var temporary = Path.Combine(folder, $".partial-{Guid.NewGuid():N}.db");
        try
        {
            await BackUpAsync(source, temporary, time, ct);
            Check(temporary);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            var stamp = time.GetUtcNow().UtcDateTime.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture);
            for (var n = 1; n < 100; n++)
            {
                var name = n == 1 ? $"rigging-{stamp}.db" : $"rigging-{stamp}-{n.ToString(CultureInfo.InvariantCulture)}.db";
                var path = Path.Combine(folder, name);
                try
                {
                    File.Move(temporary, path, overwrite: false);
                }
                catch (IOException) when (File.Exists(path))
                {
                    continue;
                }

                return new BackupFile(name, new FileInfo(path).Length, Stamp(name)!.Value);
            }

            throw new IOException("Too many backups in one second.");
        }
        finally
        {
            foreach (var leftover in new[] { temporary, temporary + "-wal", temporary + "-shm", temporary + "-journal" })
            {
                TryDelete(leftover);
            }
        }
    }

    /// <summary>Kept free on the backups' volume beyond the copy itself.</summary>
    public const long MinimumFree = 64L * 1024 * 1024;

    private static long Size(string path) => File.Exists(path) ? new FileInfo(path).Length : 0;

    private static long Mb(long bytes) => (bytes + 1024 * 1024 - 1) / (1024 * 1024);

    // The copy must open on its own and pass SQLite's integrity check before it gets a backup's name.
    private static void Check(string path)
    {
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA integrity_check;";
        if (command.ExecuteScalar() as string != "ok")
        {
            throw new BackupRefusedException("the copy didn't pass SQLite's integrity check");
        }
    }

    // An online backup gives up at once while another connection holds a lock, so it tries a few more times.
    private static async Task BackUpAsync(string source, string target, TimeProvider time, CancellationToken ct)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await Task.Run(() =>
                {
                    using var from = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = source, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
                    using var to = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = target, Pooling = false }.ToString());
                    from.Open();
                    to.Open();
                    from.BackupDatabase(to);

                    // The copy takes the database's WAL mode with it. Switched to a rollback journal it's one
                    // self-contained file, with no -wal or -shm beside it now or when it's opened to restore.
                    using var journal = to.CreateCommand();
                    journal.CommandText = "PRAGMA journal_mode=DELETE;";
                    journal.ExecuteNonQuery();
                }, ct);
                return;
            }
            catch (SqliteException exception) when (exception.SqliteErrorCode is 5 or 6 && attempt < 5)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(100 * attempt), time, ct);
            }
        }
    }

    /// <summary>
    /// Deletes all but the newest <paramref name="keep"/> backups, and partial copies a crash left. Called only after
    /// <paramref name="made"/> was made and checked, which it never deletes, even when a clock set back makes it sort
    /// older than the rest, so retention can't leave Rigging without a good backup. Returns how many went.
    /// </summary>
    public static int Prune(string folder, int keep, string made)
    {
        var deleted = 0;
        if (!Directory.Exists(folder) || new DirectoryInfo(folder).LinkTarget is not null)
        {
            return 0;
        }

        foreach (var partial in Directory.EnumerateFiles(folder, ".partial-*"))
        {
            TryDelete(partial);
        }

        var others = List(folder).Where(f => f.Name != made).ToList();
        if (others.Count == List(folder).Count)
        {
            // The new one isn't there: delete nothing.
            return 0;
        }

        foreach (var old in others.Skip(Math.Max(1, keep) - 1))
        {
            if (TryDelete(Path.Combine(folder, old.Name)))
            {
                deleted++;
            }
        }

        return deleted;
    }

    private static bool TryDelete(string path)
    {
        try
        {
            File.Delete(path);
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            // Tried again after the next backup.
            return false;
        }
    }

    [GeneratedRegex(@"^rigging-[0-9]{14}(-[0-9]{1,2})?\.db\z", RegexOptions.CultureInvariant)]
    private static partial Regex BackupName();
}
