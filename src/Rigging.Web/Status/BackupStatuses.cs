using Rigging.Contracts;
using Rigging.Web.Components.Parts;

namespace Rigging.Web.Status;

/// <summary>A host's backups, as its agent last read them from Arcane.</summary>
public sealed record HostBackups(DateTimeOffset CheckedAt, IReadOnlyList<AppBackups> Apps, string? Problem = null);

/// <summary>
/// One app's backup status from what Arcane recorded (FEAT-007). Pure. Anything that couldn't be checked is unknown,
/// never "no backup", and an app is only as backed up as its least recently copied volume or folder.
/// </summary>
public static class BackupStatuses
{
    public static BackupStatus Of(HostBackups? host, string appId, DateTimeOffset now)
    {
        if (host?.Apps.FirstOrDefault(a => a.AppId == appId) is not { } app)
        {
            return Unknown(host?.Problem);
        }

        var data = app.Data;
        if ((app.Incomplete && data.All(d => d.LastBackup is not null)) || data.Any(d => d.LastBackup is null && d.Unchecked))
        {
            return Unknown(app.Problem);
        }

        if (data.Count == 0)
        {
            return new(BackupState.NothingToBackUp, "No volumes or folders to back up"
                + (app.ProjectBackup is { } files ? $"; its project files were backed up {Format.Ago(files, now)}" : ""));
        }

        var missing = data.Where(d => d.LastBackup is null).ToList();
        var failed = data.Where(d => d.LastFailure is not null).ToList();
        var failure = failed.Count == 0 ? "" : $"; the last backup of {Names(failed)} failed";
        if (missing.Count == data.Count)
        {
            return new(BackupState.None, $"No Arcane backup of {Names(missing)}{failure}", Failed: failed.Count > 0);
        }

        var covered = data.Where(d => d.LastBackup is not null).ToList();
        var oldest = covered.Min(d => d.LastBackup!.Value);
        var where = covered.All(d => d.Remote) ? "with a copy off this host" : "on this host only";
        return missing.Count > 0
            ? new(BackupState.Partly, $"No Arcane backup of {Names(missing)}; the rest was backed up {Format.Ago(oldest, now)}{failure}",
                oldest, failed.Count > 0)
            : new(BackupState.BackedUp, $"Backed up {Format.Ago(oldest, now)}, {where}{failure}", oldest, failed.Count > 0);
    }

    /// <summary>A volume or folder as people read it. Untrusted text: show it as text only.</summary>
    public static string Name(DataBackup data)
    {
        ArgumentNullException.ThrowIfNull(data);
        // An anonymous volume's name is 64 hex digits, which says nothing: its place in the container does.
        return data.Kind == DataKind.Volume && data.Name.Length == 64 && data.Name.All(char.IsAsciiHexDigit)
            ? $"the unnamed volume at {data.At}"
            : data.Name;
    }

    private static string Names(List<DataBackup> data) =>
        string.Join(", ", data.Take(3).Select(Name)) + (data.Count > 3 ? $" and {data.Count - 3} more" : "");

    private static BackupStatus Unknown(string? problem) =>
        new(BackupState.Unknown, problem is null ? "Backups: unknown" : $"Backups: unknown. {problem}");
}
