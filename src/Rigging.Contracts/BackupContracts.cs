namespace Rigging.Contracts;

// App backups through the container manager (FEAT-007). Arcane makes and keeps the backups; Rigging reads what it
// recorded and asks it for new ones.

public enum DataKind { Volume, Folder }

/// <summary>One volume or host folder an app keeps data in, and what Arcane has of it.</summary>
/// <param name="Name">The Docker volume's name, or the folder's path on the host. Untrusted text.</param>
/// <param name="At">Where the container sees it.</param>
/// <param name="LastBackup">When the newest backup that succeeded and can still be read was made; null when Arcane has none.</param>
/// <param name="Remote">That backup has a copy off this host.</param>
/// <param name="LastFailure">When the newest backup of it that failed was made, only if it's newer than <paramref name="LastBackup"/>.</param>
/// <param name="Unchecked">Arcane couldn't be asked about it, so a missing <paramref name="LastBackup"/> says nothing.</param>
public sealed record DataBackup(
    DataKind Kind, string Name, string At, DateTimeOffset? LastBackup = null, bool Remote = false,
    DateTimeOffset? LastFailure = null, bool Running = false, bool Unchecked = false);

/// <summary>One app's data and its backups.</summary>
/// <param name="AppId"><c>compose:&lt;project&gt;</c> or <c>container:&lt;name&gt;</c>.</param>
/// <param name="ProjectBackup">When Arcane last backed up the app's project (its compose files and chosen volumes).</param>
/// <param name="CanBackUp">Arcane has something it can copy: a project, or a volume.</param>
/// <param name="Problem">Why some of it couldn't be checked.</param>
/// <param name="Incomplete">Not all of the app's data is known (a container couldn't be inspected).</param>
public sealed record AppBackups(
    string AppId, IReadOnlyList<DataBackup> Data, DateTimeOffset? ProjectBackup = null, bool CanBackUp = false,
    string? Problem = null, bool Incomplete = false);

/// <summary><c>arcane.backups</c>. <see cref="Problem"/> says why nothing could be checked.</summary>
public sealed record BackupCoverageReport(DateTimeOffset At, IReadOnlyList<AppBackups> Apps, string? Problem = null);

/// <summary><c>arcane.backup</c>: back one app up now, a compose project or a standalone container by name.</summary>
public sealed record BackupNowArgs(string? Project = null, string? Container = null);
