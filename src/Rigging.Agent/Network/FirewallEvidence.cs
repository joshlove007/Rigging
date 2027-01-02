using System.Globalization;
using Rigging.Agent.Channel;

namespace Rigging.Agent.Network;

/// <summary>
/// The host's own report of its firewall: a root task writes it into a folder the agent mounts read-only
/// (docs/design-isolation.md §4.3). It guards against mistakes, such as a rule never applied or lost at a restart, not
/// against someone who can already write to Docker, who could forge it.
/// </summary>
/// <param name="folder">Where the folder is mounted in the agent.</param>
/// <param name="bootId">The host's boot id now.</param>
/// <param name="rootOnly">Whether only root can have written this path.</param>
internal sealed class FirewallEvidence(string folder, Func<string?> bootId, Func<string, bool, bool> rootOnly)
{
    public const string FileName = "firewall.txt";
    private const int MaxBytes = 256 * 1024;

    public static FirewallEvidence Live { get; } = new("/host-evidence", ReadBootId, OnlyRootWrites);

    public string Folder => folder;

    /// <param name="Problem">Why it can't be used, as a state and a sentence; null when it was read.</param>
    internal sealed record Reading(
        Contracts.FirewallState? Problem, string? Why, string? BootId, DateTimeOffset At, IReadOnlyList<string> Rules, string? CurrentBootId)
    {
        public static Reading Failed(Contracts.FirewallState state, string why) => new(state, why, null, default, [], null);
    }

    public Reading Read()
    {
        try
        {
            if (!Directory.Exists(folder))
            {
                return Reading.Failed(Contracts.FirewallState.NotMounted,
                    "The agent has nowhere to read the host's report from, so Rigging can't tell whether the rule is in place.");
            }

            var file = new FileInfo(Path.Combine(folder, FileName));
            if (!file.Exists)
            {
                return Reading.Failed(Contracts.FirewallState.Missing, "The host hasn't reported yet.");
            }

            if (!rootOnly(folder, true) || !rootOnly(file.FullName, false))
            {
                return Reading.Failed(Contracts.FirewallState.Unreadable,
                    "The report or its folder can be written by someone other than root, so Rigging doesn't trust it.");
            }

            using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[MaxBytes + 1];
            var length = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            var lines = System.Text.Encoding.UTF8.GetString(buffer, 0, Math.Min(length, MaxBytes))
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (length > MaxBytes || lines is not ["rigging-firewall 1", var boot, var time, ..]
                || !boot.StartsWith("boot ", StringComparison.Ordinal) || !time.StartsWith("time ", StringComparison.Ordinal)
                || !long.TryParse(time.AsSpan(5), NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
                || seconds > 253402300799)
            {
                return Reading.Failed(Contracts.FirewallState.Unreadable, "The host's report isn't in the form Rigging's script writes.");
            }

            return new Reading(null, null, boot[5..], DateTimeOffset.FromUnixTimeSeconds(seconds), lines[3..], bootId());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return Reading.Failed(Contracts.FirewallState.Unreadable, "The agent couldn't read the host's report.");
        }
    }

    // The boot id isn't namespaced: a container sees the host's.
    private static string? ReadBootId()
    {
        try
        {
            return File.ReadAllText("/proc/sys/kernel/random/boot_id").Trim();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static bool OnlyRootWrites(string path, bool directory)
    {
        if (!OperatingSystem.IsLinux())
        {
            return false;
        }

        var entry = UnixFiles.Lstat(path);
        return entry.Kind == (directory ? UnixFiles.Kind.Directory : UnixFiles.Kind.File) && entry.Uid == 0
            && (entry.Mode & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) == 0;
    }
}
