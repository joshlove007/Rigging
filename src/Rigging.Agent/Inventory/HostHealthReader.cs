using System.Globalization;
using Rigging.Agent.Docker;
using Rigging.Contracts;

namespace Rigging.Agent.Inventory;

/// <summary>
/// Reads <see cref="HostHealth"/> from what the agent already has: its own container's mounts and <c>/proc</c>
/// (a container sees the host's memory there), and the Docker answers it already asks for. No new mount, no new
/// Docker endpoint, nothing written.
/// </summary>
internal sealed class HostHealthReader(Func<string, string?> readFile, Func<string, (long Free, long Total)?> space)
{
    // Kernel and runtime filesystems, and Docker's per-container files, aren't places anyone keeps data.
    private static readonly string[] SystemPrefixes = ["/proc", "/sys", "/dev", "/run", "/etc/"];

    private static readonly HashSet<string> SystemTypes = new(StringComparer.Ordinal)
    {
        "proc", "sysfs", "devpts", "mqueue", "cgroup", "cgroup2", "tmpfs", "devtmpfs", "securityfs", "debugfs",
        "tracefs", "pstore", "bpf", "configfs", "fusectl", "hugetlbfs", "autofs", "binfmt_misc", "nsfs",
    };

    public static HostHealthReader Live { get; } = new(ReadText, Space);

    /// <param name="hostPaths">Where each of the agent's mounts comes from on the host, by container path.</param>
    public HostHealth Read(DockerSystemInfo? info, IReadOnlyDictionary<string, string> hostPaths)
    {
        var (total, available) = Memory(readFile("/proc/meminfo"));
        return new HostHealth(
            Disks(readFile("/proc/self/mountinfo"), hostPaths, info?.DockerRootDir),
            total ?? info?.MemTotal,
            available,
            NullIfBlank(info?.DockerRootDir),
            DateTimeOffset.TryParse(info?.SystemTime, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) ? at : null);
    }

    /// <summary><c>MemTotal</c> and <c>MemAvailable</c> from <c>/proc/meminfo</c>, in bytes.</summary>
    internal static (long? Total, long? Available) Memory(string? meminfo)
    {
        long? total = null, available = null;
        foreach (var line in (meminfo ?? "").Split('\n'))
        {
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !long.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var kb))
                continue;
            var bytes = parts.Length > 2 && parts[2] == "kB" ? kb * 1024 : kb;
            if (parts[0] == "MemTotal:")
                total = bytes;
            else if (parts[0] == "MemAvailable:")
                available = bytes;
        }

        return (total, available);
    }

    /// <summary>
    /// The container's root (Docker's data folder) and every folder mounted into it, one per filesystem, from
    /// <c>/proc/self/mountinfo</c>. Without it (not Linux), only the root.
    /// </summary>
    internal IReadOnlyList<DiskSpace> Disks(string? mountinfo, IReadOnlyDictionary<string, string> hostPaths, string? dockerRoot)
    {
        var mounts = new List<(string Path, string Device)> { ("/", "root") };
        foreach (var line in (mountinfo ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            // id parent major:minor root mountpoint options [optional fields] - type source superoptions
            var fields = line.Split(' ');
            var dash = Array.IndexOf(fields, "-");
            if (fields.Length < 5 || dash < 0 || dash + 1 >= fields.Length)
                continue;
            var path = Unescape(fields[4]);
            if (path == "/" || SystemTypes.Contains(fields[dash + 1])
                || SystemPrefixes.Any(p => path == p.TrimEnd('/') || path.StartsWith(p.EndsWith('/') ? p : p + "/", StringComparison.Ordinal))
                || path.EndsWith(".sock", StringComparison.Ordinal))
                continue;
            mounts.Add((path, fields[2]));
        }

        var disks = new List<DiskSpace>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (path, device) in mounts)
        {
            // The same filesystem mounted twice is one disk; the root is counted first.
            if (space(path) is not { Total: > 0 } size || (device != "root" && !seen.Add(device)))
                continue;
            var root = path == "/";
            disks.Add(new DiskSpace(path, root ? NullIfBlank(dockerRoot) : hostPaths.GetValueOrDefault(path), size.Free, size.Total, root));
        }

        return disks;
    }

    // mountinfo writes spaces, tabs, newlines and backslashes in paths as octal escapes.
    private static string Unescape(string path) =>
        path.Replace("\\040", " ", StringComparison.Ordinal).Replace("\\011", "\t", StringComparison.Ordinal)
            .Replace("\\012", "\n", StringComparison.Ordinal).Replace("\\134", "\\", StringComparison.Ordinal);

    private static string? ReadText(string path)
    {
        try
        {
            return File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static (long Free, long Total)? Space(string path)
    {
        try
        {
            var drive = new DriveInfo(path);
            return (drive.AvailableFreeSpace, drive.TotalSize);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    private static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;
}
