using System.Text.Json;
using Rigging.Contracts;

namespace Rigging.Agent.Inventory;

/// <summary>
/// <c>inventory.writable</c>: what an app's containers keep in their writable layers, which a recreate or remove
/// loses. Run before any of those. Noise that a fresh container makes again by itself is left out (docs/design.md §4.3):
/// deletions (the image brings the file back), the folders <see cref="NoisyFolders"/>, any <c>.cache</c> or
/// <c>__pycache__</c> folder, Docker's own <c>/etc</c> files, the user and group files that images such as
/// linuxserver's rewrite on every start for PUID and PGID (and their <c>-</c> backups), <c>.pid</c> and <c>.sock</c>
/// files, and the mount points of the container's volumes and bind mounts, which Docker adds when the image lacks them.
/// </summary>
internal static class WritableLayers
{
    internal static readonly string[] NoisyFolders =
        ["/tmp", "/var/tmp", "/run", "/var/run", "/var/lock", "/var/cache", "/var/log", "/dev", "/proc", "/sys"];

    private static readonly string[] NoisyFolderNames = [".cache", "__pycache__"];

    private static readonly string[] NoisyFiles =
    [
        "/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/etc/mtab",
        "/etc/passwd", "/etc/passwd-", "/etc/group", "/etc/group-", "/etc/shadow", "/etc/shadow-", "/etc/gshadow",
        "/etc/gshadow-",
    ];

    private static readonly string[] NoisySuffixes = [".pid", ".sock"];

    private const int MaxPath = 200;

    /// <summary>The containers of one app: a compose project's, or a standalone container by name.</summary>
    internal static List<ContainerInfo> Of(InventorySnapshot snapshot, string? project, string? container) =>
        [.. snapshot.Containers
            .Where(c => project is not null
                ? c.Compose?.Project == project
                : c.Compose is null && c.Name.TrimStart('/') == container)
            .OrderBy(c => c.Name, StringComparer.Ordinal)];

    public static async Task<WritableReport> ForAppAsync(IAgentOperations docker, WritableArgs args, CancellationToken ct)
    {
        var snapshot = await docker.InventoryListAsync(ct);
        return await CheckAsync(docker, Of(snapshot, args.Project, args.Container), ct);
    }

    public static async Task<WritableReport> CheckAsync(
        IAgentOperations docker, IReadOnlyList<ContainerInfo> containers, CancellationToken ct)
    {
        var layers = new List<WritableLayer>();
        var failed = new List<string>();
        foreach (var container in containers)
        {
            try
            {
                // Gone since it was listed: then there's nothing left to lose.
                if (await docker.WritableLayerAsync(container.Id, ct) is { } layer)
                {
                    layers.Add(layer);
                }
            }
            catch (Exception e) when (e is HttpRequestException or TimeoutException or InvalidDataException or JsonException)
            {
                failed.Add(ReadCommands.TerminalSafe(container.Name.TrimStart('/')));
            }
        }

        return new(layers, failed.Count == 0
            ? null
            : $"Docker couldn't say what {string.Join(", ", failed)} {(failed.Count == 1 ? "keeps" : "keep")} in the writable layer.");
    }

    /// <param name="changes">Docker's <c>/changes</c>: each path, and 0 changed, 1 added or 2 deleted.</param>
    /// <param name="mounts">Where the container's volumes and bind mounts are. What's in them isn't in the layer.</param>
    internal static WritableLayer Summarize(
        string container, IEnumerable<(string Path, int Kind)> changes, IEnumerable<string>? mounts = null)
    {
        var points = (mounts ?? []).Select(m => m.TrimEnd('/')).Where(m => m.Length > 0).ToHashSet(StringComparer.Ordinal);
        var all = changes.ToList();
        // A folder is listed as changed whenever anything under it is; the entries under it say what.
        var parents = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (path, _) in all)
        {
            for (var cut = path.LastIndexOf('/'); cut > 0; cut = path.LastIndexOf('/', cut - 1))
            {
                if (!parents.Add(path[..cut]))
                {
                    break;
                }
            }
        }

        var kept = new List<string>();
        var ignored = 0;
        foreach (var (path, kind) in all)
        {
            // An empty mount point Docker made counts as a parent's child, so folders made only for it are skipped too.
            if (parents.Contains(path) || points.Contains(path))
            {
                continue;
            }

            if (kind == 2 || IsNoise(path))
            {
                ignored++;
                continue;
            }

            kept.Add(path);
        }

        kept.Sort(StringComparer.Ordinal);
        return new(container, kept.Count, [.. kept.Take(WritableLayer.SampleSize).Select(Shown)], ignored);
    }

    internal static bool IsNoise(string path) =>
        NoisyFolders.Any(f => path == f || path.StartsWith(f + "/", StringComparison.Ordinal))
        || NoisyFiles.Contains(path, StringComparer.Ordinal)
        || NoisySuffixes.Any(s => path.EndsWith(s, StringComparison.Ordinal))
        || path.Split('/').Any(segment => NoisyFolderNames.Contains(segment, StringComparer.Ordinal));

    private static string Shown(string path)
    {
        var safe = ReadCommands.TerminalSafe(path);
        return safe.Length <= MaxPath ? safe : safe[..MaxPath] + "…";
    }
}
