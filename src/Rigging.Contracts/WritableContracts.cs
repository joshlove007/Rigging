using System.Globalization;

namespace Rigging.Contracts;

/// <summary><c>inventory.writable</c> for one app: a compose project, or a standalone container by name.</summary>
public sealed record WritableArgs(string? Project = null, string? Container = null);

/// <summary>
/// What one container keeps in its writable layer, which recreating or removing it loses (volumes and bind mounts
/// aren't in it). Expected noise is left out of <see cref="Changed"/>: see docs/design.md §4.3.
/// </summary>
/// <param name="SizeRw">Bytes in the writable layer as Docker counts them, noise included; null when it didn't say.</param>
/// <param name="Changed">Files added or changed there that aren't noise.</param>
/// <param name="Sample">The first of them, sorted, at most <see cref="SampleSize"/>.</param>
/// <param name="Ignored">Entries left out as noise, deletions included.</param>
public sealed record WritableLayer(string Container, long? SizeRw, int Changed, IReadOnlyList<string> Sample, int Ignored)
{
    public const int SampleSize = 5;
}

/// <summary>The writable layers of an app's containers.</summary>
/// <param name="Problem">Why one or more of them couldn't be checked, so nothing is known about those.</param>
public sealed record WritableReport(IReadOnlyList<WritableLayer> Containers, string? Problem = null)
{
    /// <summary>The containers that keep something a recreate would lose.</summary>
    public IReadOnlyList<WritableLayer> Kept => [.. Containers.Where(c => c.Changed > 0)];

    /// <summary>Such as "photos keeps 3 files in its writable layer (12.4 MB), such as /config/app.db".</summary>
    public string Describe() => string.Join("; ", Kept.Select(c =>
    {
        var files = c.Changed == 1 ? "1 file" : $"{c.Changed} files";
        var size = c.SizeRw is { } bytes ? $" ({Size(bytes)})" : "";
        return $"{c.Container} keeps {files} in its writable layer{size}, such as {string.Join(", ", c.Sample)}";
    }));

    private static string Size(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} bytes",
        < 1024 * 1024 => string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:0.#} KB"),
        < 1024L * 1024 * 1024 => string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024):0.#} MB"),
        _ => string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024 * 1024):0.#} GB"),
    };
}
