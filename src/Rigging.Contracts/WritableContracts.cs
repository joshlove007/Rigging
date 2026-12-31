using System.Text.Json.Serialization;

namespace Rigging.Contracts;

/// <summary><c>inventory.writable</c> for one app: a compose project, or a standalone container by name.</summary>
public sealed record WritableArgs(string? Project = null, string? Container = null);

/// <summary>
/// What one container keeps in its writable layer (<c>docker diff</c>), which recreating or removing it loses. Volumes
/// and bind mounts aren't in it. Expected noise is left out of <see cref="Changed"/>: see docs/design.md §4.3.
/// </summary>
/// <param name="Changed">Files added or changed there that aren't noise.</param>
/// <param name="Sample">The first of them, sorted, at most <see cref="SampleSize"/>.</param>
/// <param name="Ignored">Entries left out as noise, deletions included.</param>
public sealed record WritableLayer(string Container, int Changed, IReadOnlyList<string> Sample, int Ignored)
{
    public const int SampleSize = 5;
}

/// <summary>The writable layers of an app's containers.</summary>
/// <param name="Problem">Why one or more of them couldn't be checked, so nothing is known about those.</param>
public sealed record WritableReport(IReadOnlyList<WritableLayer> Containers, string? Problem = null)
{
    /// <summary>The containers that keep something a recreate would lose.</summary>
    [JsonIgnore]
    public IReadOnlyList<WritableLayer> Kept => [.. Containers.Where(c => c.Changed > 0)];

    /// <summary>Such as "photos keeps 3 files in its writable layer, such as /config/app.db, /config/b, /srv/c".</summary>
    public string Describe() => string.Join("; ", Kept.Select(c =>
        $"{c.Container} keeps {(c.Changed == 1 ? "1 file" : $"{c.Changed} files")} in its writable layer, such as "
        + string.Join(", ", c.Sample)));
}
