using System.Text.RegularExpressions;

namespace Rigging.Agent.Inventory;

/// <summary>Finds an image's content digest (<c>sha256:…</c>) from its reference or Docker's <c>RepoDigests</c>.</summary>
internal static partial class ImageDigests
{
    /// <summary>The digest pinned in a reference like <c>nginx@sha256:…</c>, or null.</summary>
    public static string? FromReference(string reference)
    {
        var at = reference.LastIndexOf('@');
        return at >= 0 && Digest().IsMatch(reference[(at + 1)..]) ? reference[(at + 1)..] : null;
    }

    /// <summary>
    /// The digest from <c>RepoDigests</c> (<c>repo@sha256:…</c>) for the reference's repository, or the only one there
    /// is. Null when there's none, or several and none matches (a local build, or an image pushed under several names).
    /// </summary>
    public static string? FromRepoDigests(string reference, IReadOnlyList<string>? repoDigests)
    {
        var candidates = (repoDigests ?? [])
            .Select(d => (Repository: d.Split('@')[0], Digest: d.Split('@') is [_, var digest] ? digest : ""))
            .Where(d => Digest().IsMatch(d.Digest))
            .ToList();
        if (candidates.Count == 1)
            return candidates[0].Digest;

        var repository = Repository(reference);
        var matches = candidates.Where(c => Repository(c.Repository) == repository).Select(c => c.Digest).Distinct().ToList();
        return matches.Count == 1 ? matches[0] : null;
    }

    // "lscr.io/linuxserver/sonarr:latest" -> "lscr.io/linuxserver/sonarr"; "nginx" and "docker.io/nginx" ->
    // "docker.io/library/nginx", which is how Docker Hub names its official images.
    internal static string Repository(string reference)
    {
        var name = reference.Split('@')[0];
        var lastSlash = name.LastIndexOf('/');
        var colon = name.LastIndexOf(':');
        if (colon > lastSlash)
            name = name[..colon];

        var firstSlash = name.IndexOf('/', StringComparison.Ordinal);
        var hasRegistry = firstSlash > 0 && (name[..firstSlash].Contains('.', StringComparison.Ordinal)
            || name[..firstSlash].Contains(':', StringComparison.Ordinal) || name[..firstSlash] == "localhost");
        if (!hasRegistry)
            name = $"docker.io/{name}";
        else if (name[..firstSlash] is "index.docker.io" or "registry-1.docker.io")
            name = $"docker.io{name[firstSlash..]}";

        const string hub = "docker.io/";
        var hubPath = name.StartsWith(hub, StringComparison.Ordinal) ? name[hub.Length..] : null;
        return hubPath is not null && !hubPath.Contains('/', StringComparison.Ordinal) ? $"{hub}library/{hubPath}" : name;
    }

    [GeneratedRegex(@"^sha256:[0-9a-f]{64}\z")]
    private static partial Regex Digest();
}
