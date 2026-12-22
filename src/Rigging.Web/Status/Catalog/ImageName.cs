namespace Rigging.Web.Status.Catalog;

/// <summary>
/// An image repository without tag or digest, split into registry and path. Docker Hub's spellings
/// (<c>docker.io</c>, <c>index.docker.io</c>, no registry at all, <c>library/</c>) all become registry <c>docker.io</c>
/// and the short path, so <c>nginx</c> and <c>docker.io/library/nginx:1.27</c> are the same repository.
/// </summary>
public sealed record ImageName(string Registry, string Path, bool HasExplicitRegistry)
{
    private const string DockerHub = "docker.io";

    public string FullName => $"{Registry}/{Path}";

    /// <summary>Parses an image reference or a catalog pattern; null when it's empty or malformed.</summary>
    public static ImageName? TryParse(string? reference)
    {
        if (string.IsNullOrWhiteSpace(reference))
        {
            return null;
        }

        var name = reference.Trim().ToLowerInvariant();
        var at = name.IndexOf('@', StringComparison.Ordinal);
        if (at >= 0)
        {
            name = name[..at];
        }

        var colon = name.LastIndexOf(':');
        if (colon > name.LastIndexOf('/'))
        {
            name = name[..colon];
        }

        var parts = name.Split('/');
        if (parts.Any(p => p.Length == 0 || p.Any(char.IsWhiteSpace)))
        {
            return null;
        }

        var explicitRegistry = parts.Length > 1 && LooksLikeRegistry(parts[0]);
        var registry = explicitRegistry ? parts[0] : DockerHub;
        if (registry is "index.docker.io" or "registry-1.docker.io")
        {
            registry = DockerHub;
        }

        var path = string.Join('/', explicitRegistry ? parts[1..] : parts);
        if (registry == DockerHub && path.StartsWith("library/", StringComparison.Ordinal) && path.Count(c => c == '/') == 1)
        {
            path = path["library/".Length..];
        }

        return path.Length == 0 ? null : new ImageName(registry, path, explicitRegistry);
    }

    /// <summary>
    /// Whether this name, used as a catalog pattern, matches <paramref name="image"/>. A pattern with a registry must
    /// match registry and path; one without matches the path on any registry.
    /// </summary>
    public bool Matches(ImageName image)
    {
        ArgumentNullException.ThrowIfNull(image);
        return HasExplicitRegistry
            ? string.Equals(FullName, image.FullName, StringComparison.Ordinal)
            : string.Equals(Path, image.Path, StringComparison.Ordinal);
    }

    private static bool LooksLikeRegistry(string part) =>
        part.Contains('.', StringComparison.Ordinal) || part.Contains(':', StringComparison.Ordinal) || part == "localhost";
}
