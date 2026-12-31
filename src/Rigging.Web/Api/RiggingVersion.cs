namespace Rigging.Web.Api;

/// <summary>Rigging's release version (major.minor.patch), with no build or commit details.</summary>
internal static class RiggingVersion
{
    public static string Current { get; } = typeof(RiggingVersion).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    /// <summary>
    /// The OwnWaters library release (or commit) the image was built with, set by docker/Dockerfile; null in a build
    /// from source.
    /// </summary>
    public static string? Library { get; } = Environment.GetEnvironmentVariable("OWNWATERS_LIB_TAG") is { Length: > 0 } tag ? tag : null;
}
