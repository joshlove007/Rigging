namespace Rigging.Web.Api;

/// <summary>Rigging's release version (major.minor.patch), with no build or commit details.</summary>
internal static class RiggingVersion
{
    public static string Current { get; } = typeof(RiggingVersion).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
}
