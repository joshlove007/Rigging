using System.Text.RegularExpressions;

namespace Rigging.Contracts;

/// <summary>
/// The only Docker labels whose values Rigging reports (docs/design.md §6.1), each with its own check. Every other
/// label is reported by key only. <see cref="ContainerInfo"/> runs its values through <see cref="Filter"/> when it's
/// constructed, so a value that isn't allowed can't be serialized even if a caller passes the full label map.
/// </summary>
public static partial class LabelPolicy
{
    private static readonly Dictionary<string, Func<string, bool>> Checks = new(StringComparer.Ordinal)
    {
        ["com.docker.compose.project"] = v => ComposeName().IsMatch(v),
        ["com.docker.compose.service"] = v => ComposeService().IsMatch(v),
        ["com.docker.compose.config-hash"] = v => Sha256Hex().IsMatch(v),
        ["com.docker.compose.project.working_dir"] = IsSafePathList,
        ["com.docker.compose.project.config_files"] = IsSafePathList,
        ["org.opencontainers.image.title"] = IsSafeText,
        ["org.opencontainers.image.version"] = IsSafeText,
        ["io.rigging.managed"] = v => v == "true",
        ["io.rigging.app"] = v => RiggingAppId().IsMatch(v),
        ["io.rigging.plan"] = v => PlanHash().IsMatch(v),
    };

    public static IReadOnlyCollection<string> AllowedKeys => Checks.Keys;

    /// <summary>True when <paramref name="key"/> is allow-listed and <paramref name="value"/> passes its check.</summary>
    public static bool Allows(string key, string? value) =>
        value is not null && Checks.TryGetValue(key, out var check) && check(value);

    /// <summary>The allowed keys whose values pass their check; everything else is dropped.</summary>
    public static IReadOnlyDictionary<string, string> Filter(IReadOnlyDictionary<string, string>? labels)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (labels is null)
        {
            return result;
        }

        foreach (var (key, value) in labels)
        {
            if (Allows(key, value))
            {
                result[key] = value;
            }
        }

        return result;
    }

    // Absolute paths only (one, or a comma-separated list), printable, no URLs or user info.
    private static bool IsSafePathList(string value) =>
        value.Length <= 512 && IsPrintable(value) && !value.Contains("://", StringComparison.Ordinal)
        && !value.Contains('@', StringComparison.Ordinal)
        && value.Split(',').All(p => p.StartsWith('/') || WindowsPath().IsMatch(p));

    // Short human text: no URLs, no user info, and nothing that looks like a token (a long run without spaces).
    private static bool IsSafeText(string value) =>
        value.Length <= 128 && IsPrintable(value) && !value.Contains("://", StringComparison.Ordinal)
        && !value.Contains('@', StringComparison.Ordinal) && !LongRun().IsMatch(value);

    private static bool IsPrintable(string value) =>
        value.All(c => !char.IsControl(c) && char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format);

    [GeneratedRegex("^[a-z0-9][a-z0-9_.-]{0,127}\\z")]
    private static partial Regex ComposeName();

    // Compose lowercases project names but keeps service names as written.
    [GeneratedRegex("^[a-zA-Z0-9._-]{1,128}\\z")]
    private static partial Regex ComposeService();

    [GeneratedRegex("^[0-9a-f]{64}\\z")]
    private static partial Regex Sha256Hex();

    [GeneratedRegex("^[a-z0-9-]{1,64}\\z")]
    private static partial Regex RiggingAppId();

    [GeneratedRegex("^sha256:[0-9a-f]{64}\\z")]
    private static partial Regex PlanHash();

    [GeneratedRegex(@"^[A-Za-z]:\\")]
    private static partial Regex WindowsPath();

    [GeneratedRegex(@"[^\s]{32,}")]
    private static partial Regex LongRun();
}
