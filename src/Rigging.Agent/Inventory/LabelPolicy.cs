using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace Rigging.Agent.Inventory;

/// <summary>
/// The label allow list (docs/design.md §6.1). Only these keys' values are ever reported, and each value must pass its
/// own check or it's dropped. Every other label is reported by key only.
/// </summary>
internal static partial class LabelPolicy
{
    public const string ComposeProject = "com.docker.compose.project";
    public const string ComposeService = "com.docker.compose.service";
    public const string ComposeConfigHash = "com.docker.compose.config-hash";
    public const string ComposeWorkingDir = "com.docker.compose.project.working_dir";
    public const string ComposeConfigFiles = "com.docker.compose.project.config_files";
    public const string ImageTitle = "org.opencontainers.image.title";
    public const string ImageVersion = "org.opencontainers.image.version";
    public const string RiggingManaged = "io.rigging.managed";
    public const string RiggingApp = "io.rigging.app";
    public const string RiggingPlan = "io.rigging.plan";

    private const int MaxPathLength = 512;

    public static bool IsAllowed(string key) => key is ComposeProject or ComposeService or ComposeConfigHash
        or ComposeWorkingDir or ComposeConfigFiles or ImageTitle or ImageVersion or RiggingManaged or RiggingApp
        or RiggingPlan;

    /// <summary>Whether <paramref name="value"/> may be reported for <paramref name="key"/>.</summary>
    public static bool Passes(string key, string value) => key switch
    {
        ComposeProject or ComposeService => ComposeName().IsMatch(value),
        ComposeConfigHash => Sha256Hex().IsMatch(value),
        ComposeWorkingDir => IsAbsolutePath(value),
        ComposeConfigFiles => value.Length <= 8 * MaxPathLength && value.Split(',').All(IsAbsolutePath),
        ImageTitle or ImageVersion => IsPlainText(value),
        RiggingManaged => value == "true",
        RiggingApp => RiggingAppName().IsMatch(value),
        RiggingPlan => PlanHash().IsMatch(value),
        _ => false,
    };

    /// <summary>Text with no control, format (bidi, zero-width), private-use or unassigned characters.</summary>
    public static bool IsPrintable(string value)
    {
        var rest = value.AsSpan();
        while (!rest.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(rest, out var rune, out var used) != OperationStatus.Done)
                return false; // a lone surrogate
            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or UnicodeCategory.PrivateUse
                or UnicodeCategory.OtherNotAssigned)
                return false;
            rest = rest[used..];
        }

        return true;
    }

    // Absolute (Linux, or Windows on Docker Desktop), short, printable, and nothing URL- or credential-shaped.
    private static bool IsAbsolutePath(string value) =>
        value.Length is > 0 and <= MaxPathLength
        && (value[0] == '/' || WindowsAbsolutePath().IsMatch(value))
        && !LooksLikeUrlOrCredential(value)
        && IsPrintable(value);

    // Short display text: no URLs, no "user@…", and no long unbroken runs, which are what tokens and keys look like.
    private static bool IsPlainText(string value) =>
        value.Length is > 0 and <= 128
        && !LooksLikeUrlOrCredential(value)
        && IsPrintable(value)
        && LongestWord(value) < 32;

    private static int LongestWord(string value)
    {
        int longest = 0, current = 0;
        foreach (var c in value)
        {
            current = char.IsWhiteSpace(c) ? 0 : current + 1;
            longest = Math.Max(longest, current);
        }

        return longest;
    }

    private static bool LooksLikeUrlOrCredential(string value) =>
        value.Contains("://", StringComparison.Ordinal) || value.Contains('@', StringComparison.Ordinal);

    [GeneratedRegex(@"^[a-z0-9][a-z0-9_.-]{0,127}\z")]
    private static partial Regex ComposeName();

    [GeneratedRegex(@"^[0-9a-f]{64}\z")]
    private static partial Regex Sha256Hex();

    [GeneratedRegex(@"^[a-z0-9-]{1,64}\z")]
    private static partial Regex RiggingAppName();

    [GeneratedRegex(@"^sha256:[0-9a-f]{64}\z")]
    private static partial Regex PlanHash();

    [GeneratedRegex(@"^[A-Za-z]:[\\/]")]
    private static partial Regex WindowsAbsolutePath();
}
