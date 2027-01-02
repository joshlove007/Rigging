using System.Globalization;
using System.Text;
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
        ["com.docker.compose.depends_on"] = IsDependsOn,
        ["com.docker.compose.oneoff"] = v => v is "True" or "False" or "true" or "false",
        ["com.docker.compose.project.working_dir"] = IsSafePathList,
        ["com.docker.compose.project.config_files"] = IsSafePathList,
        ["org.opencontainers.image.title"] = IsSafeText,
        ["org.opencontainers.image.version"] = IsSafeText,
        ["io.rigging.managed"] = v => v == "true",
        ["io.rigging.app"] = v => RiggingAppId().IsMatch(v),
        ["io.rigging.plan"] = v => PlanHash().IsMatch(v),
        // The compose files of a container Rigging recreated: Compose itself only records "-" for those.
        ["io.rigging.files"] = IsSafePathList,
        // Everything such a container depends on: Compose's label lists only what was recreated along with it.
        ["io.rigging.depends_on"] = IsDependsOn,
        // The tag a container Rigging pinned to a digest still follows.
        ["io.rigging.follows"] = v => ImageName().IsMatch(v),
    };

    public static IReadOnlyCollection<string> AllowedKeys => Checks.Keys;

    /// <summary>True when <paramref name="key"/> is allow-listed and <paramref name="value"/> passes its check.</summary>
    public static bool Allows(string key, string? value) =>
        value is not null && Checks.TryGetValue(key, out var check) && check(value) && !LooksLikeCredential(value);

    /// <summary>
    /// True for the restart policies Docker has, in the form the agent reports them (<c>on-failure:N</c> carries its
    /// retry count), and <c>unknown</c>.
    /// </summary>
    public static bool IsRestartPolicy(string? value) =>
        value is not null && RestartPolicy().Match(value) is { Success: true } match
        && (!match.Groups["count"].Success
            || int.TryParse(match.Groups["count"].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out _));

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
        value.Length <= 8192 && IsPrintable(value) && !value.Contains("://", StringComparison.Ordinal)
        && !value.Contains('@', StringComparison.Ordinal) && !LooksLikeCredential(value)
        && value.Split(',').All(p => p.Length <= 512 && (p.StartsWith('/') || WindowsPath().IsMatch(p))
            && p.Split('/', '\\').All(segment => segment.Length < 32));

    // Short human text: no URLs, no user info, and nothing that looks like a token (a long run without spaces).
    private static bool IsSafeText(string value) =>
        value.Length <= 128 && IsPrintable(value) && !value.Contains("://", StringComparison.Ordinal)
        && !value.Contains('@', StringComparison.Ordinal) && !LongRun().IsMatch(value) && !LooksLikeCredential(value);

    /// <summary>
    /// Compose's record of a service's dependencies: empty, or comma-separated <c>service:condition</c> entries with an
    /// optional <c>:true</c>/<c>:false</c> (restart), the condition one of Compose's three.
    /// </summary>
    public static bool IsDependsOn(string value) =>
        value.Length <= 4096 && (value.Length == 0 || value.Split(',').All(entry => DependsOnEntry().IsMatch(entry)));

    /// <summary>
    /// The services a <c>com.docker.compose.depends_on</c> value waits on to complete successfully: the one-shot steps
    /// (an init or migration) its container must see finish before it starts. Empty for an invalid value.
    /// </summary>
    public static IReadOnlyList<string> CompletedDependencies(string? dependsOn) =>
        dependsOn is null || !IsDependsOn(dependsOn) || dependsOn.Length == 0
            ? []
            : [.. dependsOn.Split(',').Select(e => e.Split(':')).Where(p => p[1] == "service_completed_successfully").Select(p => p[0])];

    /// <summary>Well-known credential shapes (GitHub, GitLab, Slack, OpenAI-style, AWS, Google, JWTs), at any length.</summary>
    public static bool LooksLikeCredential(string value) => CredentialShape().IsMatch(value);

    // No control, format (bidi, zero-width), line or paragraph separator, private-use or lone surrogate characters, so a
    // value can't fake a line break or hide text in a log or terminal.
    private static bool IsPrintable(string value)
    {
        if (value.Length == 0)
        {
            return false;
        }

        for (var i = 0; i < value.Length; i += Rune.GetRuneAt(value, i).Utf16SequenceLength)
        {
            // A lone surrogate isn't a rune at all.
            if (!Rune.TryGetRuneAt(value, i, out var rune)
                || Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format
                    or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator or UnicodeCategory.PrivateUse
                    or UnicodeCategory.OtherNotAssigned)
            {
                return false;
            }
        }

        return true;
    }

    [GeneratedRegex("^[a-z0-9][a-z0-9_.-]{0,127}\\z")]
    private static partial Regex ComposeName();

    // A repository with or without a registry and a tag: no digest, and so no user info.
    // As long as the agent's registry check reads one.
    [GeneratedRegex("^[a-zA-Z0-9][a-zA-Z0-9._/:-]{0,511}\\z")]
    private static partial Regex ImageName();

    // Compose lowercases project names but keeps service names as written.
    [GeneratedRegex("^[a-zA-Z0-9._-]{1,128}\\z")]
    private static partial Regex ComposeService();

    [GeneratedRegex("^[a-zA-Z0-9._-]{1,128}:(service_started|service_healthy|service_completed_successfully)(:(true|false))?\\z")]
    private static partial Regex DependsOnEntry();

    [GeneratedRegex("^[0-9a-f]{64}\\z")]
    private static partial Regex Sha256Hex();

    // Short words joined by hyphens (home-assistant, paperless-ngx): long runs look like tokens, so they fail.
    [GeneratedRegex("^[a-z0-9]{1,20}(-[a-z0-9]{1,20}){0,3}\\z")]
    private static partial Regex RiggingAppId();

    [GeneratedRegex("^sha256:[0-9a-f]{64}\\z")]
    private static partial Regex PlanHash();

    // The retry count is any positive int: up to ten digits here, and IsRestartPolicy checks it fits.
    [GeneratedRegex("^(no|always|unless-stopped|on-failure(:(?<count>[1-9][0-9]{0,9}))?|unknown)\\z")]
    private static partial Regex RestartPolicy();

    [GeneratedRegex(@"^[A-Za-z]:\\")]
    private static partial Regex WindowsPath();

    // Each prefix must start a token (not follow a letter or digit) and be followed by a body of realistic length, so
    // words like "disk-1" or "task-runner" pass. AWS, Google and JWT prefixes are case-sensitive, as the real ones are.
    [GeneratedRegex(@"(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|gl(dt|rt|cbt|ptt)-[A-Za-z0-9_-]{16,}|xox[abposr]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|[sr]k_live_[A-Za-z0-9]{16,}|(AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}|npm_[A-Za-z0-9]{30,}|hf_[A-Za-z0-9]{30,}|-----BEGIN)")]
    private static partial Regex CredentialShape();

    [GeneratedRegex(@"[^\s]{32,}")]
    private static partial Regex LongRun();
}
