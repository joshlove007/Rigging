using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// Hides secret-looking values in compose and <c>.env</c> text before it leaves the host: values of keys that sound like
/// secrets, passwords in URLs, flags such as <c>--requirepass x</c>, private keys, tokens and long random strings. It
/// errs towards hiding; it can't know every secret.
/// </summary>
internal static partial class SecretMask
{
    private const string Hidden = SettingValue.Masked;

    public static string Apply(string text)
    {
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        int? blockIndent = null;
        var inPem = false;
        var secretFlag = false;
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            var indent = line.Length - line.TrimStart().Length;
            if (inPem)
            {
                inPem = !line.Contains("-----END", StringComparison.Ordinal);
                lines[i] = inPem ? new string(' ', indent) + Hidden : line;
                continue;
            }

            // The rest of a secret value written over several lines.
            if (blockIndent is { } start)
            {
                if (line.Trim().Length == 0)
                {
                    continue;
                }

                if (indent > start)
                {
                    lines[i] = new string(' ', indent) + Hidden;
                    continue;
                }

                blockIndent = null;
            }

            if (line.Contains("-----BEGIN", StringComparison.Ordinal) && line.Contains("KEY", StringComparison.Ordinal))
            {
                inPem = !line.Contains("-----END", StringComparison.Ordinal);
                lines[i] = new string(' ', indent) + Hidden;
                continue;
            }

            // A command written one argument per line: the line after a secret flag is its value.
            if (secretFlag && ListItem().Match(line) is { Success: true } item)
            {
                lines[i] = item.Groups["lead"].Value + Hidden;
                secretFlag = false;
                continue;
            }

            secretFlag = LoneSecretFlag().IsMatch(line);
            if (Assignment().Match(line) is { Success: true } match && IsSecretName(match.Groups["key"].Value))
            {
                var value = match.Groups["value"].Value.Trim();
                if (value is "|" or ">" or "|-" or ">-" or "|+" or ">+" or "")
                {
                    // "secrets:" and the like start a list of names; only plain continuation lines are hidden.
                    if (value.Length > 0 || (i + 1 < lines.Length && IsContinuation(lines[i + 1], indent)))
                    {
                        blockIndent = indent;
                    }

                    continue;
                }

                if (!IsHarmless(match.Groups["key"].Value, value))
                {
                    lines[i] = match.Groups["lead"].Value + Hidden;
                    continue;
                }
            }

            line = InlineAssignment().Replace(line, m =>
                IsSecretName(m.Groups["key"].Value) && !IsHarmless(m.Groups["key"].Value, m.Groups["value"].Value)
                    ? m.Groups["lead"].Value + Hidden : m.Value);
            line = FlagValue().Replace(line, m => IsHarmless("", m.Groups["value"].Value) ? m.Value : m.Groups["lead"].Value + Hidden);
            line = UrlPassword().Replace(line, m => m.Groups["lead"].Value + Hidden + "@");
            line = Jwt().Replace(line, Hidden);
            lines[i] = LongToken().Replace(line, m => LooksRandom(m.Value) ? Hidden : m.Value);
        }

        return string.Join('\n', lines);
    }

    private static bool IsContinuation(string next, int indent)
    {
        var trimmed = next.TrimStart();
        return trimmed.Length > 0 && next.Length - trimmed.Length > indent && !trimmed.StartsWith('-')
            && !YamlKey().IsMatch(trimmed);
    }

    private static bool IsSecretName(string name) => SecretName().IsMatch(name);

    // References to other variables, paths to secret files and switches aren't secrets themselves.
    private static bool IsHarmless(string name, string value)
    {
        var v = value.Trim().Trim('"', '\'');
        return v.Length == 0 || v is "true" or "false" or "null" or "~"
            || Reference().IsMatch(v)
            || (name.EndsWith("_FILE", StringComparison.OrdinalIgnoreCase) && v.StartsWith('/'))
            || v.StartsWith("/run/secrets/", StringComparison.Ordinal);
    }

    private static bool LooksRandom(string value) =>
        value.Any(char.IsAsciiDigit) && value.Any(char.IsAsciiLetterUpper) && value.Any(char.IsAsciiLetterLower)
        || (value.Length >= 40 && value.All(char.IsAsciiHexDigit));

    [GeneratedRegex(@"pass|pwd|secret|token|key|credential|auth|salt|cookie|session|dsn|connection_?str|webhook|licen[cs]e|seed|mnemonic", RegexOptions.IgnoreCase)]
    private static partial Regex SecretName();

    // KEY=value or key: value, in a .env file or a YAML mapping or list.
    [GeneratedRegex(@"^(?<lead>\s*#?\s*(?:-\s*)?(?:export\s+)?[""']?(?<key>[A-Za-z0-9_.\-]+)[""']?\s*[:=]\s*)(?<value>.*)$")]
    private static partial Regex Assignment();

    [GeneratedRegex(@"(?<lead>(?<key>[A-Za-z0-9_.\-]+)[=:]\s*)(?<value>\$\{[^}]*\}|[^\s""',;&\]\}]+)")]
    private static partial Regex InlineAssignment();

    [GeneratedRegex(@"(?<lead>--?[A-Za-z0-9_\-]*(?:pass|secret|token|key|auth)[A-Za-z0-9_\-]*[""']?(?:\s*,\s*|\s+)[""']?)(?<value>[^\s""',\]\-][^\s""',\]]*)", RegexOptions.IgnoreCase)]
    private static partial Regex FlagValue();

    [GeneratedRegex(@"^\s*-\s*[""']?--?[A-Za-z0-9_\-]*(?:pass|secret|token|key|auth)[A-Za-z0-9_\-]*[""']?\s*$", RegexOptions.IgnoreCase)]
    private static partial Regex LoneSecretFlag();

    [GeneratedRegex(@"^(?<lead>\s*-\s*)\S")]
    private static partial Regex ListItem();

    [GeneratedRegex(@"^[A-Za-z0-9_.\-""']+\s*:(\s|$)")]
    private static partial Regex YamlKey();

    [GeneratedRegex(@"(?<lead>[A-Za-z][A-Za-z0-9+.\-]*://[^\s/:@""']*:?)(?<=:)[^\s/@""']+@")]
    private static partial Regex UrlPassword();

    [GeneratedRegex(@"^\$(\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$")]
    private static partial Regex Reference();

    [GeneratedRegex(@"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")]
    private static partial Regex Jwt();

    // Not after "sha256:", which is an image digest.
    [GeneratedRegex(@"(?<!sha256:)(?<![A-Za-z0-9+_\-])[A-Za-z0-9+_\-]{32,}(?![A-Za-z0-9+_\-])")]
    private static partial Regex LongToken();
}
