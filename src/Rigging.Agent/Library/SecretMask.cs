using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// Hides secret-looking values in compose and <c>.env</c> text before it leaves the host. A line that mentions anything
/// secret-sounding loses its whole value (and what continues below it), a command with a credential flag is hidden
/// whole, and URL credentials, private keys, tokens and long random strings go wherever they are. It errs towards
/// hiding, and still can't know every secret.
/// </summary>
internal static partial class SecretMask
{
    private const string Hidden = SettingValue.Masked;
    private const int MaxLine = 2000;

    // Their values name things (images, hosts, other services), even when the name sounds secret.
    private static readonly HashSet<string> Names = new(StringComparer.Ordinal)
    {
        "image", "container_name", "hostname", "restart", "platform", "name", "networks", "depends_on", "volumes", "ports",
        "secrets", "extends", "env_file",
    };

    /// <summary>Whether a name or a value mentions something secret, or a flag that takes a password.</summary>
    internal static bool Mentions(string text) =>
        SecretName().IsMatch(text) || CredentialFlag().IsMatch(text) || text.Contains("-----BEGIN", StringComparison.Ordinal);

    /// <summary>Whether the text holds something shaped like a secret: a password in an address, a token, a long random string.</summary>
    internal static bool HasSecretShape(string text) =>
        text.Contains("-----BEGIN", StringComparison.Ordinal) || Scrub(text) != text;

    public static string Apply(string text)
    {
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        // Past an oversized line nothing can be followed reliably (an open quote, say), so the rest is hidden.
        var oversized = Array.FindIndex(lines, l => l.Length > MaxLine);
        var limit = oversized < 0 ? lines.Length : oversized;
        (int Indent, bool Lists)? below = null;
        (int Indent, bool Lists)? names = null;
        char? quote = null;
        var pem = false;
        for (var i = 0; i < limit; i++)
        {
            var line = lines[i];
            var trimmed = line.Trim();
            var indent = Indent(line);
            if (pem)
            {
                pem = !line.Contains("-----END", StringComparison.Ordinal);
                lines[i] = Hide(line);
                continue;
            }

            if (quote is { } open)
            {
                // Only an unescaped quote closes it.
                quote = line.Replace("\\" + open, "", StringComparison.Ordinal).Count(c => c == open) % 2 == 1 ? null : open;
                lines[i] = Hide(line);
                continue;
            }

            if (below is { } block)
            {
                if (trimmed.Length == 0)
                {
                    continue;
                }

                if (Continues(line, block.Indent, block.Lists))
                {
                    lines[i] = Hide(line);
                    continue;
                }

                below = null;
            }

            if (names is { } list)
            {
                if (trimmed.Length == 0 || Continues(line, list.Indent, list.Lists))
                {
                    lines[i] = line.Contains('=', StringComparison.Ordinal) && IsSuspicious(line) ? Hide(line) : Scrub(line);
                    continue;
                }

                names = null;
            }

            if (line.Contains("-----BEGIN", StringComparison.Ordinal))
            {
                pem = !line.Contains("-----END", StringComparison.Ordinal);
                lines[i] = Hide(line);
                continue;
            }

            if (Command().Match(line) is { Success: true } command)
            {
                i = MaskCommand(lines, i, command) - 1;
                continue;
            }

            // A [ or { left open: the lines up to its close are one value.
            if (!trimmed.StartsWith('#') && Brackets(line) > 0)
            {
                i = MaskFlow(lines, i) - 1;
                continue;
            }

            if (!IsSuspicious(line))
            {
                lines[i] = Scrub(line);
                continue;
            }

            if (Assignment().Match(line) is { Success: true } match)
            {
                var key = match.Groups["key"].Value;
                var value = match.Groups["value"].Value.Trim();
                // A list under one of these names things. A mapping doesn't (a service called "secrets", or the
                // top-level definitions with their content), so its lines are judged like any others.
                if (Names.Contains(key) && (value.Length > 0 ? !(key == "secrets" && indent == 0) : ListFollows(lines, i)))
                {
                    lines[i] = Scrub(line);
                    if (value.Length == 0)
                    {
                        names = (indent, !trimmed.StartsWith('-'));
                    }
                }
                else if (value.Length == 0 || BlockHeader().IsMatch(value))
                {
                    // Top-level "secrets:" hides all it defines; a service that happens to be called that doesn't.
                    if (SecretName().IsMatch(key) && (key != "secrets" || indent == 0))
                    {
                        below = (indent, !trimmed.StartsWith('-'));
                    }
                }
                else if (!IsHarmless(key, value))
                {
                    lines[i] = match.Groups["lead"].Value + Hidden;
                    quote = Unclosed(value);
                    below = (indent, false);
                }

                continue;
            }

            if (Mapping().IsMatch(trimmed))
            {
                lines[i] = Scrub(line);
                continue;
            }

            lines[i] = line[..indent] + (trimmed.StartsWith("- ", StringComparison.Ordinal) ? "- " : "") + Hidden;
            quote = line.Count(c => c == '"') % 2 == 1 ? '"' : null;
            below = (indent, false);
        }

        for (var i = limit; i < lines.Length; i++)
        {
            lines[i] = Hide(lines[i]);
        }

        return string.Join('\n', lines);
    }

    private static bool IsSuspicious(string line) =>
        line.Length > MaxLine || SecretName().IsMatch(line) || CredentialFlag().IsMatch(line)
        || line.Contains("-----BEGIN", StringComparison.Ordinal);

    private static bool ListFollows(string[] lines, int at)
    {
        var next = lines.Skip(at + 1).Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0 && !l.StartsWith('#'));
        return next is not null && next.StartsWith('-');
    }

    // A flow collection written over several lines: hidden whole if any of it looks secret.
    private static int MaskFlow(string[] lines, int start)
    {
        var depth = Brackets(lines[start]);
        var end = start + 1;
        while (end < lines.Length && depth > 0)
        {
            depth += Brackets(lines[end]);
            end++;
        }

        var secret = lines[start..end].Any(IsSuspicious);
        for (var i = start; i < end; i++)
        {
            lines[i] = secret ? Hide(lines[i]) : Scrub(lines[i]);
        }

        return end;
    }

    // A command, entrypoint or healthcheck test with everything under it: hidden whole if any of it looks secret.
    private static int MaskCommand(string[] lines, int start, Match command)
    {
        var indent = Indent(lines[start]);
        var lists = !lines[start].TrimStart().StartsWith('-');
        var brackets = Brackets(command.Groups["value"].Value);
        var end = start + 1;
        while (end < lines.Length
            && (brackets > 0 || lines[end].Trim().Length == 0 || Continues(lines[end], indent, lists)))
        {
            brackets += Brackets(lines[end]);
            end++;
        }

        var secret = lines[start..end].Any(IsSuspicious);
        if (!secret)
        {
            for (var i = start; i < end; i++)
            {
                lines[i] = Scrub(lines[i]);
            }

            return end;
        }

        lines[start] = command.Groups["lead"].Value + Hidden;
        for (var i = start + 1; i < end; i++)
        {
            if (lines[i].Trim().Length > 0)
            {
                lines[i] = Hide(lines[i]);
            }
        }

        return end;
    }

    private static int Indent(string line) => line.Length - line.TrimStart().Length;

    private static int Brackets(string text) =>
        text.Count(c => c is '[' or '{') - text.Count(c => c is ']' or '}');

    // Deeper lines, list items at the key's own depth, and comments (at any depth, they end nothing) belong to it.
    private static bool Continues(string line, int indent, bool lists) =>
        Indent(line) > indent || line.TrimStart().StartsWith('#')
        || (lists && Indent(line) == indent && line.TrimStart().StartsWith("- ", StringComparison.Ordinal));

    private static string Hide(string line) => line[..Indent(line)] + Hidden;

    private static string Scrub(string line)
    {
        line = UrlUser().Replace(line, Hidden + "@");
        line = Jwt().Replace(line, Hidden);
        return LongToken().Replace(line, m => LooksRandom(m.Value) ? Hidden : m.Value);
    }

    private static char? Unclosed(string value) =>
        value[0] is '"' or '\'' && value.Replace("\\" + value[0], "", StringComparison.Ordinal).Count(c => c == value[0]) % 2 == 1
            ? value[0]
            : null;

    // Switches, references to other variables and paths to secret files aren't secrets themselves.
    private static bool IsHarmless(string name, string value)
    {
        // Single quotes make a $ literal.
        var literal = value.StartsWith('\'');
        var v = value.Trim('"', '\'');
        return v.Length == 0 || v is "true" or "false" or "null" or "~"
            || (!literal && Reference().IsMatch(v))
            || (name.EndsWith("_FILE", StringComparison.OrdinalIgnoreCase) && v.StartsWith('/') && !v.Contains(' ', StringComparison.Ordinal))
            || (v.StartsWith("/run/secrets/", StringComparison.Ordinal) && !v.Contains(' ', StringComparison.Ordinal));
    }

    private static bool LooksRandom(string value) =>
        value.Any(char.IsAsciiDigit) && value.Any(char.IsAsciiLetterUpper) && value.Any(char.IsAsciiLetterLower)
        || (value.Length >= 40 && value.All(char.IsAsciiHexDigit));

    [GeneratedRegex(@"pass|pwd|psw|(?<![a-z])(pw|pin)(?![a-z])|secret|token|key|cred|auth|salt|cookie|session|dsn|connection_?str|webhook|licen[cs]e|seed|mnemonic", RegexOptions.IgnoreCase)]
    private static partial Regex SecretName();

    // KEY=value or key: value, in a .env file or a YAML mapping or list.
    [GeneratedRegex(@"^(?<lead>\s{0,200}#?\s{0,20}(?:-\s{1,20})?(?:export\s{1,20})?[""']?(?<key>[A-Za-z0-9_.\-]{1,200})[""']?\s{0,20}[:=]\s{0,20})(?<value>.*)$")]
    private static partial Regex Assignment();

    [GeneratedRegex(@"^(?<lead>\s{0,200}(?:-\s{1,20})?[""']?(?:command|entrypoint|test)[""']?\s{0,20}:\s{0,20})(?<value>.*)$")]
    private static partial Regex Command();

    // A list item that maps a port or a folder.
    [GeneratedRegex(@"^-\s{1,20}[""']?[./~0-9$][^\s:]*:[^\s]*$")]
    private static partial Regex Mapping();

    // -p, -a, -u and --user take passwords in redis-cli, mysql, curl and the like.
    [GeneratedRegex(@"(?:^|[\s""'\[,])(?:-[pau](?:[\s""'=,]|[^\s""',\]\-])|--(?:proxy-)?user(?:[\s""'=,]|$))")]
    private static partial Regex CredentialFlag();

    [GeneratedRegex(@"^(?:[&!]\S{0,100}\s{1,20})*(?:[|>][0-9+\-]{0,4}|[&!]\S{0,100})?\s{0,20}(?:#.*)?$")]
    private static partial Regex BlockHeader();

    // Up to the last @ of the word: a password may hold quotes, slashes or another @.
    [GeneratedRegex(@"(?<=://)\S{0,2000}@")]
    private static partial Regex UrlUser();

    [GeneratedRegex(@"^""?\$(\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)""?$")]
    private static partial Regex Reference();

    [GeneratedRegex(@"eyJ[A-Za-z0-9_\-]{10,500}\.[A-Za-z0-9_\-]{1,1000}\.[A-Za-z0-9_\-]{1,500}")]
    private static partial Regex Jwt();

    // Not after "sha256:", which is an image digest.
    [GeneratedRegex(@"(?<!sha256:)(?<![A-Za-z0-9+_\-])[A-Za-z0-9+_\-]{32,}(?![A-Za-z0-9+_\-])")]
    private static partial Regex LongToken();
}
