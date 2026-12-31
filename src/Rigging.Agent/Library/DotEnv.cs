using System.Text;
using System.Text.RegularExpressions;

namespace Rigging.Agent.Library;

/// <summary>
/// Reads an admin's <c>.env</c> and writes the one Arcane gets. Only forms every Compose reads the same way are taken;
/// anything it could read differently is refused. Problems name the line or the variable, never a value.
/// </summary>
internal static partial class DotEnv
{
    public static IReadOnlyDictionary<string, string> Parse(string text, List<string> problems)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            if (Line().Match(line) is not { Success: true } match)
            {
                problems.Add($".env line {i + 1} isn't NAME=value.");
                continue;
            }

            var name = match.Groups["name"].Value;
            if (Value(match.Groups["value"].Value.TrimStart()) is not { } value)
            {
                problems.Add($".env: {name} is written in a way Compose could read differently. Put its value in single quotes, on one line.");
            }
            else if (!Writable(value))
            {
                problems.Add($".env: {name} has a line break or a backslash Rigging can't pass through unchanged.");
            }
            else
            {
                values[name] = value;
            }
        }

        return values;
    }

    /// <summary>One line, single-quoted, which Compose takes literally.</summary>
    public static string Write(IEnumerable<KeyValuePair<string, string>> values)
    {
        var text = new StringBuilder();
        foreach (var (name, value) in values.OrderBy(v => v.Key, StringComparer.Ordinal))
        {
            text.Append(name).Append("='").Append(value.Replace("'", "\\'", StringComparison.Ordinal)).Append("'\n");
        }

        return text.ToString();
    }

    // Inside single quotes Compose only treats \' specially, so a value holding that pair, or ending in a backslash,
    // would come out different.
    private static bool Writable(string value) =>
        !value.Any(c => c is '\n' or '\r' or '\0') && !value.EndsWith('\\') && !value.Contains("\\'", StringComparison.Ordinal);

    private static string? Value(string raw)
    {
        if (raw.Length == 0)
        {
            return "";
        }

        if (raw[0] is not ('\'' or '"'))
        {
            var comment = raw.IndexOf(" #", StringComparison.Ordinal);
            var value = (comment < 0 ? raw : raw[..comment]).TrimEnd();
            return value.Contains('$', StringComparison.Ordinal) ? null : value;
        }

        var quote = raw[0];
        var text = new StringBuilder();
        for (var i = 1; i < raw.Length; i++)
        {
            var c = raw[i];
            if (c == '\\' && i + 1 < raw.Length)
            {
                var next = raw[++i];
                if (next == quote)
                {
                    text.Append(quote);
                }
                else if (quote == '"' && next is '\\' or '$')
                {
                    text.Append(next);
                }
                else if (quote == '\'')
                {
                    text.Append(c).Append(next);
                }
                else
                {
                    // Escapes such as \n: Compose expands them, so they're refused rather than guessed.
                    return null;
                }
            }
            else if (c == quote)
            {
                var rest = raw[(i + 1)..].TrimStart();
                return rest.Length == 0 || rest.StartsWith('#') ? text.ToString() : null;
            }
            else if (c == '$' && quote == '"')
            {
                return null;
            }
            else
            {
                text.Append(c);
            }
        }

        return null;
    }

    [GeneratedRegex(@"^(?:export\s+)?(?<name>[A-Za-z_][A-Za-z0-9_]{0,99})\s*=(?<value>.*)$")]
    private static partial Regex Line();
}
