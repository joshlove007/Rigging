using System.Globalization;
using System.Text;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace Rigging.Agent.Stacks;

/// <summary>
/// A compose file as a plain tree, and that tree written back as YAML, so values can be blanked by where they are rather
/// than by how a line looks. Anchors and merge keys are expanded and comments are dropped (they can hold old passwords).
/// Anything it can't read for certain is refused (<see cref="Unreadable"/>) instead of guessed at.
/// </summary>
internal static class ComposeYaml
{
    private const int MaxText = 500_000;
    private const int MaxDepth = 64;

    /// <summary>The most values a file may come to once its aliases are expanded.</summary>
    public const int MaxNodes = 20_000;

    internal abstract record Node
    {
        /// <summary>A YAML tag such as compose's <c>!reset</c>, kept as written.</summary>
        public string? Tag { get; init; }
    }

    /// <param name="Plain">Written without quotes, so <c>true</c> or <c>8080</c> keep their type.</param>
    internal sealed record Scalar(string Value, bool Plain) : Node;

    internal sealed record Map(IReadOnlyList<(string Key, Node Value)> Entries) : Node;

    internal sealed record Seq(IReadOnlyList<Node> Items) : Node;

    internal sealed class Unreadable : Exception;

    public static Node Parse(string text)
    {
        if (text.Length > MaxText)
        {
            throw new Unreadable();
        }

        try
        {
            // Events are read without recursion, so a file nested absurdly deep is refused before it's loaded.
            var parser = new Parser(new StringReader(text));
            var depth = 0;
            while (parser.MoveNext())
            {
                depth += parser.Current!.NestingIncrease;
                if (depth > MaxDepth)
                {
                    throw new Unreadable();
                }
            }

            var stream = new YamlStream();
            stream.Load(new StringReader(text));
            if (stream.Documents.Count != 1)
            {
                throw new Unreadable();
            }

            var nodes = 0;
            return Convert(stream.Documents[0].RootNode, 0, ref nodes);
        }
        catch (Exception e) when (e is YamlException or ArgumentException or InvalidOperationException)
        {
            throw new Unreadable();
        }
    }

    // Aliases are the same node again, so each use is counted: a few lines of them can't make a huge file, and one that
    // contains itself runs out of depth.
    private static Node Convert(YamlNode node, int depth, ref int nodes)
    {
        if (++nodes > MaxNodes || depth > MaxDepth)
        {
            throw new Unreadable();
        }

        // "!reset" and "!override" are compose's own; the standard tags only say the type.
        var tag = node.Tag.IsEmpty || node.Tag.IsNonSpecific ? null : node.Tag.Value;
        var local = tag is ['!', not '!', ..] ? tag : null;
        switch (node)
        {
            case YamlScalarNode scalar:
                return new Scalar(scalar.Value ?? "", scalar.Style == ScalarStyle.Plain && tag != "tag:yaml.org,2002:str") { Tag = local };
            case YamlSequenceNode list:
                var items = new List<Node>();
                foreach (var item in list.Children)
                {
                    items.Add(Convert(item, depth + 1, ref nodes));
                }

                return new Seq(items) { Tag = local };
            case YamlMappingNode map:
                var entries = new List<(string Key, Node Value)>();
                var merged = new List<Node>();
                var keys = new HashSet<string>(StringComparer.Ordinal);
                foreach (var (key, value) in map.Children)
                {
                    if (key is not YamlScalarNode { Value: { } name })
                    {
                        throw new Unreadable();
                    }

                    var made = Convert(value, depth + 1, ref nodes);
                    if (name == "<<")
                    {
                        merged.Add(made);
                    }
                    else
                    {
                        entries.Add((name, made));
                        keys.Add(name);
                    }
                }

                // The keys written here win over merged ones, and an earlier merge over a later.
                foreach (var source in merged.SelectMany(m => m is Seq seq ? seq.Items : [m]))
                {
                    if (source is not Map from)
                    {
                        throw new Unreadable();
                    }

                    entries.AddRange(from.Entries.Where(e => keys.Add(e.Key)));
                }

                return new Map(entries) { Tag = local };
            default:
                throw new Unreadable();
        }
    }

    /// <summary>Writes it back as block YAML. Every value that wasn't plain is double quoted.</summary>
    public static string Write(Node node)
    {
        var text = new StringBuilder();
        WriteNode(text, node, 0);
        return text.ToString();
    }

    private static void WriteNode(StringBuilder text, Node node, int indent)
    {
        var pad = new string(' ', indent);
        switch (node)
        {
            case Map { Entries.Count: > 0 } map:
                foreach (var (key, value) in map.Entries)
                {
                    text.Append(pad).Append(Key(key)).Append(':');
                    WriteValue(text, value, indent);
                }

                break;
            case Seq { Items.Count: > 0 } seq:
                foreach (var item in seq.Items)
                {
                    text.Append(pad).Append('-');
                    WriteValue(text, item, indent);
                }

                break;
            default:
                text.Append(pad).Append(Flat(node)).Append('\n');
                break;
        }
    }

    private static void WriteValue(StringBuilder text, Node value, int indent)
    {
        if (value is Map { Entries.Count: > 0 } or Seq { Items.Count: > 0 })
        {
            text.Append(value.Tag is { } tag ? " " + tag : "").Append('\n');
            WriteNode(text, value, indent + 2);
        }
        else
        {
            text.Append(' ').Append(Flat(value)).Append('\n');
        }
    }

    private static string Flat(Node node) => (node.Tag is { } tag ? tag + " " : "") + node switch
    {
        Map => "{}",
        Seq => "[]",
        Scalar { Plain: true } plain when !plain.Value.Contains('\n', StringComparison.Ordinal) => plain.Value,
        Scalar scalar => Quote(scalar.Value),
        _ => throw new Unreadable(),
    };

    private static string Key(string key) =>
        key.Length > 0 && key.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '.' or '-' or '/') && key[0] != '-' ? key : Quote(key);

    private static string Quote(string value)
    {
        var text = new StringBuilder("\"");
        foreach (var c in value)
        {
            text.Append(c switch
            {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                _ => char.IsControl(c) || c is '\u2028' or '\u2029' ? string.Create(CultureInfo.InvariantCulture, $"\\u{(int)c:x4}") : c.ToString(),
            });
        }

        return text.Append('"').ToString();
    }
}
