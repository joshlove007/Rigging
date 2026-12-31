using System.Globalization;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace Rigging.Web.Library;

/// <summary>
/// Turns a pasted compose file's YAML into the JSON document the agent checks. The agent deploys only what it writes
/// from that document, so this decides what the file means, never whether it's safe. Anchors, aliases and <c>&lt;&lt;</c>
/// merges work, within limits that stop a few lines from standing for millions.
/// </summary>
public static partial class ComposeYaml
{
    private const int MaxDepth = 20;
    private const int MaxNodes = 10_000;

    public static (string? Document, string? Problem) ToDocument(string yaml)
    {
        try
        {
            return new Reader(new Parser(new StringReader(yaml))).Document() is { } root
                ? (root.ToJsonString(), null)
                : (null, "Paste a compose file first.");
        }
        catch (YamlException e)
        {
            return (null, $"Line {e.Start.Line}: that isn't YAML Rigging can read.");
        }
        catch (ComposeYamlException e)
        {
            return (null, e.Message);
        }
    }

    private sealed class ComposeYamlException(string message) : Exception(message);

    private sealed class Reader(IParser parser)
    {
        private readonly Dictionary<string, JsonNode?> _anchors = new(StringComparer.Ordinal);
        private int _nodes;

        public JsonNode? Document()
        {
            parser.Consume<StreamStart>();
            if (parser.TryConsume<StreamEnd>(out _))
            {
                return null;
            }

            parser.Consume<DocumentStart>();
            var root = Node(0);
            parser.Consume<DocumentEnd>();
            if (!parser.TryConsume<StreamEnd>(out _))
            {
                throw new ComposeYamlException("That's more than one YAML document. Paste one compose file.");
            }

            return root;
        }

        private void Count(int nodes)
        {
            if ((_nodes += nodes) > MaxNodes)
            {
                throw new ComposeYamlException("That file is too large once its aliases are written out.");
            }
        }

        private JsonNode? Node(int depth)
        {
            if (depth > MaxDepth)
            {
                throw new ComposeYamlException("That file is nested too deeply.");
            }

            if (parser.TryConsume<AnchorAlias>(out var alias))
            {
                if (!_anchors.TryGetValue(alias.Value.Value, out var anchored))
                {
                    throw new ComposeYamlException($"Line {alias.Start.Line}: that alias points at nothing before it.");
                }

                Count(Size(anchored));
                return anchored?.DeepClone();
            }

            Count(1);
            if (parser.TryConsume<Scalar>(out var scalar))
            {
                return Anchored(scalar, Value(scalar));
            }

            if (parser.TryConsume<SequenceStart>(out var sequence))
            {
                Untagged(sequence);
                var list = new JsonArray();
                while (!parser.TryConsume<SequenceEnd>(out _))
                {
                    list.Add(Node(depth + 1));
                }

                return Anchored(sequence, list);
            }

            var mapping = parser.Consume<MappingStart>();
            Untagged(mapping);
            var map = new JsonObject();
            var merged = new List<JsonObject>();
            while (!parser.TryConsume<MappingEnd>(out _))
            {
                if (!parser.TryConsume<Scalar>(out var key))
                {
                    throw new ComposeYamlException($"Line {parser.Current?.Start.Line}: a name can't be a list or a block.");
                }

                Count(1);
                var value = Node(depth + 1);
                if (key is { Value: "<<", Style: ScalarStyle.Plain })
                {
                    foreach (var item in value is JsonArray several ? several.ToList() : [value])
                    {
                        merged.Add(item as JsonObject
                            ?? throw new ComposeYamlException($"Line {key.Start.Line}: `<<` can only merge blocks of settings."));
                    }
                }
                else if (!map.TryAdd(key.Value, value))
                {
                    throw new ComposeYamlException($"Line {key.Start.Line}: that name is used twice.");
                }
            }

            // Names written out win over merged ones, and an earlier merge over a later one.
            foreach (var from in merged)
            {
                foreach (var (name, value) in from)
                {
                    if (!map.ContainsKey(name))
                    {
                        map[name] = value?.DeepClone();
                    }
                }
            }

            return Anchored(mapping, map);
        }

        private JsonNode? Anchored(NodeEvent node, JsonNode? value)
        {
            if (!node.Anchor.IsEmpty)
            {
                _anchors[node.Anchor.Value] = value?.DeepClone();
            }

            return value;
        }

        private static int Size(JsonNode? node) => node switch
        {
            JsonObject map => 1 + map.Sum(p => 1 + Size(p.Value)),
            JsonArray list => 1 + list.Sum(Size),
            _ => 1,
        };

        // Compose's own tags (!reset, !override) change what the file means.
        private static void Untagged(NodeEvent node)
        {
            if (!node.Tag.IsEmpty && !node.Tag.IsNonSpecific)
            {
                throw new ComposeYamlException($"Line {node.Start.Line}: YAML tags (starting with !) aren't supported.");
            }
        }

        private static JsonValue? Value(Scalar scalar)
        {
            Untagged(scalar);
            if (scalar.Style != ScalarStyle.Plain)
            {
                return JsonValue.Create(scalar.Value);
            }

            return scalar.Value switch
            {
                "" or "~" or "null" or "Null" or "NULL" => null,
                "true" or "True" or "TRUE" => JsonValue.Create(true),
                "false" or "False" or "FALSE" => JsonValue.Create(false),
                var text when Integer().IsMatch(text) => JsonValue.Create(long.Parse(text, CultureInfo.InvariantCulture)),
                var text => JsonValue.Create(text),
            };
        }
    }

    [GeneratedRegex(@"^(0|-?[1-9][0-9]{0,17})\z")]
    private static partial Regex Integer();
}
