using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace Rigging.Agent.Stacks;

/// <summary>A file a service reads its environment from, as the compose file writes it.</summary>
internal sealed record EnvFile(string Path, bool Required);

/// <summary>
/// What a compose file reads from other files. Adoption hashes and snapshots every file that shapes a project, so it
/// records each <c>env_file</c> and refuses what it can't follow: <c>include</c>, <c>extends</c> from another file and
/// <c>label_file</c>. Anchors and merge keys are followed. The file is only parsed, never run or changed.
/// </summary>
internal static class ComposeFiles
{
    private const int MaxDepth = 64;

    public static (IReadOnlyList<EnvFile> EnvFiles, string? Problem) Inspect(string yaml)
    {
        try
        {
            // Events are read without recursion, so a file nested absurdly deep is refused before it's loaded.
            var parser = new Parser(new StringReader(yaml));
            var depth = 0;
            while (parser.MoveNext())
            {
                depth += parser.Current!.NestingIncrease;
                if (depth > MaxDepth)
                {
                    return ([], "is nested too deeply");
                }
            }

            var stream = new YamlStream();
            stream.Load(new StringReader(yaml));
            var envFiles = new List<EnvFile>();
            foreach (var root in stream.Documents.Select(d => d.RootNode).OfType<YamlMappingNode>())
            {
                if (Values(root, "include").Any())
                {
                    return ([], "uses \"include\", which pulls in files Rigging doesn't track");
                }

                foreach (var services in Values(root, "services").OfType<YamlMappingNode>())
                {
                    foreach (var service in Entries(services).Select(e => e.Value).OfType<YamlMappingNode>())
                    {
                        if (Values(service, "extends").Any(e => e switch
                        {
                            YamlScalarNode => false,
                            YamlMappingNode map => Values(map, "file").Any(),
                            _ => true,
                        }))
                        {
                            return ([], "uses \"extends\" from another file, which Rigging doesn't track");
                        }

                        if (Values(service, "label_file").Any())
                        {
                            return ([], "uses \"label_file\", which Rigging doesn't track");
                        }

                        foreach (var value in Values(service, "env_file"))
                        {
                            if (Add(envFiles, value) is { } problem)
                            {
                                return ([], problem);
                            }
                        }
                    }
                }
            }

            return (envFiles, null);
        }
        catch (Exception e) when (e is YamlException or ArgumentException or InvalidOperationException)
        {
            return ([], "isn't YAML Rigging can read");
        }
    }

    private static string? Add(List<EnvFile> envFiles, YamlNode value)
    {
        const string odd = "has an \"env_file\" Rigging can't follow";
        foreach (var item in value is YamlSequenceNode list ? list.Children : [value])
        {
            var (path, required) = (item as YamlScalarNode, true);
            if (item is YamlMappingNode map)
            {
                path = Values(map, "path").FirstOrDefault() as YamlScalarNode;
                required = !Values(map, "required").Any(r => r is YamlScalarNode { Value: "false" or "False" or "FALSE" });
                if (path is null)
                {
                    return odd;
                }
            }

            if (path is null)
            {
                return odd;
            }

            if (path.Value is not { Length: > 0 } text || text is "~" or "null")
            {
                continue;
            }

            if (text.Contains('$', StringComparison.Ordinal) || text.StartsWith('~'))
            {
                return "has an \"env_file\" path with a variable or \"~\" in it, which Rigging can't follow";
            }

            envFiles.Add(new EnvFile(text, required));
        }

        return null;
    }

    private static IEnumerable<YamlNode> Values(YamlMappingNode map, string key) =>
        Entries(map).Where(e => e.Key == key).Select(e => e.Value);

    // A mapping's own entries and those merged into it with "<<", each mapping looked at once (aliases can repeat).
    private static IEnumerable<(string Key, YamlNode Value)> Entries(YamlMappingNode map)
    {
        var seen = new HashSet<YamlNode>(ReferenceEqualityComparer.Instance);
        var waiting = new Stack<YamlMappingNode>([map]);
        while (waiting.TryPop(out var next))
        {
            if (!seen.Add(next))
            {
                continue;
            }

            foreach (var (key, value) in next.Children)
            {
                if (key is not YamlScalarNode { Value: { } name })
                {
                    continue;
                }

                if (name != "<<")
                {
                    yield return (name, value);
                    continue;
                }

                foreach (var merged in (value is YamlSequenceNode list ? list.Children : [value]).OfType<YamlMappingNode>())
                {
                    waiting.Push(merged);
                }
            }
        }
    }
}
