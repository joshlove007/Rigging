using System.Text;
using System.Text.RegularExpressions;
using Rigging.Agent.Library;
using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary>
/// Takes the values out of a compose file before it leaves the host, for the disaster recovery export: every literal
/// environment value and build argument (the names stay), inline config and secret content, and anything elsewhere
/// (command, entrypoint, healthcheck, labels, options, connection strings) that looks like it holds a secret. A blanked
/// value becomes <see cref="ComposeExport.Blank"/>, so the file won't start until it's filled in rather than starting
/// with an empty password. A secret that doesn't look like one, typed into a command or a label, can't be recognised.
/// <c>.env</c> files are only ever read for their variable names.
/// </summary>
internal static partial class ComposeRedactor
{
    private const int MinKnown = 6;

    private static readonly ComposeYaml.Scalar Blank = new(ComposeExport.Blank, false);

    // Keys of a service whose values name things. Only a value shaped like a secret goes.
    private static readonly HashSet<string> Structural = new(StringComparer.Ordinal)
    {
        "container_name", "hostname", "domainname", "restart", "platform", "ports", "expose", "volumes", "volumes_from",
        "networks", "depends_on", "links", "external_links", "env_file", "secrets", "configs", "network_mode", "pid", "ipc",
        "user", "working_dir", "cap_add", "cap_drop", "devices", "security_opt", "dns", "dns_search", "extra_hosts",
        "mac_address", "profiles", "extends", "privileged", "init", "tty", "read_only", "stdin_open", "shm_size", "mem_limit",
        "mem_reservation", "cpus", "cpu_shares", "stop_grace_period", "stop_signal", "pull_policy", "runtime", "group_add",
        "tmpfs",
    };

    /// <summary>The file with its values blanked, or null when it can't be read well enough to be sure.</summary>
    /// <param name="known">Secret values from the <c>.env</c>, blanked wherever else they turn up.</param>
    public static string? Redact(string compose, IEnumerable<string>? known = null) => RedactAll([compose], known)[0];

    /// <summary>
    /// Several files blanked with what's secret in any of them: every file is read before any is written, so a value one
    /// of them shows to be secret is blanked in all of them. Null for a file that can't be read well enough to be sure.
    /// </summary>
    /// <param name="known">Secret values from the <c>.env</c>, blanked wherever else they turn up.</param>
    public static IReadOnlyList<string?> RedactAll(IReadOnlyList<string> composes, IEnumerable<string>? known = null)
    {
        var walk = new Walk();
        foreach (var value in known ?? [])
        {
            walk.Remember(value);
        }

        var read = new (ComposeYaml.Map Map, ComposeYaml.Map Redacted)?[composes.Count];
        for (var i = 0; i < composes.Count; i++)
        {
            try
            {
                // Compose skips a byte order mark, so it's no part of the first key here either.
                if (ComposeYaml.Parse(composes[i].TrimStart('\uFEFF')) is ComposeYaml.Map map)
                {
                    walk.NextFile();
                    read[i] = (map, walk.Root(map));
                }
            }
            catch (ComposeYaml.Unreadable)
            {
            }
        }

        foreach (var file in read.Where(f => f is not null))
        {
            walk.ForgetNames(file!.Value.Map);
        }

        return [.. read.Select(file =>
        {
            if (file is not { } found)
            {
                return null;
            }

            try
            {
                var text = ComposeYaml.Write(walk.WithoutKnownAnywhere(found.Redacted));
                // What's written has to read back.
                ComposeYaml.Parse(text);
                return text;
            }
            catch (ComposeYaml.Unreadable)
            {
                return null;
            }
        })];
    }

    /// <summary>
    /// The variable names in a <c>.env</c> file, and the values under secret-sounding names, which stay on the host and
    /// are only used to blank copies of them elsewhere.
    /// </summary>
    public static (IReadOnlyList<string> Names, IReadOnlyList<string> Secrets) Env(string text)
    {
        var read = ReadEnv(text);
        return (read.Names, read.Secrets);
    }

    /// <summary>
    /// Each variable of a <c>.env</c> file with its value, and the lines that aren't one of them or a comment, for telling
    /// what changed. Values and lines stay on the host.
    /// </summary>
    public static (IReadOnlyDictionary<string, string> Values, IReadOnlyList<string> Others) EnvValues(string text)
    {
        var read = ReadEnv(text);
        return (read.Values, read.Others);
    }

    private static (List<string> Names, List<string> Secrets, Dictionary<string, string> Values, List<string> Others) ReadEnv(string text)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var rest = new List<string>();
        var names = new List<string>();
        var secrets = new List<string>();
        var lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            // A byte order mark may start the text, or each file where several were put together: not part of the name.
            // Only here, where a line starts a variable: inside a quoted value it's part of the value.
            if (EnvLine().Match(lines[i].TrimStart('\uFEFF')) is not { Success: true } line)
            {
                if (lines[i].TrimStart('\uFEFF').Trim() is { Length: > 0 } other && other[0] != '#')
                {
                    rest.Add(other);
                }

                continue;
            }

            var name = line.Groups["name"].Value;
            var value = line.Groups["value"].Value.Trim();
            var unescaped = value;
            if (value.Length > 0 && value[0] is '"' or '\'')
            {
                // A quoted value ends at its first quote without a backslash, and may go over lines. None of those
                // lines is a name, even one with an "=" in it.
                var quote = value[0];
                var left = value[1..];
                var whole = new StringBuilder();
                int end;
                while ((end = ClosingQuote(left, quote)) < 0 && i + 1 < lines.Length)
                {
                    whole.Append(left).Append('\n');
                    left = lines[++i];
                }

                value = whole.Append(end < 0 ? left : left[..end]).ToString();
                unescaped = value.Replace("\\" + quote, quote.ToString(), StringComparison.Ordinal);
                if (quote == '"')
                {
                    unescaped = unescaped.Replace("\\$", "$", StringComparison.Ordinal).Replace("\\\\", "\\", StringComparison.Ordinal);
                }
            }
            else
            {
                if (value.IndexOf(" #", StringComparison.Ordinal) is var comment and >= 0)
                {
                    value = value[..comment].TrimEnd();
                }

                unescaped = value;
            }

            // A long mixed-case "name" is more likely a stray line of a key than a variable.
            if (name.Length >= 24 && SecretMask.HasSecretShape(name))
            {
                rest.Add(lines[i].Trim());
                continue;
            }

            if (names.Count < 500 && !names.Contains(name))
            {
                names.Add(name);
            }

            values[name] = value;

            if (HoldsSecret(name, value))
            {
                secrets.Add(value);
                if (unescaped != value)
                {
                    secrets.Add(unescaped);
                }
            }
            else
            {
                secrets.AddRange(PasswordsIn(unescaped));
            }
        }

        return (names, secrets, values, rest);

        static int ClosingQuote(string text, char quote)
        {
            for (var at = 0; at < text.Length; at++)
            {
                if (text[at] == '\\')
                {
                    at++;
                }
                else if (text[at] == quote)
                {
                    return at;
                }
            }

            return -1;
        }
    }

    private static IEnumerable<string> PasswordsIn(string value) =>
        UrlPassword().Matches(value).Concat(PairPassword().Matches(value)).Select(m => m.Groups["password"].Value)
            .Where(p => p.Length >= MinKnown && !p.Contains('$', StringComparison.Ordinal))
            .SelectMany(p => new[] { p, Uri.UnescapeDataString(p) });

    // "-p 6379" and "-p 8080:80" are settings, and common ones: not something to blank everywhere.
    private static bool IsPortOrAddress(string value) =>
        ushort.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out _)
        || (value.All(c => char.IsAsciiDigit(c) || c is '.' or ':') && value.AsSpan().ContainsAny('.', ':'));

    private static bool IsPath(string value) =>
        value.StartsWith('/') || value.StartsWith("./", StringComparison.Ordinal) || value.StartsWith("../", StringComparison.Ordinal)
        || value.StartsWith("~/", StringComparison.Ordinal) || value.StartsWith('$');

    // Whether this variable's value is worth looking for elsewhere: it's called like a password, or it holds one. Not
    // merely secret-sounding: AUTH_PROVIDER=authelia or KEYCLOAK_HOST would blank an app's own name everywhere.
    private static bool HoldsSecret(string name, string value) =>
        SecretMask.HasSecretShape(value)
        || (PasswordName().IsMatch(name) && !NotASecretName().IsMatch(name) && !(Measure().IsMatch(name) && Number().IsMatch(value)));

    // A word someone might also use for a folder or a service, against one that can only be that secret.
    private static bool Distinctive(string value) =>
        (value.Length >= 8 && value.Any(char.IsAsciiDigit) && value.Any(char.IsAsciiLetter))
        || value.Any(c => !(char.IsLetterOrDigit(c) || c is '-' or '_' or '.' or '/'));

    // A distinctive secret anywhere; a plain word or number only where it stands alone ("postgres", not "postgresql").
    private static bool Holds(string text, string known)
    {
        if (Distinctive(known))
        {
            return text.Contains(known, StringComparison.Ordinal);
        }

        static bool Part(char c) => char.IsLetterOrDigit(c) || c is '-' or '_';
        for (var at = text.IndexOf(known, StringComparison.Ordinal); at >= 0; at = text.IndexOf(known, at + 1, StringComparison.Ordinal))
        {
            var end = at + known.Length;
            if ((at == 0 || !Part(text[at - 1])) && (end == text.Length || !Part(text[end])))
            {
                return true;
            }
        }

        return false;
    }

    private sealed class Walk
    {
        private readonly HashSet<string> _known = new(StringComparer.Ordinal);
        private int _nodes;

        // The size limit is for one file.
        public void NextFile() => _nodes = 0;

        public void Remember(string value)
        {
            if (value.Length >= MinKnown && !References().IsMatch(value)
                && value is not ("true" or "false") && !value.StartsWith("/run/secrets/", StringComparison.Ordinal))
            {
                _known.Add(value);
            }

            RememberInside(value);
        }

        // The password inside an address or a connection string is as secret as the whole of it.
        private void RememberInside(string value) => _known.UnionWith(PasswordsIn(value));

        // What's blanked for its name or its shape is remembered, so a copy of it somewhere else is blanked too.
        private void Learn(string name, string value)
        {
            if (HoldsSecret(name, value))
            {
                Remember(value);
            }
            else
            {
                RememberInside(value);
            }
        }

        // ${DB_PASSWORD:-x}: the default is a literal value, and it's dropped from what's shown.
        private void LearnDefaults(string name, string value)
        {
            foreach (Match m in Default().Matches(value))
            {
                Learn(name, m.Groups["value"].Value);
                Learn(m.Groups["name"].Value, m.Groups["value"].Value);
            }
        }

        // For a value blanked under its name. Where the last part names a secret ("app.cookie"), its copies go too.
        // Otherwise only as for any variable: a router merely called "authentik" doesn't make "websecure" a secret, and
        // blanking it all over the file would ruin it.
        private void LearnBlanked(string key, string value)
        {
            var last = key[(key.LastIndexOf('.') + 1)..];
            if (SecretMask.Mentions(last) && !NotASecretName().IsMatch(last) && !Measure().IsMatch(last))
            {
                Remember(value);
            }
            else
            {
                Learn(key, value);
            }
        }

        public ComposeYaml.Map Root(ComposeYaml.Map root) => Each(root, (key, value) => key switch
        {
            "services" => value is ComposeYaml.Map services ? Named(services, Service) : Generic(value, key),
            // By definition, so a volume or network that happens to be called "authelia" isn't blanked for its name.
            "secrets" or "configs" or "volumes" or "networks" => Definitions(value),
            "name" or "version" or "include" => Plain(value),
            _ => Generic(value, key),
        });

        private ComposeYaml.Node Service(ComposeYaml.Node node) => node is not ComposeYaml.Map service
            ? Generic(node, "")
            : Each(service, (key, value) => key switch
            {
                "environment" => Environment(value),
                "command" or "entrypoint" => Command(value),
                "post_start" or "pre_stop" => Hooks(value),
                "healthcheck" => Inside(value, "test", Command),
                "labels" or "annotations" => Labels(value),
                "deploy" => Inside(value, "labels", Labels),
                "build" => Build(value),
                // An image reference can't carry a password, and its digest must stay whole.
                "image" => value is ComposeYaml.Scalar image && !UrlUser().IsMatch(image.Value) ? Count(image) : Plain(value),
                _ when Structural.Contains(key) => Plain(value),
                _ => Generic(value, key),
            });

        private ComposeYaml.Node Build(ComposeYaml.Node node) => node is not ComposeYaml.Map build
            ? Plain(node)
            : Each(build, (key, value) => key switch
            {
                "args" => Environment(value),
                "labels" => Labels(value),
                "dockerfile_inline" => Count(Inline(value)),
                _ => Generic(value, key),
            });

        // A file written out in place is never shown, but what's in it may be repeated somewhere that is.
        private ComposeYaml.Scalar Inline(ComposeYaml.Node node)
        {
            if (node is ComposeYaml.Scalar scalar)
            {
                var text = scalar.Value.Trim();
                if (!text.Contains('\n', StringComparison.Ordinal))
                {
                    Remember(text);
                }

                LearnFromCommand([text]);
            }

            return Blank;
        }

        private ComposeYaml.Node Hooks(ComposeYaml.Node node) => node is not ComposeYaml.Seq hooks
            ? Command(node)
            : hooks with
            {
                Items = [.. hooks.Items.Select(hook => hook is not ComposeYaml.Map map ? Command(hook) : Each(map, (key, value) => key switch
                {
                    "command" => Command(value),
                    "environment" => Environment(value),
                    _ => Generic(value, key),
                }))],
            };

        private ComposeYaml.Node Inside(ComposeYaml.Node node, string special, Func<ComposeYaml.Node, ComposeYaml.Node> with) =>
            node is not ComposeYaml.Map map
                ? Generic(node, "")
                : Each(map, (key, value) => key == special ? with(value) : Generic(value, key));

        private ComposeYaml.Node Definitions(ComposeYaml.Node node) => node is not ComposeYaml.Map all
            ? Generic(node, "")
            : Named(all, definition => definition is not ComposeYaml.Map map
                ? Generic(definition, "")
                : Each(map, (key, value) => key switch
                {
                    "content" => Count(Inline(value)),
                    "file" or "external" or "name" or "environment" or "driver" or "template_driver" => Plain(value),
                    "labels" => Labels(value),
                    _ => Generic(value, key),
                }));

        // The keys under services, volumes and the like are names, ones starting "x-" too. Such a name with a bare value
        // under it isn't a service or a volume, and the value is blanked whole.
        private ComposeYaml.Map Named(ComposeYaml.Map all, Func<ComposeYaml.Node, ComposeYaml.Node> definition)
        {
            Count(all);
            return all with
            {
                Entries = [.. all.Entries.Select(e => (e.Key, e.Key.StartsWith("x-", StringComparison.Ordinal)
                    && e.Value is not (ComposeYaml.Map or ComposeYaml.Scalar { Plain: true, Value: "" or "~" or "null" })
                        ? Count<ComposeYaml.Node>(Bare(e.Key, e.Value))
                        : definition(e.Value)))],
            };
        }

        private ComposeYaml.Scalar Bare(string name, ComposeYaml.Node value)
        {
            if (value is ComposeYaml.Scalar scalar)
            {
                Learn(name, scalar.Value);
            }

            return Blank;
        }

        // "x-" fields only matter where they're used, and that's where an alias has already put them.
        private ComposeYaml.Map Each(ComposeYaml.Map map, Func<string, ComposeYaml.Node, ComposeYaml.Node> change)
        {
            Count(map);
            return map with
            {
                Entries = [.. map.Entries.Where(e => !e.Key.StartsWith("x-", StringComparison.Ordinal))
                    .Select(e => (e.Key, change(e.Key, e.Value)))],
            };
        }

        // Every value, once per place it's used, so aliases can't make a small file enormous.
        private T Count<T>(T node)
            where T : ComposeYaml.Node => ++_nodes > ComposeYaml.MaxNodes ? throw new ComposeYaml.Unreadable() : node;

        [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1859", Justification = "It returns a map, a list or a value.")]
        private ComposeYaml.Node Environment(ComposeYaml.Node node)
        {
            switch (node)
            {
                case ComposeYaml.Map map:
                    Count(map);
                    return map with
                    {
                        Entries = [.. map.Entries.Select(e => (e.Key, e.Value switch
                        {
                            ComposeYaml.Scalar { Plain: true, Value: "null" or "~" or "" } unset => Count(unset),
                            ComposeYaml.Scalar value => Count(Literal(e.Key, value)),
                            _ => Count(Blank),
                        }))],
                    };
                case ComposeYaml.Seq seq:
                    Count(seq);
                    return seq with { Items = [.. seq.Items.Select(item => Count(Pair(item)))] };
                default:
                    return Count(Blank);
            }

            // "NAME=value", or "NAME" to take it from where Compose runs.
            ComposeYaml.Node Pair(ComposeYaml.Node item)
            {
                if (item is not ComposeYaml.Scalar scalar)
                {
                    return Blank;
                }

                var equals = scalar.Value.IndexOf('=', StringComparison.Ordinal);
                var name = equals < 0 ? scalar.Value : scalar.Value[..equals];
                if (!VariableName().IsMatch(name))
                {
                    LearnFromCommand([scalar.Value]);
                    return Blank;
                }

                if (equals < 0)
                {
                    return scalar;
                }

                var value = new ComposeYaml.Scalar(scalar.Value[(equals + 1)..], false);
                return new ComposeYaml.Scalar($"{name}={Literal(name, value).Value}", false) { Tag = scalar.Tag };
            }
        }

        // What an environment value becomes: nothing literal is left, references to other variables stay.
        private ComposeYaml.Scalar Literal(string name, ComposeYaml.Scalar value)
        {
            if (value.Value.Length == 0 || value.Value == ComposeExport.Blank)
            {
                return value;
            }

            LearnDefaults(name, value.Value);
            if (References().Match(value.Value) is { Success: true } references)
            {
                // Without their defaults, which are literal values too.
                var bare = string.Concat(references.Groups["name"].Captures.Select(c => "${" + c.Value + "}"));
                return new(bare, false) { Tag = value.Tag };
            }

            Learn(name, value.Value);
            return Blank;
        }

        // Kept only when nothing in it sounds or looks secret: a flag and its value may be separate items.
        private ComposeYaml.Node Command(ComposeYaml.Node node)
        {
            var words = new List<string>();
            Gather(node);
            if (!words.Exists(SecretMask.HasSecretShape) && !SecretMask.Mentions(string.Join(' ', words)))
            {
                return Plain(node);
            }

            LearnFromCommand(words);
            return Count(Blank);

            void Gather(ComposeYaml.Node at)
            {
                Count(at);
                switch (at)
                {
                    case ComposeYaml.Scalar scalar:
                        words.Add(scalar.Value);
                        break;
                    case ComposeYaml.Seq seq:
                        foreach (var item in seq.Items)
                        {
                            Gather(item);
                        }

                        break;
                    case ComposeYaml.Map map:
                        foreach (var (key, value) in map.Entries)
                        {
                            words.Add(key);
                            Gather(value);
                        }

                        break;
                }
            }
        }

        // "--password=x", "--password x" and "PASSWORD=x", whether the command is a list or one line.
        private void LearnFromCommand(List<string> words)
        {
            List<string> split = [.. words.SelectMany(w => w.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).Select(w => w.Trim('"', '\'', ';'))];
            // "-u name:password" is curl's. Elsewhere "-u" is who to run as.
            var curl = split.Exists(w => w.EndsWith("curl", StringComparison.Ordinal));
            Scan(split);
            // In a list, an argument is one item, spaces and all.
            if (words.Count > 1)
            {
                Scan([.. words.Select(w => w.Trim('"', '\''))]);
            }

            void Scan(List<string> parts)
            {
                for (var i = 0; i < parts.Count; i++)
                {
                    var next = i + 1 < parts.Count && !parts[i + 1].StartsWith('-') ? parts[i + 1] : null;
                    var equals = parts[i].IndexOf('=', StringComparison.Ordinal);
                    if (equals > 0)
                    {
                        Value(parts[i][..equals].TrimStart('-'), parts[i][(equals + 1)..].Trim('"', '\''));
                    }
                    else if (parts[i].StartsWith('-') && next is not null)
                    {
                        Value(parts[i].TrimStart('-'), next);
                    }

                    ShortFlag(parts[i], next, curl);
                    Value("", parts[i]);
                }
            }

            void Value(string name, string value)
            {
                LearnDefaults(name, value);
                Learn(name, value);
            }
        }

        // -a, -p, -u and --user take passwords in redis-cli, mysql, curl and the like, with or without a space.
        private void ShortFlag(string flag, string? next, bool curl)
        {
            switch (flag)
            {
                case "-a":
                    Password(next);
                    break;
                case "-p":
                    PasswordOrPort(next);
                    break;
                case "-u" or "--user" when curl:
                    UserAndPassword(next);
                    break;
                case "--proxy-user":
                    UserAndPassword(next);
                    break;
                case ['-', 'a', .. var attached]:
                    Password(Bare(attached));
                    break;
                case ['-', 'p', .. var attached]:
                    PasswordOrPort(Bare(attached));
                    break;
                case ['-', 'u', .. var attached] when curl:
                    UserAndPassword(Bare(attached));
                    break;
                default:
                    if ((curl && flag.StartsWith("--user=", StringComparison.Ordinal)) || flag.StartsWith("--proxy-user=", StringComparison.Ordinal))
                    {
                        UserAndPassword(flag[(flag.IndexOf('=', StringComparison.Ordinal) + 1)..]);
                    }

                    break;
            }

            static string Bare(string attached) => attached.TrimStart('=').Trim('"', '\'');

            void UserAndPassword(string? value)
            {
                if (value?.IndexOf(':', StringComparison.Ordinal) is { } colon and >= 0)
                {
                    Password(value);
                    Password(value[(colon + 1)..]);
                }
            }

            // "-p" is as often a port as a password.
            void PasswordOrPort(string? value)
            {
                if (value is not null && !IsPortOrAddress(value))
                {
                    Password(value);
                }
            }

            // "mkdir -p" and "rsync -a" are followed by folders, not passwords.
            void Password(string? value)
            {
                if (value is not null && !IsPath(value))
                {
                    Remember(value);
                }
            }
        }

        private ComposeYaml.Node Labels(ComposeYaml.Node node) => node switch
        {
            ComposeYaml.Map map => Each(map, (key, value) => Generic(value, key)),
            ComposeYaml.Seq seq => seq with
            {
                Items = [.. seq.Items.Select(item =>
                {
                    if (item is not ComposeYaml.Scalar scalar)
                    {
                        return Count(Blank);
                    }

                    var equals = scalar.Value.IndexOf('=', StringComparison.Ordinal);
                    var (key, value) = equals < 0 ? ("", scalar.Value) : (scalar.Value[..equals], scalar.Value[(equals + 1)..]);
                    LearnDefaults(key, value);
                    if (!Secretive(key, value))
                    {
                        RememberInside(value);
                        return Count(scalar);
                    }

                    LearnBlanked(key, value);
                    return Count(equals < 0 ? Blank : new ComposeYaml.Scalar($"{key}={ComposeExport.Blank}", false));
                })],
            },
            _ => Generic(node, ""),
        };

        // Anything else: judged by its name and what it looks like. Under a secret-sounding key, everything is.
        private ComposeYaml.Node Generic(ComposeYaml.Node node, string key)
        {
            switch (node)
            {
                case ComposeYaml.Map map:
                    var under = SecretMask.Mentions(key) ? key : "";
                    return Each(map, (inner, value) => Generic(value, under.Length > 0 ? $"{under}.{inner}" : inner));
                case ComposeYaml.Seq seq:
                    Count(seq);
                    return seq with { Items = [.. seq.Items.Select(item => Generic(item, key))] };
                case ComposeYaml.Scalar scalar:
                    LearnDefaults(key, scalar.Value);
                    if (Secretive(key, scalar.Value))
                    {
                        LearnBlanked(key, scalar.Value);
                        return Count(Blank);
                    }

                    RememberInside(scalar.Value);
                    return Count(WithoutSecretDefaults(scalar));
                default:
                    throw new ComposeYaml.Unreadable();
            }
        }

        private ComposeYaml.Node Plain(ComposeYaml.Node node)
        {
            switch (node)
            {
                case ComposeYaml.Map map:
                    return Each(map, (_, value) => Plain(value));
                case ComposeYaml.Seq seq:
                    Count(seq);
                    return seq with { Items = [.. seq.Items.Select(Plain)] };
                case ComposeYaml.Scalar scalar:
                    LearnDefaults("", scalar.Value);
                    if (SecretMask.HasSecretShape(scalar.Value))
                    {
                        Remember(scalar.Value);
                        return Count(Blank);
                    }

                    return Count(WithoutSecretDefaults(scalar));
                default:
                    throw new ComposeYaml.Unreadable();
            }
        }

        // Services, volumes, networks and containers keep their names, even when one is also a password
        // ("postgres"). A password under a password's name is still blanked where it was written.
        public void ForgetNames(ComposeYaml.Map root)
        {
            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (section, value) in root.Entries)
            {
                if (value is not ComposeYaml.Map all || section is not ("services" or "volumes" or "networks" or "secrets" or "configs"))
                {
                    continue;
                }

                foreach (var (name, definition) in all.Entries)
                {
                    names.Add(name);
                    if (definition is ComposeYaml.Map map)
                    {
                        names.UnionWith(map.Entries.Where(e => e.Key is "container_name" or "hostname" or "name")
                            .Select(e => e.Value).OfType<ComposeYaml.Scalar>().Select(s => s.Value));
                    }
                }
            }

            _known.ExceptWith(_known.Where(names.Contains).ToList());
        }

        // The last look: a secret seen anywhere is blanked wherever else it turns up. Where a compose file names things
        // (folders, services, networks), only a secret that can't be an ordinary word, and never in an image.
        public ComposeYaml.Node WithoutKnownAnywhere(ComposeYaml.Map root)
        {
            var distinctive = _known.Where(Distinctive).ToList();
            var all = _known.ToList();
            return root with
            {
                Entries = [.. root.Entries.Select(e => (e.Key, e.Key switch
                {
                    "services" => Definition(e.Value, key => key == "image" ? [] : Structural.Contains(key) ? distinctive : all),
                    "volumes" or "networks" or "secrets" or "configs" => Definition(e.Value,
                        key => key is "file" or "external" or "name" or "environment" or "driver" or "template_driver" ? distinctive : all),
                    "name" or "version" or "include" => Without(e.Value, distinctive),
                    _ => Without(e.Value, all),
                }))],
            };

            // Each named service, volume and so on, with what's looked for decided by the key inside it.
            ComposeYaml.Node Definition(ComposeYaml.Node section, Func<string, List<string>> look) => section is not ComposeYaml.Map named
                ? Without(section, all)
                : named with
                {
                    Entries = [.. named.Entries.Select(d => (d.Key, d.Value is ComposeYaml.Map map
                        ? map with { Entries = [.. map.Entries.Select(e => (e.Key, Without(e.Value, look(e.Key))))] }
                        : Without(d.Value, all)))],
                };
        }

        private static ComposeYaml.Node Without(ComposeYaml.Node node, List<string> known) => node switch
        {
            ComposeYaml.Map map => map with { Entries = [.. map.Entries.Select(e => (e.Key, Without(e.Value, known)))] },
            ComposeYaml.Seq seq => seq with { Items = [.. seq.Items.Select(i => Without(i, known))] },
            ComposeYaml.Scalar scalar when known.Exists(k => Holds(scalar.Value, k)) => Blank,
            _ => node,
        };
    }

    private static bool Secretive(string key, string value) =>
        value.Length > 0 && (SecretMask.HasSecretShape(value)
            || (!IsHarmless(key, value) && (SecretMask.Mentions(key) || SecretMask.Mentions(value))));

    // Switches, numbers, references to variables and paths to secret files.
    private static bool IsHarmless(string key, string value) =>
        value is "true" or "false" or "null" or "~"
        // A number is a setting, unless it's under a password's name that doesn't say it measures something.
        || (Number().IsMatch(value) && (!PasswordName().IsMatch(key) || Measure().IsMatch(key)))
        // A reference with a default holds a literal value, with or without the colon.
        || (References().IsMatch(value) && !value.Contains(':', StringComparison.Ordinal) && !Default().IsMatch(value))
        || ((value.StartsWith("/run/secrets/", StringComparison.Ordinal)
            || (key.EndsWith("_FILE", StringComparison.OrdinalIgnoreCase) && value.StartsWith('/'))) && !value.Contains(' ', StringComparison.Ordinal));

    // ${DB_PASSWORD:-hunter2} keeps the reference and loses the value.
    private static ComposeYaml.Scalar WithoutSecretDefaults(ComposeYaml.Scalar scalar)
    {
        var bare = Default().Replace(scalar.Value,
            m => SecretMask.Mentions(m.Groups["name"].Value) ? "${" + m.Groups["name"].Value + "}" : m.Value);
        return bare == scalar.Value ? scalar : new ComposeYaml.Scalar(bare, false) { Tag = scalar.Tag };
    }

    [GeneratedRegex(@"^(?:\$\{(?<name>[A-Za-z_][A-Za-z0-9_]*)(?::?[-?+][^${}]*)?\}|\$(?<name>[A-Za-z_][A-Za-z0-9_]*))+\z")]
    private static partial Regex References();

    [GeneratedRegex(@"\$\{(?<name>[A-Za-z_][A-Za-z0-9_]*):?[-+](?<value>[^{}]*)\}")]
    private static partial Regex Default();

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_.\-]{0,200}\z")]
    private static partial Regex VariableName();

    [GeneratedRegex(@"^-?[0-9]{1,40}(\.[0-9]{1,10})?\z")]
    private static partial Regex Number();

    [GeneratedRegex(@"(?i)pass|pwd|psw|secret|token|apikey|key|salt|cred|seed|mnemonic|dsn|(?<![a-z])(pw|pin)(?![a-z])|auth$")]
    private static partial Regex PasswordName();

    // Names about a secret rather than holding one.
    [GeneratedRegex(@"(?i)[_.\-](host|hostname|user|username|name|url|uri|provider|type|mode|file|path|dir|folder|location|port|id|enabled|method|backend|issuer|endpoint|server|domain|email)$")]
    private static partial Regex NotASecretName();

    [GeneratedRegex(@"(?i)timeout|length|expir|lifetime|seconds|minutes|hours|days|size|count|rounds|iterations|limit|retries|interval|duration|(?<![a-z])(ttl|port|min|max|age|len|bits)(?![a-z])")]
    private static partial Regex Measure();

    // Compose also takes "NAME: value" in a .env.
    [GeneratedRegex(@"^\s{0,200}(?:export\s{1,20})?(?<name>[A-Za-z_][A-Za-z0-9_.\-]{0,99})\s{0,20}[=:](?<value>.*)$")]
    private static partial Regex EnvLine();

    [GeneratedRegex(@"://[^/\s]{0,2000}@")]
    private static partial Regex UrlUser();

    [GeneratedRegex(@"://[^/\s:@]{0,200}:(?<password>[^\s/]{1,500})@")]
    private static partial Regex UrlPassword();

    [GeneratedRegex(@"(?i)(?:password|passwd|pwd|secret|token|apikey|api_key)=(?<password>[^;&\s""']{1,500})")]
    private static partial Regex PairPassword();
}
