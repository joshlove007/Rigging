using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>What a folder on the host looks like to the agent, which only sees it when it's mounted into it.</summary>
internal enum FolderState
{
    /// <summary>Not there, or not visible to the agent.</summary>
    Unseen,
    Empty,
    HasFiles,
    Link,
}

/// <summary>A compose file that passed, ready to write. <see cref="Env"/> holds only the variables it refers to.</summary>
internal sealed record RenderedCompose(JsonObject Model, IReadOnlyDictionary<string, string> Env, IReadOnlyList<string> Volumes)
{
    public override string ToString() => "RenderedCompose";
}

/// <summary>What the check found. <see cref="Rendered"/> is null when something is refused.</summary>
internal sealed record ComposeVerdict(
    IReadOnlyList<ComposeFinding> Findings, IReadOnlyList<ComposeServiceInfo> Services, RenderedCompose? Rendered,
    bool OpensWayIn = false);

/// <summary>
/// The agent's own check of an admin's compose file, the guard that holds even if the control plane is compromised
/// (docs/design-host-control.md A.3). It allows a list of things and refuses everything else, and what's deployed is
/// written from what was checked, never the text that came in, so Compose can't read it another way. Every variable is
/// resolved here: values that may be secret stay as references to renamed variables in the project's <c>.env</c>.
/// Messages quote the file as written, so no <c>.env</c> value appears in them.
/// </summary>
internal sealed partial class ComposePolicy
{
    internal const string VariablePrefix = "RIGGING_ENV_";
    private const int MaxServices = 30;
    private const long Gigabyte = 1024L * 1024 * 1024;

    private static readonly string[] Sockets =
        ["/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock", "/run/containerd/containerd.sock", "/var/lib/docker"];

    // Files Compose or Arcane reads from the project's own folder: an app that could write one could rewrite its deploy.
    private static readonly string[] ProjectFiles =
        ["compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml", "compose.override.yaml", "compose.override.yml",
            "docker-compose.override.yaml", "docker-compose.override.yml", "project.env"];

    // Keys that would give the app the host, or that Rigging can't check.
    private static readonly Dictionary<string, string> Refusals = new(StringComparer.Ordinal)
    {
        ["privileged"] = "`privileged` gives it full control of this computer.",
        ["cap_add"] = "`cap_add` gives it extra powers over this computer.",
        ["devices"] = "`devices` hands it hardware on this computer.",
        ["device_cgroup_rules"] = "`device_cgroup_rules` hands it hardware on this computer.",
        ["gpus"] = "`gpus` hands it this computer's graphics card.",
        ["pid"] = "`pid` lets it see and signal other programs on this computer.",
        ["ipc"] = "`ipc` lets it share memory with other programs.",
        ["uts"] = "`uts` lets it change this computer's name.",
        ["userns_mode"] = "`userns_mode` turns off user isolation.",
        ["cgroup"] = "`cgroup` moves it out of its own limits.",
        ["cgroup_parent"] = "`cgroup_parent` moves it out of its own limits.",
        ["sysctls"] = "`sysctls` changes kernel settings.",
        ["group_add"] = "`group_add` adds groups that may own things on this computer.",
        ["runtime"] = "`runtime` changes what runs the container.",
        ["volumes_from"] = "`volumes_from` reads another container's files.",
        ["build"] = "`build` makes an image here. Rigging only deploys ready-made images.",
        ["extends"] = "`extends` pulls in another file. Paste the whole service instead.",
        ["include"] = "`include` pulls in other files. Paste them into this one.",
        ["secrets"] = "`secrets` can read files on this computer. Use your .env instead.",
        ["configs"] = "`configs` can read files on this computer.",
        ["profiles"] = "`profiles` hides services. Remove it, or remove the service.",
        ["use_api_socket"] = "`use_api_socket` hands it the Docker socket: full control of this computer.",
        ["post_start"] = "`post_start` runs extra commands, possibly with full control.",
        ["pre_stop"] = "`pre_stop` runs extra commands, possibly with full control.",
        ["provider"] = "`provider` runs a plugin on this computer.",
        ["models"] = "`models` isn't something Rigging can check.",
    };

    private static readonly HashSet<string> Scalars = new(StringComparer.Ordinal)
    {
        "hostname", "domainname", "working_dir", "read_only", "stop_grace_period", "stop_signal", "init", "tty",
        "stdin_open", "mem_limit", "mem_reservation", "memswap_limit", "shm_size", "cpus", "cpu_shares", "cpuset",
        "pids_limit", "platform",
    };

    private readonly string _project;
    private readonly IReadOnlyDictionary<string, string> _env;
    private readonly IReadOnlyList<string> _folders;
    private readonly IReadOnlyList<ContainerInfo> _containers;
    private readonly Func<string, FolderState> _folder;

    private readonly List<ComposeFinding> _findings = [];
    private readonly Dictionary<string, string> _used = new(StringComparer.Ordinal);
    private readonly HashSet<string> _volumes = new(StringComparer.Ordinal);
    private readonly HashSet<string> _networks = new(StringComparer.Ordinal) { "default" };
    private readonly HashSet<string> _services = new(StringComparer.Ordinal);
    private readonly List<(string? Service, string Path, bool Writable, string Shown)> _binds = [];
    private string? _service;
    private bool _opensWayIn;

    private ComposePolicy(
        string project, IReadOnlyDictionary<string, string> env, IReadOnlyList<string> folders,
        IReadOnlyList<ContainerInfo> containers, Func<string, FolderState> folder)
    {
        _project = project;
        _env = env;
        _folders = folders;
        _containers = containers;
        _folder = folder;
    }

    /// <param name="document">The compose file as a JSON document.</param>
    /// <param name="envText">The <c>.env</c> text, possibly empty.</param>
    /// <param name="folders">The folders allowed in Settings, Container managers.</param>
    /// <param name="containers">The host's containers, for folders, ports and names already taken.</param>
    /// <param name="folder">What a folder looks like to the agent.</param>
    public static ComposeVerdict Check(
        string project, string document, string envText, IReadOnlyList<string> folders, IReadOnlyList<ContainerInfo> containers,
        Func<string, FolderState> folder)
    {
        var problems = new List<string>();
        var env = DotEnv.Parse(envText, problems);
        var policy = new ComposePolicy(project, env, folders, containers, folder);
        foreach (var problem in problems)
        {
            policy.Refuse(problem);
        }

        var services = new List<ComposeServiceInfo>();
        JsonObject? model = null;
        try
        {
            using var parsed = JsonDocument.Parse(document, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 });
            model = policy.Root(parsed.RootElement, services);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or ArgumentException)
        {
            policy.Refuse("Rigging couldn't read this compose file. Is it valid YAML, with each name only once?");
        }

        var findings = policy._findings.Distinct().OrderByDescending(f => f.Refused).ToList();
        return new(findings, services,
            model is not null && !findings.Any(f => f.Refused) ? new(model, policy._used, [.. policy._volumes]) : null,
            policy._opensWayIn);
    }

    /// <summary>A project's <c>.env</c> with the value of every variable Rigging wrote hidden.</summary>
    public static string HideVariables(string text) => WrittenVariable().Replace(text, "${name}" + SettingValue.Masked);

    private void Refuse(string text) => _findings.Add(new(true, text, _service));

    private void Warn(string text) => _findings.Add(new(false, text, _service));

    private static JsonProperty[] Properties(JsonElement element) =>
        element.ValueKind == JsonValueKind.Object ? [.. element.EnumerateObject()] : [];

    // The top level: services, and the volumes and networks they use.
    private JsonObject? Root(JsonElement root, List<ComposeServiceInfo> infos)
    {
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("services", out var services)
            || services.ValueKind != JsonValueKind.Object || !services.EnumerateObject().Any())
        {
            Refuse("There are no `services:` in this file.");
            return null;
        }

        var model = new JsonObject();
        foreach (var property in root.EnumerateObject())
        {
            // The project name comes from the form; `version` is obsolete; `x-` blocks are only for reuse in the file.
            if (property.Name is "services" or "version" or "name" || property.Name.StartsWith("x-", StringComparison.Ordinal))
            {
                continue;
            }

            if (property.Name is "volumes" or "networks")
            {
                if (property.Value.ValueKind == JsonValueKind.Null)
                {
                    continue;
                }

                if (property.Value.ValueKind != JsonValueKind.Object)
                {
                    Refuse($"`{property.Name}` should be a list of names with their settings.");
                    continue;
                }

                var group = new JsonObject();
                foreach (var item in property.Value.EnumerateObject())
                {
                    var definition = property.Name == "volumes" ? Volume(item) : Network(item);
                    if (definition is not null)
                    {
                        group[item.Name] = definition;
                    }
                }

                model[property.Name] = group;
            }
            else
            {
                Refuse(Refusals.GetValueOrDefault(property.Name)
                    ?? $"Rigging doesn't know `{Short(property.Name)}`, so it won't deploy it.");
            }
        }

        var all = services.EnumerateObject().ToList();
        if (all.Count > MaxServices)
        {
            Refuse($"That's more than {MaxServices} services.");
            return null;
        }

        _services.UnionWith(all.Select(s => s.Name));
        var rendered = new JsonObject();
        foreach (var service in all)
        {
            if (!ServiceName().IsMatch(service.Name) || !LabelPolicy.Allows("com.docker.compose.service", service.Name))
            {
                Refuse($"`{Short(service.Name)}` isn't a usable service name.");
                continue;
            }

            _service = service.Name;
            if (service.Value.ValueKind != JsonValueKind.Object)
            {
                Refuse("This service has no settings.");
            }
            else
            {
                rendered[service.Name] = Service(service, infos);
            }

            _service = null;
        }

        NestedFolders();
        model["services"] = rendered;
        return model;
    }

    // An app that can write a folder can swap anything inside it for a link to anywhere, and Docker follows the link when
    // it mounts it, so no mounted folder may sit inside one the file lets an app write.
    private void NestedFolders()
    {
        foreach (var inner in _binds)
        {
            if (_binds.Any(outer => outer.Writable && outer.Path != inner.Path && Within(inner.Path, outer.Path)))
            {
                _findings.Add(new(true,
                    $"`{inner.Shown}` is inside another folder an app can write to, which could point it anywhere. Put the folders side by side, or mount the outer one with :ro.",
                    inner.Service));
            }
        }
    }

    private JsonObject? Volume(JsonProperty volume)
    {
        if (!ResourceName().IsMatch(volume.Name))
        {
            Refuse($"`{Short(volume.Name)}` isn't a usable volume name.");
            return null;
        }

        _volumes.Add(volume.Name);
        foreach (var setting in Properties(volume.Value))
        {
            if (setting.Name == "labels" || setting.Name.StartsWith("x-", StringComparison.Ordinal)
                || (setting.Name == "driver" && setting.Value.ValueKind == JsonValueKind.String && setting.Value.GetString() == "local"))
            {
                continue;
            }

            Refuse($"Volume `{volume.Name}` uses `{Short(setting.Name)}`. Rigging only makes plain new volumes: others can reach disks, network shares or another app's data.");
        }

        return new JsonObject();
    }

    private JsonObject? Network(JsonProperty network)
    {
        if (!ResourceName().IsMatch(network.Name))
        {
            Refuse($"`{Short(network.Name)}` isn't a usable network name.");
            return null;
        }

        _networks.Add(network.Name);
        var result = new JsonObject();
        foreach (var setting in Properties(network.Value))
        {
            if (setting.Name.StartsWith("x-", StringComparison.Ordinal) || setting.Name == "labels")
            {
                continue;
            }

            if (setting.Name == "driver" && Plain(setting.Value) == "bridge")
            {
                result["driver"] = "bridge";
            }
            else if (setting.Name == "internal" && setting.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
            {
                result["internal"] = setting.Value.GetBoolean();
            }
            else
            {
                Refuse($"Network `{network.Name}` uses `{Short(setting.Name)}`. Rigging only makes private networks of the app's own: it can't join another app's.");
            }
        }

        return result;
    }

    private JsonObject Service(JsonProperty service, List<ComposeServiceInfo> infos)
    {
        var result = new JsonObject();
        var environment = new SortedDictionary<string, string>(StringComparer.Ordinal);
        var fromFile = new SortedDictionary<string, string>(StringComparer.Ordinal);
        var shownPorts = new List<string>();
        var shownVolumes = new List<string>();
        var shownImage = "";
        foreach (var property in service.Value.EnumerateObject())
        {
            var (key, value) = (property.Name, property.Value);
            if (value.ValueKind == JsonValueKind.Null && !Refusals.ContainsKey(key))
            {
                continue;
            }

            switch (key)
            {
                case "image":
                    shownImage = Plain(value) ?? "";
                    result[key] = Image(value);
                    break;
                case "command" or "entrypoint":
                    result[key] = Command(value, key);
                    break;
                case "environment":
                    Environment(value, environment);
                    break;
                case "env_file":
                    EnvFile(value, fromFile);
                    break;
                case "ports":
                    result[key] = Ports(value, shownPorts);
                    break;
                case "volumes":
                    result[key] = Mounts(value, shownVolumes);
                    break;
                case "expose" or "cap_drop" or "dns" or "dns_search" or "dns_opt":
                    result[key] = List(value, key);
                    break;
                case "tmpfs":
                    result[key] = Tmpfs(value);
                    break;
                case "restart":
                    if (Text(value, key) is { } restart)
                    {
                        if (RestartPolicy().IsMatch(restart.Resolved))
                        {
                            result[key] = restart.Value;
                        }
                        else
                        {
                            Refuse("`restart` should be no, always, unless-stopped or on-failure.");
                        }
                    }

                    break;
                case "depends_on":
                    result[key] = DependsOn(value);
                    break;
                case "healthcheck":
                    result[key] = Healthcheck(value);
                    break;
                case "labels":
                    result[key] = Labels(value);
                    break;
                case "networks":
                    result[key] = ServiceNetworks(value);
                    break;
                case "network_mode":
                    if (Text(value, key) is { } mode)
                    {
                        if (mode.Resolved is "none"
                            || (mode.Resolved.StartsWith("service:", StringComparison.Ordinal) && _services.Contains(mode.Resolved[8..])))
                        {
                            result[key] = mode.Value;
                        }
                        else
                        {
                            Refuse(mode.Resolved == "host"
                                ? "`network_mode: host` gives it this computer's whole network, including services only meant for this computer."
                                : mode.Resolved is "bridge"
                                        ? "`network_mode: bridge` puts it on Docker's shared network, with other apps' containers. Leave it out and it gets a network of its own."
                                        : $"`network_mode: {Short(mode.Raw)}` joins something outside this file.");
                        }
                    }

                    break;
                case "security_opt":
                    result[key] = SecurityOptions(value);
                    break;
                case "extra_hosts":
                    result[key] = ExtraHosts(value);
                    break;
                case "user":
                    if (Text(value, key) is { } user)
                    {
                        if (user.Resolved.Split(':')[0] is "root" or "0")
                        {
                            Warn("Runs as root inside its container.");
                        }

                        result[key] = user.Value;
                    }

                    break;
                case "container_name":
                    if (Text(value, key) is { } name)
                    {
                        if (!ServiceName().IsMatch(name.Resolved))
                        {
                            Refuse("`container_name` isn't a usable name.");
                        }
                        else if (_containers.Any(c => c.Name == name.Resolved))
                        {
                            Refuse($"A container named `{Short(name.Raw)}` already exists on this computer.");
                        }

                        result[key] = name.Value;
                    }

                    break;
                case "pull_policy":
                    if (Text(value, key) is { } pull)
                    {
                        if (pull.Resolved is "always" or "missing" or "if_not_present" or "never")
                        {
                            result[key] = pull.Value;
                        }
                        else
                        {
                            Refuse("`pull_policy` should be always, missing or never.");
                        }
                    }

                    break;
                case "logging":
                    result[key] = Logging(value);
                    break;
                case "ulimits":
                    result[key] = Tree(value, key, 2);
                    break;
                case "deploy":
                    result[key] = Deploy(value);
                    break;
                case "privileged" when value.ValueKind == JsonValueKind.False:
                    break;
                default:
                    if (Scalars.Contains(key))
                    {
                        result[key] = Scalar(value, key);
                    }
                    else if (!key.StartsWith("x-", StringComparison.Ordinal))
                    {
                        Refuse(Refusals.GetValueOrDefault(key)
                            ?? $"Rigging doesn't know `{Short(key)}`, so it won't deploy it. Take it out, or deploy this one in Arcane.");
                    }

                    break;
            }
        }

        if (shownImage.Length == 0 && !result.ContainsKey("image"))
        {
            Refuse("It has no `image`. Rigging only deploys ready-made images.");
        }

        // As Compose does: env_file first, then environment over it.
        foreach (var (name, value) in environment)
        {
            fromFile[name] = value;
        }

        if (fromFile.Count > 0)
        {
            var node = new JsonObject();
            foreach (var (name, value) in fromFile)
            {
                node[name] = value;
            }

            result["environment"] = node;
        }

        // Arcane mustn't update it behind the admin's back.
        var labels = result["labels"] as JsonObject ?? new JsonObject();
        labels["com.getarcaneapp.arcane.updater"] = "false";
        result["labels"] = labels;

        foreach (var key in result.Where(p => p.Value is null).Select(p => p.Key).ToList())
        {
            result.Remove(key);
        }

        infos.Add(new(service.Name, shownImage, shownPorts, shownVolumes));
        return result;
    }

    // A value after variables: Raw as written, Resolved as Compose would see it (for checks only), Value to write.
    private sealed record Interpolated(string Raw, string Resolved, string Value);

    private Interpolated? Text(JsonElement element, string key, bool keep = false)
    {
        var raw = Plain(element);
        if (raw is null)
        {
            Refuse($"`{Short(key)}` should be a single value.");
            return null;
        }

        return Interpolate(raw, keep);
    }

    private static string? Plain(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => element.GetString(),
        JsonValueKind.Number => element.GetRawText(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        _ => null,
    };

    private JsonNode? Scalar(JsonElement element, string key, bool keep = false) => element.ValueKind switch
    {
        JsonValueKind.True => JsonValue.Create(true),
        JsonValueKind.False => JsonValue.Create(false),
        JsonValueKind.Number when element.TryGetInt64(out var number) => JsonValue.Create(number),
        _ => Text(element, key, keep)?.Value,
    };

    /// <summary>
    /// Compose's variables, resolved from the pasted .env only. With <paramref name="keep"/>, a variable's value stays in
    /// the project's .env under a new name, so a secret is never written into the compose file.
    /// </summary>
    private Interpolated? Interpolate(string raw, bool keep)
    {
        var resolved = new StringBuilder();
        var value = new StringBuilder();
        var at = 0;
        foreach (Match match in Variable().Matches(raw))
        {
            var before = raw[at..match.Index];
            at = match.Index + match.Length;
            resolved.Append(before);
            value.Append(before);
            if (match.Value == "$$")
            {
                resolved.Append('$');
                value.Append("$$");
                continue;
            }

            var name = match.Groups["name"].Success ? match.Groups["name"].Value : match.Groups["braced"].Value;
            var op = match.Groups["op"].Value;
            var fallback = match.Groups["rest"].Value;
            if (name.Length == 0)
            {
                Refuse("A `$` in this file isn't a variable Rigging can read. Write `$$` for a dollar sign.");
                return null;
            }

            var set = _env.TryGetValue(name, out var current);
            var empty = !set || current!.Length == 0;
            string? literal = null;
            switch (op)
            {
                case ":-" when empty:
                case "-" when !set:
                    literal = fallback;
                    break;
                case ":+":
                    literal = empty ? "" : fallback;
                    break;
                case "+":
                    literal = set ? fallback : "";
                    break;
                case ":?" when empty:
                case "?" when !set:
                case "" when !set:
                    Refuse($"`{name}` is used but isn't in your .env.");
                    return null;
            }

            if (literal is not null)
            {
                resolved.Append(literal);
                value.Append(literal.Replace("$", "$$", StringComparison.Ordinal));
                continue;
            }

            resolved.Append(current);
            if (keep)
            {
                _used[VariablePrefix + name] = current!;
                value.Append("${").Append(VariablePrefix).Append(name).Append('}');
            }
            else
            {
                value.Append(current!.Replace("$", "$$", StringComparison.Ordinal));
            }
        }

        resolved.Append(raw[at..]);
        value.Append(raw[at..]);
        return new(raw, resolved.ToString(), value.ToString());
    }

    private JsonNode? Image(JsonElement element)
    {
        if (Text(element, "image") is not { } image)
        {
            return null;
        }

        if (!ImageReference().IsMatch(image.Resolved))
        {
            Refuse($"`{Short(image.Raw)}` isn't an image name.");
            return null;
        }

        var name = image.Resolved[(image.Resolved.LastIndexOf('/') + 1)..];
        if (!image.Resolved.Contains('@', StringComparison.Ordinal)
            && (!name.Contains(':', StringComparison.Ordinal) || name.EndsWith(":latest", StringComparison.Ordinal)))
        {
            Warn($"`{Short(image.Raw)}` has no fixed version, so what you get can change.");
        }

        if (IsTunnelImage(image.Resolved))
        {
            _opensWayIn = true;
            Warn($"`{Short(image.Raw)}` can open a way into your network from the internet, without your router.");
        }

        return image.Value;
    }

    private JsonNode? Command(JsonElement element, string key) =>
        element.ValueKind == JsonValueKind.Array
            ? Nodes(element.EnumerateArray().Select(e => (JsonNode?)Text(e, key, keep: true)?.Value))
            : Text(element, key, keep: true)?.Value;

    private static JsonArray Nodes(IEnumerable<JsonNode?> items) => new([.. items.Where(i => i is not null)]);

    private JsonArray? List(JsonElement element, string key) =>
        element.ValueKind == JsonValueKind.Array
            ? Nodes(element.EnumerateArray().Select(e => (JsonNode?)Text(e, key)?.Value))
            : Text(element, key) is { } one ? Nodes([one.Value]) : null;

    private void Environment(JsonElement element, SortedDictionary<string, string> environment)
    {
        void Add(string name, JsonElement? value, string? text)
        {
            if (!VariableName().IsMatch(name))
            {
                Refuse("`environment` has a name Rigging can't pass on.");
                return;
            }

            if (value is { ValueKind: not JsonValueKind.Null } given)
            {
                if (Text(given, "environment", keep: true) is { } set)
                {
                    environment[name] = set.Value;
                }
            }
            else if (text is not null)
            {
                if (Interpolate(text, keep: true) is { } set)
                {
                    environment[name] = set.Value;
                }
            }
            else if (_env.TryGetValue(name, out var current))
            {
                _used[VariablePrefix + name] = current;
                environment[name] = "${" + VariablePrefix + name + "}";
            }
            else
            {
                // Compose would take it from whatever the manager has in its own environment.
                Refuse($"`{name}` in `environment` has no value. Give it one, or put it in your .env.");
            }
        }

        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var property in element.EnumerateObject())
            {
                Add(property.Name, property.Value, null);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                if (Plain(item) is not { } entry)
                {
                    Refuse("`environment` should be NAME=value lines.");
                    continue;
                }

                var equals = entry.IndexOf('=', StringComparison.Ordinal);
                Add(equals < 0 ? entry : entry[..equals], null, equals < 0 ? null : entry[(equals + 1)..]);
            }
        }
        else
        {
            Refuse("`environment` should be NAME=value lines.");
        }
    }

    private void EnvFile(JsonElement element, SortedDictionary<string, string> environment)
    {
        var items = element.ValueKind == JsonValueKind.Array ? element.EnumerateArray().ToList() : [element];
        foreach (var item in items)
        {
            var path = item.ValueKind == JsonValueKind.Object && item.TryGetProperty("path", out var p) ? Plain(p) : Plain(item);
            if (path is not (".env" or "./.env") || (item.ValueKind == JsonValueKind.Object && Properties(item).Any(s => s.Name is not ("path" or "required"))))
            {
                Refuse("`env_file` names a file Rigging doesn't have. It only has the .env you paste here: use `.env`.");
                continue;
            }

            foreach (var (name, value) in _env)
            {
                _used[VariablePrefix + name] = value;
                environment[name] = "${" + VariablePrefix + name + "}";
            }
        }
    }

    private JsonArray? Ports(JsonElement element, List<string> shown)
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            Refuse("`ports` should be a list.");
            return null;
        }

        var result = new JsonArray();
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.Object)
            {
                var port = new JsonObject();
                var parts = new Dictionary<string, Interpolated>(StringComparer.Ordinal);
                foreach (var setting in item.EnumerateObject())
                {
                    if (setting.Name is not ("target" or "published" or "protocol" or "host_ip" or "mode" or "name" or "app_protocol"))
                    {
                        Refuse($"A port uses `{Short(setting.Name)}`, which Rigging doesn't know.");
                    }
                    else if (Text(setting.Value, "ports") is { } text)
                    {
                        parts[setting.Name] = text;
                        port[setting.Name] = setting.Name == "target" && int.TryParse(text.Resolved, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
                            ? JsonValue.Create(n)
                            : JsonValue.Create(text.Value);
                    }
                }

                var target = parts.GetValueOrDefault("target")?.Resolved;
                if (target is null || !PortRange().IsMatch(target))
                {
                    Refuse("A port is missing its container port (`target`).");
                    continue;
                }

                var published = parts.GetValueOrDefault("published");
                shown.Add($"{published?.Raw ?? "(any)"}:{parts["target"].Raw}");
                Publish(published?.Resolved, parts.GetValueOrDefault("host_ip")?.Resolved,
                    parts.GetValueOrDefault("protocol")?.Resolved ?? "tcp", published?.Raw ?? "a port Docker picks");
                result.Add(port);
                continue;
            }

            if (Text(item, "ports") is not { } value)
            {
                continue;
            }

            if (PortShort().Match(value.Resolved) is not { Success: true } match)
            {
                Refuse($"`{Short(value.Raw)}` isn't a port Rigging can read, such as 8080:80.");
                continue;
            }

            shown.Add(Short(value.Raw));
            Publish(match.Groups["host"].Value, match.Groups["ip"].Value.Trim('[', ']'),
                match.Groups["protocol"] is { Success: true } protocol ? protocol.Value : "tcp", value.Raw);
            result.Add((JsonNode?)value.Value);
        }

        return result;
    }

    private void Publish(string? host, string? address, string protocol, string shown)
    {
        var local = address is "::1" || address?.StartsWith("127.", StringComparison.Ordinal) == true;
        if (int.TryParse(host, NumberStyles.None, CultureInfo.InvariantCulture, out var port)
            && _containers.FirstOrDefault(c => c.Ports.Any(p => p.HostPort == port && string.Equals(p.Protocol, protocol, StringComparison.OrdinalIgnoreCase)))
                is { } taken)
        {
            Refuse($"Port `{Short(shown)}` is already used on this computer by {ReadCommands.TerminalSafe(taken.Name)}. Change the number on the left.");
        }

        if (!local)
        {
            Warn($"Port `{Short(shown)}` is open to everyone on your network.");
        }
    }

    private JsonArray? Mounts(JsonElement element, List<string> shown)
    {
        if (element.ValueKind != JsonValueKind.Array)
        {
            Refuse("`volumes` should be a list.");
            return null;
        }

        var result = new JsonArray();
        foreach (var item in element.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.Object)
            {
                var mount = LongMount(item, shown);
                if (mount is not null)
                {
                    result.Add((JsonNode)mount);
                }

                continue;
            }

            if (Text(item, "volumes") is not { } value)
            {
                continue;
            }

            shown.Add(Short(value.Raw));
            var parts = value.Resolved.Split(':');
            var source = parts.Length == 1 ? null : parts[0];
            var target = parts.Length == 1 ? parts[0] : parts[1];
            if (parts.Length > 3 || (parts.Length == 3 && parts[2] is not ("ro" or "rw")))
            {
                Refuse($"`{Short(value.Raw)}`: only `:ro` or `:rw` can follow the folder in the app.");
                continue;
            }

            Target(target, value.Raw);
            if (source is not null)
            {
                if (source.StartsWith('/') || source.StartsWith('.') || source.StartsWith('~'))
                {
                    Bind(source, value.Raw.Split(':')[0], parts.Length == 3 && parts[2] == "ro");
                }
                else
                {
                    Named(source);
                }
            }

            result.Add((JsonNode?)value.Value);
        }

        return result;
    }

    private JsonObject? LongMount(JsonElement item, List<string> shown)
    {
        var mount = new JsonObject();
        string? type = null;
        Interpolated? source = null, target = null;
        foreach (var setting in item.EnumerateObject())
        {
            switch (setting.Name)
            {
                case "type":
                    type = Text(setting.Value, "type")?.Resolved;
                    mount["type"] = type;
                    break;
                case "source":
                    source = Text(setting.Value, "source");
                    mount["source"] = source?.Value;
                    break;
                case "target":
                    target = Text(setting.Value, "target");
                    mount["target"] = target?.Value;
                    break;
                case "read_only":
                    mount["read_only"] = Scalar(setting.Value, "read_only");
                    break;
                case "consistency":
                    break;
                case "bind" when Properties(setting.Value).All(s => s.Name == "create_host_path"):
                    mount["bind"] = Tree(setting.Value, "bind", 1);
                    break;
                case "volume" when Properties(setting.Value).All(s => s.Name == "nocopy"):
                    mount["volume"] = Tree(setting.Value, "volume", 1);
                    break;
                case "tmpfs" when Properties(setting.Value).All(s => s.Name is "size" or "mode"):
                    if (setting.Value.TryGetProperty("size", out var size))
                    {
                        Size(Plain(size));
                    }

                    mount["tmpfs"] = Tree(setting.Value, "tmpfs", 1);
                    break;
                default:
                    Refuse($"A volume uses `{Short(setting.Name)}` in a way Rigging doesn't allow.");
                    break;
            }
        }

        shown.Add($"{Short(source?.Raw ?? type ?? "")}:{Short(target?.Raw ?? "")}");
        Target(target?.Resolved, target?.Raw ?? "");
        if (type == "bind")
        {
            if (source is null)
            {
                Refuse("A folder mount has no `source`.");
            }
            else
            {
                Bind(source.Resolved, source.Raw, mount["read_only"] is JsonValue only && only.ToString() == "true");
            }
        }
        else if (type == "volume")
        {
            if (source is not null)
            {
                Named(source.Resolved);
            }
        }
        else if (type != "tmpfs")
        {
            Refuse("A volume's `type` should be volume, bind or tmpfs.");
        }
        else if (source is not null)
        {
            Refuse("A tmpfs mount takes no `source`.");
        }

        return mount;
    }

    private void Target(string? target, string shown)
    {
        if (target is null || !target.StartsWith('/') || target.Contains(':', StringComparison.Ordinal)
            || ContainerMapper.NormalizePath(target) == "/")
        {
            Refuse($"`{Short(shown)}` should say where in the app it goes, as a full path such as /data.");
        }
    }

    private void Named(string name)
    {
        if (!_volumes.Contains(name))
        {
            Refuse($"`{Short(name)}` isn't listed under `volumes:` at the bottom of the file. Add it there.");
        }
    }

    // A folder on the host. Only the app's own: inside an allowed folder under the project's name, or Arcane's folder for
    // this project, and nothing another container uses.
    private void Bind(string source, string shown, bool readOnly)
    {
        shown = Short(shown);
        if (source.StartsWith("./", StringComparison.Ordinal))
        {
            var segments = source[2..].Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length == 0 || segments.Any(s => s is "." or "..") || segments[0].StartsWith('.')
                || ProjectFiles.Contains(segments[0], StringComparer.OrdinalIgnoreCase))
            {
                Refuse($"`{shown}`: use a sub-folder such as ./data, so the app can't rewrite the files it's deployed from.");
            }
            else
            {
                Warn($"`{shown}` is kept in Arcane's own folder for this project.");
                _binds.Add((_service, "./" + string.Join('/', segments), !readOnly, shown));
            }

            return;
        }

        if (!source.StartsWith('/'))
        {
            Refuse($"`{shown}`: use a full path, a sub-folder such as ./data, or a named volume.");
            return;
        }

        var path = ContainerMapper.NormalizePath(source);
        if (path != source.TrimEnd('/') && !(path == "/" && source == "/"))
        {
            Refuse($"`{shown}`: write the folder without `..`, `.` or double slashes.");
            return;
        }

        if (Sockets.Any(socket => Within(socket, path) || Within(path, socket)))
        {
            Refuse($"`{shown}` reaches Docker itself, which is full control of this computer.");
            return;
        }

        var root = _folders.Select(f => f.TrimEnd('/')).FirstOrDefault(f => Within(path, $"{f}/{_project}"));
        if (root is null)
        {
            Refuse(_folders.Count == 0
                ? $"`{shown}`: no folder on this computer is allowed yet. Use a named volume, or allow a folder in Settings, Container managers, and use a sub-folder named {_project} in it."
                : $"`{shown}`: this app may only use its own folder, {_folders[0].TrimEnd('/')}/{_project}, or a named volume. Allowed folders are in Settings, Container managers.");
            return;
        }

        var own = $"{root}/{_project}";
        var users = _containers.Where(c => c.Mounts.Any(m => m.Source is { } used && ContainerMapper.NormalizePath(used) is { } other
            && (Within(other, path) || (Within(path, other) && other.Length > root.Length && other.StartsWith(root + "/", StringComparison.Ordinal)))));
        if (users.FirstOrDefault() is { } user)
        {
            Refuse($"`{shown}` is already used by {ReadCommands.TerminalSafe(user.Name)}. Each app gets its own folder.");
            return;
        }

        _binds.Add((_service, path, !readOnly, shown));
        if (_folder(root) == FolderState.Unseen)
        {
            Refuse($"`{shown}`: Rigging's agent can't see {root}, so it can't check the folder. Mount it read-only into the agent at the same path, or use a named volume.");
            return;
        }

        switch (_folder(own))
        {
            case FolderState.HasFiles:
                Refuse($"`{shown}`: the folder {own} already has files in it, maybe another app's. Pick another project name, or move them.");
                break;
            case FolderState.Link:
                Refuse($"`{shown}`: the folder {own} is a link to somewhere else.");
                break;
        }
    }

    // Whether path is the folder or something inside it.
    private static bool Within(string path, string folder) =>
        path == folder || path.StartsWith(folder.TrimEnd('/') + "/", StringComparison.Ordinal);

    private JsonArray? Tmpfs(JsonElement element)
    {
        var result = List(element, "tmpfs");
        foreach (var item in result ?? [])
        {
            var parts = item!.GetValue<string>().Split(':', 2);
            Target(parts[0], parts[0]);
            foreach (var option in parts.Length > 1 ? parts[1].Split(',') : [])
            {
                if (option.StartsWith("size=", StringComparison.Ordinal))
                {
                    Size(option[5..]);
                }
                else if (!option.StartsWith("mode=", StringComparison.Ordinal) && option is not ("ro" or "rw" or "noexec" or "nosuid" or "nodev"))
                {
                    Refuse("`tmpfs` has an option Rigging doesn't know.");
                }
            }
        }

        return result;
    }

    private void Size(string? size)
    {
        if (size is null || SizeValue().Match(size) is not { Success: true } match
            || !long.TryParse(match.Groups["number"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            || number > Gigabyte / (match.Groups["unit"].Value.ToLowerInvariant() switch
            {
                "k" or "kb" => 1024L,
                "m" or "mb" => 1024L * 1024,
                "g" or "gb" => Gigabyte,
                _ => 1L,
            }))
        {
            Refuse("A tmpfs (memory) folder may be at most 1 GB.");
        }
    }

    private JsonObject? DependsOn(JsonElement element)
    {
        var result = new JsonObject();
        void Add(string? name, JsonNode settings)
        {
            if (name is null || !_services.Contains(name))
            {
                Refuse("`depends_on` names a service that isn't in this file.");
            }
            else
            {
                result[name] = settings;
            }
        }

        static JsonObject Started() => new() { ["condition"] = "service_started" };

        if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
            {
                Add(Plain(item), Started());
            }
        }
        else if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (var item in element.EnumerateObject())
            {
                var settings = Started();
                foreach (var setting in Properties(item.Value))
                {
                    if (setting.Name == "condition" && Plain(setting.Value) is "service_started" or "service_healthy" or "service_completed_successfully")
                    {
                        settings["condition"] = Plain(setting.Value);
                    }
                    else if (setting.Name is "restart" or "required" && setting.Value.ValueKind is JsonValueKind.True or JsonValueKind.False)
                    {
                        settings[setting.Name] = setting.Value.GetBoolean();
                    }
                    else
                    {
                        Refuse("`depends_on` has a setting Rigging doesn't know.");
                    }
                }

                Add(item.Name, settings);
            }
        }
        else
        {
            Refuse("`depends_on` should be a list of services.");
        }

        return result;
    }

    private JsonObject Healthcheck(JsonElement element)
    {
        var result = new JsonObject();
        if (element.ValueKind != JsonValueKind.Object)
        {
            Refuse("`healthcheck` should have settings.");
        }

        foreach (var setting in Properties(element))
        {
            switch (setting.Name)
            {
                case "test":
                    result["test"] = Command(setting.Value, "test");
                    break;
                case "interval" or "timeout" or "retries" or "start_period" or "start_interval" or "disable":
                    result[setting.Name] = Scalar(setting.Value, setting.Name);
                    break;
                default:
                    Refuse("`healthcheck` has a setting Rigging doesn't know.");
                    break;
            }
        }

        return result;
    }

    private JsonObject Labels(JsonElement element)
    {
        var entries = element.ValueKind == JsonValueKind.Object
            ? element.EnumerateObject().Select(p => (p.Name, Value: Plain(p.Value) ?? ""))
            : element.ValueKind == JsonValueKind.Array
                ? element.EnumerateArray().Select(e => Plain(e) ?? "").Select(e => e.Split('=', 2)).Select(p => (Name: p[0], Value: p.Length > 1 ? p[1] : ""))
                : [];
        var result = new JsonObject();
        foreach (var (name, value) in entries)
        {
            if (!LabelName().IsMatch(name))
            {
                Refuse("`labels` has a name Rigging can't pass on.");
                continue;
            }

            if (name.StartsWith("com.docker.", StringComparison.OrdinalIgnoreCase) || name.StartsWith("io.rigging.", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("com.getarcaneapp.", StringComparison.OrdinalIgnoreCase))
            {
                Refuse($"The label `{Short(name)}` is one Docker, Arcane or Rigging relies on.");
                continue;
            }

            if (name.StartsWith("traefik.", StringComparison.OrdinalIgnoreCase))
            {
                Warn("Its `traefik.` labels can publish it through Traefik, without Rigging.");
            }

            if (Interpolate(value, keep: true) is { } text)
            {
                result[name] = text.Value;
            }
        }

        return result;
    }

    private JsonObject? ServiceNetworks(JsonElement element)
    {
        var result = new JsonObject();
        var entries = element.ValueKind == JsonValueKind.Object
            ? element.EnumerateObject().Select(p => (p.Name, Settings: p.Value))
            : element.ValueKind == JsonValueKind.Array
                ? element.EnumerateArray().Select(e => (Name: Plain(e) ?? "", Settings: default(JsonElement)))
                : [];
        foreach (var (name, settings) in entries)
        {
            if (!_networks.Contains(name))
            {
                Refuse($"Network `{Short(name)}` isn't listed under `networks:` at the bottom of the file.");
                continue;
            }

            var network = new JsonObject();
            foreach (var setting in Properties(settings))
            {
                if (setting.Name == "aliases" && setting.Value.ValueKind == JsonValueKind.Array)
                {
                    network["aliases"] = List(setting.Value, "aliases");
                }
                else
                {
                    Refuse($"A network setting `{Short(setting.Name)}` isn't one Rigging allows.");
                }
            }

            result[name] = network;
        }

        return result.Count == 0 ? null : result;
    }

    private JsonArray SecurityOptions(JsonElement element)
    {
        var result = new JsonArray();
        foreach (var item in element.ValueKind == JsonValueKind.Array ? element.EnumerateArray().ToList() : [element])
        {
            if (Plain(item) is "no-new-privileges" or "no-new-privileges:true" or "no-new-privileges=true")
            {
                result.Add((JsonNode?)"no-new-privileges:true");
            }
            else
            {
                Refuse("`security_opt` turns off one of Docker's safety features. Only `no-new-privileges` is allowed.");
            }
        }

        return result;
    }

    private JsonArray ExtraHosts(JsonElement element)
    {
        var entries = element.ValueKind == JsonValueKind.Object
            ? element.EnumerateObject().Select(p => $"{p.Name}:{Plain(p.Value)}").ToList()
            : element.ValueKind == JsonValueKind.Array ? element.EnumerateArray().Select(e => Plain(e) ?? "").ToList() : [];
        var result = new JsonArray();
        foreach (var entry in entries)
        {
            if (Interpolate(entry, keep: false) is not { } text)
            {
                continue;
            }

            if (text.Resolved.Contains("host-gateway", StringComparison.Ordinal))
            {
                Warn("It can reach services running on this computer (`host-gateway`).");
            }

            result.Add((JsonNode?)text.Value);
        }

        return result;
    }

    private JsonObject Logging(JsonElement element)
    {
        var result = new JsonObject();
        foreach (var setting in Properties(element))
        {
            if (setting.Name == "driver" && Plain(setting.Value) is "json-file" or "local" or "none")
            {
                result["driver"] = Plain(setting.Value);
            }
            else if (setting.Name == "options" && Properties(setting.Value).All(o => o.Name is "max-size" or "max-file" or "compress" or "tag" or "mode"))
            {
                result["options"] = Tree(setting.Value, "options", 1);
            }
            else
            {
                Refuse("`logging` may only keep logs on this computer (json-file or local), with their size limits.");
            }
        }

        return result;
    }

    private JsonObject Deploy(JsonElement element)
    {
        var result = new JsonObject();
        foreach (var setting in Properties(element))
        {
            if (setting.Name == "resources" && setting.Value.ValueKind == JsonValueKind.Object
                && setting.Value.EnumerateObject().All(kind => kind.Name is "limits" or "reservations"
                    && Properties(kind.Value).All(limit => limit.Name is "cpus" or "memory" or "pids")))
            {
                result["resources"] = Tree(setting.Value, "resources", 2);
            }
            else if (setting.Name == "restart_policy" && Properties(setting.Value).All(p => p.Name is "condition" or "delay" or "max_attempts" or "window"))
            {
                result["restart_policy"] = Tree(setting.Value, "restart_policy", 1);
            }
            else
            {
                Refuse($"`deploy` uses `{Short(setting.Name)}`. Only CPU and memory limits and `restart_policy` are allowed.");
            }
        }

        return result;
    }

    // A small block of plain values, such as limits, to the given depth.
    private JsonNode? Tree(JsonElement element, string key, int depth)
    {
        if (depth == 0 || element.ValueKind != JsonValueKind.Object)
        {
            return Scalar(element, key);
        }

        var result = new JsonObject();
        foreach (var property in element.EnumerateObject())
        {
            if (!LabelName().IsMatch(property.Name))
            {
                Refuse($"`{Short(key)}` has a name Rigging can't pass on.");
                continue;
            }

            result[property.Name] = Tree(property.Value, key, depth - 1);
        }

        return result;
    }

    // A piece of the file to show in a message: short, on one line, and safe in a terminal.
    private static string Short(string text)
    {
        text = ReadCommands.TerminalSafe(text);
        return text.Length <= 80 ? text : text[..80] + "…";
    }

    // $$, $NAME, or ${NAME}, ${NAME:-x}, ${NAME-x}, ${NAME:?x}, ${NAME?x}, ${NAME:+x}, ${NAME+x}. Anything else after a $,
    // and a $ or a brace inside the default, leaves the name empty, which is refused.
    [GeneratedRegex(@"\$\$|\$(?<name>[A-Za-z_][A-Za-z0-9_]*)|\$\{(?<braced>[A-Za-z_][A-Za-z0-9_]*)(?:(?<op>:?[-?+])(?<rest>[^${}]*))?\}|\$")]
    private static partial Regex Variable();

    [GeneratedRegex(@"(?m)^(?<name>\s*" + VariablePrefix + @"[A-Za-z0-9_]*=).*")]
    private static partial Regex WrittenVariable();

    [GeneratedRegex(@"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}\z")]
    private static partial Regex ServiceName();

    [GeneratedRegex(@"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}\z")]
    private static partial Regex ResourceName();

    [GeneratedRegex(@"^[A-Za-z_][A-Za-z0-9_.-]{0,199}\z")]
    private static partial Regex VariableName();

    [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}\z")]
    private static partial Regex LabelName();

    // Tunnel and remote-access clients, by the image's repository. A renamed or re-tagged copy gets past this.
    private static bool IsTunnelImage(string image)
    {
        var repository = image.Split('@')[0];
        var colon = repository.IndexOf(':', repository.LastIndexOf('/') + 1);
        return TunnelImage().IsMatch(colon < 0 ? repository : repository[..colon]);
    }

    [GeneratedRegex(
        @"cloudflared|cloudflare-?tunnel|tailscale|ngrok|zerotier|netbird|twingate|(^|/)(frp|frpc|frps|chisel|newt|olm|zrok|playit|playit-agent|netclient|rathole|inlets|bore|boringproxy|localtunnel|warp|cloudflare-warp)($|/)",
        RegexOptions.IgnoreCase)]
    private static partial Regex TunnelImage();

    [GeneratedRegex(@"^[a-z0-9][a-zA-Z0-9._/:@-]{0,254}\z")]
    private static partial Regex ImageReference();

    [GeneratedRegex(@"^(no|always|unless-stopped|on-failure(:[0-9]{1,6})?)\z")]
    private static partial Regex RestartPolicy();

    [GeneratedRegex(@"^[0-9]{1,5}(-[0-9]{1,5})?\z")]
    private static partial Regex PortRange();

    [GeneratedRegex(@"^(?:(?:(?<ip>\[[0-9a-fA-F:.]+\]|[0-9]{1,3}(?:\.[0-9]{1,3}){3}):)?(?<host>[0-9]{1,5}(?:-[0-9]{1,5})?)?:)?[0-9]{1,5}(?:-[0-9]{1,5})?(?:/(?<protocol>tcp|udp|sctp))?\z")]
    private static partial Regex PortShort();

    [GeneratedRegex(@"^(?<number>[0-9]{1,12})(?<unit>[bBkKmMgG]?[bB]?)\z")]
    private static partial Regex SizeValue();
}
