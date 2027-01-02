using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary>What one service of the rendered config says, for choosing and checking what an update recreates.</summary>
/// <param name="Image">The image as the files name it, or null.</param>
/// <param name="Joins">Services whose network or IPC it joins.</param>
/// <param name="Replicas">How many containers the files ask for.</param>
/// <param name="Needs">What it needs first.</param>
internal sealed record RenderedService(string Name, string? Image, IReadOnlyList<string> Joins, int Replicas, IReadOnlyList<Dependency> Needs);

/// <summary>One thing a service mounts: a host folder, a named volume, or (with neither) one Docker names itself.</summary>
internal sealed record RenderedMount(string Target, string? Folder, string? Volume, bool ReadOnly = false);

/// <summary>What Compose is given to recreate the chosen services, or why it can't be given anything.</summary>
internal sealed record UpdateTarget(
    string? Json, IReadOnlyList<string> Problems,
    IReadOnlyDictionary<string, IReadOnlyList<RenderedMount>> Mounts,
    IReadOnlyDictionary<string, IReadOnlyList<string>> Networks)
{
    // The config holds the project's settings, secrets among them.
    public override string ToString() => nameof(UpdateTarget);
}

/// <summary>
/// The agent's check of what Compose made of a project's files (<c>docker compose config</c>), and what it hands back to
/// Compose (docs/design-host-control.md A.3). What's applied is written from what was checked, never the files again, so
/// nothing changed in them meanwhile reaches Docker. It allows a list of things and refuses everything else, and keeps
/// Compose's hands off what already exists: volumes and networks are marked external, so Compose can't remake one, and
/// services that aren't being recreated are left as empty stand-ins it's never asked to start. An image's own
/// <c>VOLUME</c> can still give a container an unnamed one.
/// Inside a service's volumes, networks and deploy settings, too, only listed keys are let through.
/// Messages name keys, services, folders and variables, never a value.
/// </summary>
internal static partial class UpdateDocument
{
    private const long MaxTmpfs = 1024L * 1024 * 1024;
    private const int MaxBytes = 2 * 1024 * 1024;

    // A service may use these. Anything else (privileged, devices, added capabilities, host namespaces, build, another
    // platform than the host's own, which pulls don't ask for, and any key a newer Compose adds) is refused until it's
    // looked at.
    private static readonly HashSet<string> Allowed = new(StringComparer.Ordinal)
    {
        "attach", "cap_drop", "command", "container_name", "cpu_count", "cpu_percent", "cpu_period",
        "cpu_quota", "cpu_shares", "cpus", "cpuset", "depends_on", "deploy", "dns", "dns_opt", "dns_search", "domainname",
        "entrypoint", "environment", "expose", "extra_hosts", "healthcheck", "hostname", "image", "init", "ipc", "labels",
        "links", "logging", "mac_address", "mem_limit", "mem_reservation", "mem_swappiness", "memswap_limit",
        "network_mode", "networks", "pids_limit", "ports", "privileged", "profiles", "pull_policy", "read_only",
        "restart", "scale", "security_opt", "shm_size", "stdin_open", "stop_grace_period", "stop_signal", "tmpfs", "tty",
        "ulimits", "user", "volumes", "working_dir",
    };

    // The keys let through inside a mount, a network attachment and "deploy", as compose-go 2.17 and 2.18 name them.
    private static readonly HashSet<string> MountKeys = new(StringComparer.Ordinal)
    {
        "bind", "consistency", "read_only", "source", "target", "tmpfs", "type", "volume",
    };

    private static readonly HashSet<string> BindKeys = new(StringComparer.Ordinal) { "create_host_path", "propagation", "recursive", "selinux" };
    private static readonly HashSet<string> VolumeKeys = new(StringComparer.Ordinal) { "labels", "nocopy" };
    private static readonly HashSet<string> TmpfsKeys = new(StringComparer.Ordinal) { "mode", "size" };

    private static readonly HashSet<string> AttachmentKeys = new(StringComparer.Ordinal)
    {
        "aliases", "gw_priority", "interface_name", "ipv4_address", "ipv6_address", "link_local_ips", "mac_address", "priority",
        "use_service_name_alias",
    };

    // Swarm's own, which Compose doesn't act on here: left out of what it's given rather than refused.
    private static readonly HashSet<string> SwarmKeys = new(StringComparer.Ordinal)
    {
        "endpoint_mode", "labels", "mode", "placement", "rollback_config", "update_config",
    };

    private static readonly HashSet<string> DeployKeys = new(StringComparer.Ordinal) { "replicas", "resources", "restart_policy" };
    private static readonly HashSet<string> ResourceKeys = new(StringComparer.Ordinal) { "limits", "reservations" };
    private static readonly HashSet<string> AmountKeys = new(StringComparer.Ordinal) { "cpus", "memory", "pids" };
    private static readonly HashSet<string> RestartKeys = new(StringComparer.Ordinal) { "condition", "delay", "max_attempts", "window" };

    /// <summary>The services of a rendered config, or null with why when it can't be read.</summary>
    public static (IReadOnlyList<RenderedService>? Services, string? Problem) Services(string rendered)
    {
        if (Parse(rendered) is not { } root || root["services"] is not JsonObject services)
        {
            return (null, "Compose didn't say what the project is made of.");
        }

        var list = new List<RenderedService>();
        foreach (var (name, node) in services)
        {
            if (node is not JsonObject service)
            {
                return (null, $"{name} has no settings.");
            }

            var joins = new[] { Text(service["network_mode"]), Text(service["ipc"]) }
                .Where(m => m?.StartsWith("service:", StringComparison.Ordinal) == true)
                .Select(m => m!["service:".Length..]).Distinct(StringComparer.Ordinal).ToList();
            var replicas = Number(service["scale"]) ?? Number((service["deploy"] as JsonObject)?["replicas"]) ?? 1;
            if (Needs(service) is not { } needs)
            {
                return (null, $"{name} has dependencies Rigging can't read.");
            }

            list.Add(new RenderedService(name, Text(service["image"]), joins, (int)Math.Clamp(replicas, 0, int.MaxValue), needs));
        }

        return (list, null);
    }

    /// <summary>
    /// The config to recreate <paramref name="images"/>'s services with, each on the image given for it.
    /// </summary>
    /// <param name="folders">The host folders the project mounted when adopted: no others.</param>
    /// <param name="volumes">The volumes it mounted when adopted: no others.</param>
    /// <param name="hostNetworks">The networks the host has now: none is made.</param>
    /// <param name="labels">Rigging's own labels for the new containers.</param>
    public static UpdateTarget Build(
        string rendered, IReadOnlyDictionary<string, string> images, IReadOnlyList<string> folders, IReadOnlyList<string> volumes,
        IReadOnlySet<string> hostNetworks, IReadOnlyDictionary<string, string> labels, IReadOnlyDictionary<string, string>? follows = null)
    {
        var problems = new List<string>();
        var mounts = new Dictionary<string, IReadOnlyList<RenderedMount>>(StringComparer.Ordinal);
        var networks = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        UpdateTarget Fail() => new(null, problems.Distinct().ToList(), mounts, networks);
        if (Parse(rendered) is not { } root || root["services"] is not JsonObject services)
        {
            problems.Add("Compose didn't say what the project is made of.");
            return Fail();
        }

        foreach (var (key, value) in root)
        {
            if (key is not ("name" or "services" or "volumes" or "networks") && !key.StartsWith("x-", StringComparison.Ordinal)
                && value is not null && value is not JsonObject { Count: 0 })
            {
                problems.Add($"The project uses top-level \"{Short(key)}\".");
            }
        }

        var topVolumes = root["volumes"] as JsonObject ?? [];
        var topNetworks = root["networks"] as JsonObject ?? [];
        var usedVolumes = new JsonObject();
        var usedNetworks = new JsonObject();
        var result = new JsonObject();
        foreach (var (name, node) in services)
        {
            if (node is not JsonObject service)
            {
                problems.Add($"{name} has no settings.");
                continue;
            }

            if (!images.TryGetValue(name, out var image))
            {
                // Never asked for, so never made: it only has to exist for what names it.
                result[name] = new JsonObject { ["image"] = Text(service["image"]) ?? "rigging-not-updated", ["network_mode"] = "none" };
                continue;
            }

            var copy = new JsonObject();
            var mounted = new List<RenderedMount>();
            var joined = new List<string>();
            foreach (var (key, value) in service)
            {
                if (key.StartsWith("x-", StringComparison.Ordinal) || key == "develop")
                {
                    continue;
                }

                if (key == "build")
                {
                    problems.Add($"{name} builds its image on this host.");
                    continue;
                }

                if (!Allowed.Contains(key))
                {
                    problems.Add($"{name} uses \"{Short(key)}\".");
                    continue;
                }

                // pull_policy could ask for a pull or a build; what's pulled is decided here.
                if (key is not ("pull_policy" or "deploy") && value is not null)
                {
                    copy[key] = value.DeepClone();
                }
                else if (key is "command" or "entrypoint")
                {
                    copy[key] = null;
                }
            }

            if (service["privileged"] is JsonValue privileged && !(privileged.TryGetValue(out bool on) && !on))
            {
                problems.Add($"{name} uses \"privileged\".");
            }

            foreach (var option in Items(service["security_opt"]))
            {
                if (Text(option) is not ("no-new-privileges" or "no-new-privileges:true" or "no-new-privileges=true"))
                {
                    problems.Add($"{name} changes its security profile (security_opt).");
                }
            }

            if (Text(service["network_mode"]) is { } mode && mode is not ("bridge" or "none")
                && !(mode.StartsWith("service:", StringComparison.Ordinal) && services.ContainsKey(mode["service:".Length..])))
            {
                problems.Add($"{name} uses network_mode {Short(mode)}.");
            }

            if (Text(service["ipc"]) is { } ipc && ipc is not ("private" or "shareable")
                && !(ipc.StartsWith("service:", StringComparison.Ordinal) && services.ContainsKey(ipc["service:".Length..])))
            {
                problems.Add($"{name} shares memory outside the project (ipc).");
            }

            if (Deploy(name, service["deploy"], problems) is { Count: > 0 } deploy)
            {
                copy["deploy"] = deploy;
            }

            if (service["environment"] is JsonObject environment)
            {
                foreach (var (variable, _) in environment.Where(e => e.Value is null))
                {
                    problems.Add($"{name} lists the variable {Short(variable)} with no value, which Docker Compose would take from your shell. Give it a value in the compose file or .env.");
                }
            }
            else if (service["environment"] is not null)
            {
                problems.Add($"{name} has environment settings Rigging can't read.");
            }

            foreach (var entry in Items(service["tmpfs"]))
            {
                var options = Text(entry) is { } text && text.IndexOf(':', StringComparison.Ordinal) is var at && at >= 0 ? text[(at + 1)..] : "";
                if (options.Split(',').FirstOrDefault(o => o.StartsWith("size=", StringComparison.Ordinal)) is { } size
                    && Bytes(size["size=".Length..]) is not (>= 0 and <= MaxTmpfs))
                {
                    problems.Add($"{name} has a tmpfs over 1 GiB.");
                }
            }

            foreach (var item in Items(service["volumes"]))
            {
                if (item is not JsonObject mount || Text(mount["target"]) is not { Length: > 0 } target)
                {
                    problems.Add($"{name} mounts something Rigging can't read.");
                    continue;
                }

                CheckMount(name, mount, problems);
                var at = Trim(Plain(target));
                var source = Text(mount["source"]);
                var readOnly = Text(mount["read_only"]) == "true";
                switch (Text(mount["type"]))
                {
                    case "bind":
                        var folder = source is null ? null : Trim(Plain(source));
                        if (folder is null || !folders.Any(f => Trim(f) == folder))
                        {
                            problems.Add($"{name} mounts {Short(folder ?? "(nothing)")}, which it didn't mount when adopted.");
                        }

                        if (Text((mount["bind"] as JsonObject)?["propagation"]) is "shared" or "rshared")
                        {
                            problems.Add($"{name} shares its mounts with the host (propagation).");
                        }

                        mounted.Add(new RenderedMount(at, folder, null, readOnly));
                        break;
                    case "volume" when string.IsNullOrEmpty(source):
                        mounted.Add(new RenderedMount(at, null, null));
                        break;
                    case "volume":
                        var definition = topVolumes[source!] as JsonObject;
                        var volume = Text(definition?["name"]);
                        if (volume is null || !volumes.Contains(volume, StringComparer.Ordinal))
                        {
                            problems.Add($"{name} mounts the volume {Short(volume ?? source!)}, which it didn't mount when adopted.");
                        }
                        else if (Text(definition!["driver"]) is not (null or "" or "local")
                            || definition["driver_opts"] is JsonObject { Count: > 0 })
                        {
                            problems.Add($"{name} uses a volume with another driver or mount options (a disk or network share).");
                        }
                        else
                        {
                            usedVolumes[source!] = new JsonObject { ["name"] = volume, ["external"] = true };
                        }

                        mounted.Add(new RenderedMount(at, null, volume, readOnly));
                        break;
                    case "tmpfs":
                        var limit = (mount["tmpfs"] as JsonObject)?["size"];
                        if (limit is not null && Bytes(Text(limit) ?? "") is not (>= 0 and <= MaxTmpfs))
                        {
                            problems.Add($"{name} has a tmpfs over 1 GiB.");
                        }

                        break;
                    default:
                        problems.Add($"{name} uses a kind of mount Rigging doesn't know.");
                        break;
                }
            }

            if (service["networks"] is JsonObject attached)
            {
                foreach (var (key, settings) in attached)
                {
                    var network = Text((topNetworks[key] as JsonObject)?["name"]);
                    if (settings is JsonObject options)
                    {
                        if (!Nothing(options["driver_opts"]))
                        {
                            problems.Add($"{name} sets driver options on the network {Short(network ?? key)}.");
                        }

                        Unlisted(name, "networks", options, AttachmentKeys, problems, "driver_opts");
                    }
                    else if (settings is not null)
                    {
                        problems.Add($"{name} has network settings Rigging can't read.");
                    }

                    if (network is null || !hostNetworks.Contains(network))
                    {
                        problems.Add($"{name} uses the network {Short(network ?? key)}, which this host doesn't have.");
                        continue;
                    }

                    usedNetworks[key] = new JsonObject { ["name"] = network, ["external"] = true };
                    joined.Add(network);
                }
            }
            else if (service["networks"] is not null)
            {
                problems.Add($"{name} has network settings Rigging can't read.");
            }

            var marked = new JsonObject();
            if (service["labels"] is JsonObject own)
            {
                foreach (var (key, value) in own)
                {
                    if (!key.StartsWith("com.docker.", StringComparison.OrdinalIgnoreCase) && !key.StartsWith("io.rigging.", StringComparison.OrdinalIgnoreCase))
                    {
                        marked[key] = value?.DeepClone();
                    }
                }
            }
            else if (service["labels"] is not null)
            {
                problems.Add($"{name} has labels Rigging can't read.");
            }

            // Compose's own label will list only the dependencies recreated with it (--no-deps), so all of them are noted.
            var needs = Needs(service);
            if (needs is null)
            {
                problems.Add($"{name} has dependencies Rigging can't read.");
            }

            var dependencies = string.Join(',', (needs ?? [])
                .Select(n => $"{n.Service}:{n.Condition}:{(n.Restart ? "true" : "false")}").Order(StringComparer.Ordinal));
            if (!LabelPolicy.IsDependsOn(dependencies))
            {
                problems.Add($"{name} has dependencies Rigging can't note.");
            }

            marked["io.rigging.depends_on"] = dependencies;

            foreach (var (key, value) in labels)
            {
                // Compose reads "$" as a variable, so one of ours is doubled, as "config" doubled the file's own.
                marked[key] = value.Replace("$", "$$", StringComparison.Ordinal);
            }

            if (follows?.GetValueOrDefault(name) is { } tag)
            {
                marked["io.rigging.follows"] = tag.Replace("$", "$$", StringComparison.Ordinal);
            }

            copy["labels"] = marked;
            copy["image"] = image;
            result[name] = copy;
            mounts[name] = mounted;
            networks[name] = joined;
        }

        foreach (var missing in images.Keys.Where(s => !services.ContainsKey(s)))
        {
            problems.Add($"The compose files don't have the service {Short(missing)} any more.");
        }

        if (problems.Count > 0)
        {
            return Fail();
        }

        var doc = new JsonObject { ["services"] = result };
        if (usedVolumes.Count > 0)
        {
            doc["volumes"] = usedVolumes;
        }

        if (usedNetworks.Count > 0)
        {
            doc["networks"] = usedNetworks;
        }

        return new(doc.ToJsonString(), [], mounts, networks);
    }

    // "depends_on" as "config" writes it, or null when it can't be read.
    private static List<Dependency>? Needs(JsonObject service)
    {
        if (service["depends_on"] is null)
        {
            return [];
        }

        if (service["depends_on"] is not JsonObject depends)
        {
            return null;
        }

        var needs = new List<Dependency>();
        foreach (var (needed, node) in depends)
        {
            var settings = node as JsonObject;
            var condition = Text(settings?["condition"]) ?? Dependency.Started;
            if (condition is not (Dependency.Started or Dependency.Healthy or Dependency.Completed))
            {
                return null;
            }

            needs.Add(new Dependency(needed, condition, Text(settings?["restart"]) == "true", Text(settings?["required"]) != "false"));
        }

        return needs;
    }

    // A mount's nested settings: one Rigging doesn't compare or know could change what the container sees.
    private static void CheckMount(string name, JsonObject mount, List<string> problems)
    {
        Unlisted(name, "volumes", mount, MountKeys, problems);
        if (mount["bind"] is JsonObject bind)
        {
            Unlisted(name, "volumes.bind", bind, BindKeys, problems);
            if (!Nothing(bind["selinux"]) && Text(bind["selinux"]) is not ("z" or "Z"))
            {
                problems.Add($"{name} uses \"volumes.bind.selinux\" in a way Rigging doesn't know.");
            }

            if (!Nothing(bind["propagation"]) && Text(bind["propagation"]) is not ("private" or "rprivate" or "slave" or "rslave" or "shared" or "rshared"))
            {
                problems.Add($"{name} uses \"volumes.bind.propagation\" in a way Rigging doesn't know.");
            }

            if (!Nothing(bind["recursive"]) && Text(bind["recursive"]) != "enabled")
            {
                problems.Add($"{name} uses \"volumes.bind.recursive\".");
            }
        }

        // Any volume settings object: "subpath" isn't listed, so one that says anything is refused.
        if (mount["volume"] is JsonObject volume)
        {
            Unlisted(name, "volumes.volume", volume, VolumeKeys, problems);
        }

        if (mount["tmpfs"] is JsonObject tmpfs)
        {
            Unlisted(name, "volumes.tmpfs", tmpfs, TmpfsKeys, problems);
        }

        foreach (var key in new[] { "bind", "volume", "tmpfs" })
        {
            if (mount[key] is { } other and not JsonObject && !Nothing(other))
            {
                problems.Add($"{name} mounts something Rigging can't read.");
            }
        }
    }

    // What of "deploy" Compose is given: the replica count, limits and restart policy, and no devices.
    private static JsonObject Deploy(string name, JsonNode? node, List<string> problems)
    {
        var copy = new JsonObject();
        if (Nothing(node))
        {
            return copy;
        }

        if (node is not JsonObject deploy)
        {
            problems.Add($"{name} has deploy settings Rigging can't read.");
            return copy;
        }

        Unlisted(name, "deploy", deploy, DeployKeys, problems, [.. SwarmKeys]);
        foreach (var (key, value) in deploy)
        {
            if (DeployKeys.Contains(key) && !Nothing(value))
            {
                copy[key] = value!.DeepClone();
            }
        }

        if (deploy["restart_policy"] is JsonObject restart)
        {
            Unlisted(name, "deploy.restart_policy", restart, RestartKeys, problems);
        }

        if (deploy["resources"] is JsonObject resources)
        {
            Unlisted(name, "deploy.resources", resources, ResourceKeys, problems);
            foreach (var kind in ResourceKeys)
            {
                if (resources[kind] is not JsonObject amounts)
                {
                    continue;
                }

                if (!Nothing(amounts["devices"]) || !Nothing(amounts["generic_resources"]))
                {
                    problems.Add($"{name} reserves host devices (deploy).");
                }

                Unlisted(name, "deploy.resources." + kind, amounts, AmountKeys, problems, "devices", "generic_resources");
            }
        }

        return copy;
    }

    // Keys that aren't on the list, unless empty (which asks for nothing) or an extension Compose ignores.
    private static void Unlisted(
        string name, string where, JsonObject node, HashSet<string> allowed, List<string> problems, params string[] checkedElsewhere)
    {
        foreach (var (key, value) in node)
        {
            if (!allowed.Contains(key) && !checkedElsewhere.Contains(key) && !key.StartsWith("x-", StringComparison.Ordinal) && !Nothing(value))
            {
                problems.Add($"{name} uses \"{where}.{Short(key)}\".");
            }
        }
    }

    // An absent setting, or one written out empty.
    private static bool Nothing(JsonNode? node) => node switch
    {
        null => true,
        JsonObject o => o.Count == 0,
        JsonArray a => a.Count == 0,
        _ => Text(node) is "",
    };

    /// <summary>The variables Compose said weren't set, which it would have filled with nothing.</summary>
    public static IReadOnlyList<string> UnsetVariables(string errors) =>
        [.. Unset().Matches(errors).Select(m => m.Groups[1].Value).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];

    private static JsonObject? Parse(string rendered)
    {
        if (rendered.Length > MaxBytes)
        {
            return null;
        }

        try
        {
            return JsonNode.Parse(rendered, documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 }) as JsonObject;
        }
        catch (Exception e) when (e is JsonException or ArgumentException)
        {
            return null;
        }
    }

    private static string? Text(JsonNode? node) =>
        node is JsonValue value ? value.TryGetValue(out string? text) ? text : value.ToJsonString() : null;

    private static long? Number(JsonNode? node) =>
        long.TryParse(Text(node), NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : null;

    // A key that's one value or a list of them.
    private static JsonArray Items(JsonNode? node) => node switch
    {
        null => [],
        JsonArray array => array,
        _ => new JsonArray(node.DeepClone()),
    };

    // Docker's sizes: a number of bytes, or one with b, k, m or g.
    private static long? Bytes(string text)
    {
        var match = Size().Match(text);
        if (!match.Success || !long.TryParse(match.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var number))
        {
            return null;
        }

        var unit = match.Groups[2].Value.ToLowerInvariant() switch { "k" => 1L << 10, "m" => 1L << 20, "g" => 1L << 30, _ => 1L };
        return number > long.MaxValue / unit ? null : number * unit;
    }

    private static string Trim(string path) => path.Length > 1 ? path.TrimEnd('/') : path;

    // "config" doubles every "$", so that reading its output again gives the same. Paths are compared with Docker's undoubled;
    // what's handed back to Compose keeps them doubled.
    private static string Plain(string text) => text.Replace("$$", "$", StringComparison.Ordinal);

    private static string Short(string text) => ReadCommands.TerminalSafe(text.Length > 200 ? text[..200] : text);

    [GeneratedRegex(@"\A([0-9]{1,18})([bBkKmMgG]?)[bB]?\z")]
    private static partial Regex Size();

    // In Compose's own words, plain or inside a quoted log message.
    [GeneratedRegex(@"The \\?""([A-Za-z_][A-Za-z0-9_]{0,127})\\?"" variable is not set")]
    private static partial Regex Unset();
}
