using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Rigging.Web.Recovery;

/// <summary>The zip inside the encrypted export: how to use it, a readable list, the same as JSON, and the compose files.</summary>
internal static class RecoveryArchive
{
    public const string EnvExample = "env.example";

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        // A file, never part of a page.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static byte[] Build(RecoveryRecords records, IReadOnlyDictionary<string, string> files)
    {
        using var output = new MemoryStream();
        using (var zip = new ZipArchive(output, ZipArchiveMode.Create, leaveOpen: true))
        {
            void Add(string path, string text)
            {
                using var writer = new StreamWriter(zip.CreateEntry(path).Open(), new UTF8Encoding(false));
                writer.Write(text);
            }

            Add("README.md", ReadMe(records));
            Add("inventory.md", Inventory(records));
            Add("records.json", JsonSerializer.Serialize(records, Json));
            foreach (var (path, text) in files.OrderBy(f => f.Key, StringComparer.Ordinal))
            {
                Add(path, text);
            }
        }

        return output.ToArray();
    }

    /// <summary>One part of a path in the zip: nothing that could lead out of the folder it's unpacked into.</summary>
    public static string Safe(string name)
    {
        var safe = new string([.. name.Take(80).Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' ? c : '-')]).Trim('.');
        return safe.Length == 0 ? "unnamed" : safe;
    }

    public static string Unique(HashSet<string> used, string name)
    {
        var unique = name;
        for (var i = 2; !used.Add(unique); i++)
        {
            unique = $"{i}-{name}";
        }

        return unique;
    }

    private static string ReadMe(RecoveryRecords records) => $$"""
        # Rigging disaster recovery export

        Made {{records.MadeAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)}} UTC. It's what Rigging knew about how your apps were set up, to rebuild them on a new computer.

        - `inventory.md`: your computers, apps, images, ports, folders, DNS records, proxy rules, HomePort routes and tabs, and port forwards.
        - `compose/`: each app's compose file, with its values blanked, and the names its `.env` had (`env.example`).
        - `records.json`: the same as `inventory.md`, for a script to read.

        ## What it can't rebuild

        - **App data**: databases, documents, photos, anything in the volumes and folders listed. Back those up separately.
        - **Passwords, keys and tokens**: none are meant to be in here. Have them in a password manager.
        - **HomePort's own settings** (people, groups, sign-in). Use HomePort's own backup.
        - **The router's own settings** (networks, Wi-Fi, firewall). Only port forwards are listed.
        - Rigging's own database, and the secrets each agent keeps on its host.
        - **An app that was taken down** (no containers left) and is neither adopted nor in Arcane: Rigging doesn't know it exists.

        ## Keep it private anyway

        Rigging blanks every environment value and anything else in a compose file that looks or is called like a password or key. It can't recognise them all: a password typed straight into a command, a label or an address, with nothing to say it's secret, is still there. The names, addresses and folders in this file also describe your network.

        ## Rebuilding

        1. Install Docker with Compose on the new computer.
        2. Restore your app data into the folders and volumes `inventory.md` lists.
        3. Copy an app's folder from `compose/`, rename `env.example` to `.env` and fill it in.
        4. Replace every `${RIGGING_BLANKED...}` in its compose file with the real value. Compose refuses to start while one is left.
        5. To get exactly the versions you had, use the image with `@sha256:` from `inventory.md`.
        6. Run `docker compose up -d`, then set up the DNS records, proxy rules, HomePort routes and tabs and port forwards.

        ## What Rigging couldn't get

        {{(records.Missing.Count == 0 ? "Everything Rigging asked for could be read." : string.Join('\n', records.Missing.Select(m => "- " + Line(m))))}}
        """;

    // Names come from hosts, routers and HomePort: kept to one line, so none can pose as another part of the list.
    private static string Line(string text) => new([.. text.Select(c => char.IsControl(c) || c is '\u2028' or '\u2029' ? ' ' : c)]);

    private static string Inventory(RecoveryRecords records)
    {
        var text = new StringBuilder("# What was there\n");
        void Item(int depth, string line) => text.Append(' ', depth * 2).Append("- ").Append(Line(line)).Append('\n');
        void Heading(string mark, string line) => text.Append('\n').Append(mark).Append(' ').Append(Line(line)).Append("\n\n");

        foreach (var host in records.Hosts)
        {
            Heading("##", host.Name);
            Item(0, $"{host.OperatingSystem}, Docker {host.DockerVersion}, Compose {host.ComposeVersion}; addresses {string.Join(", ", host.Addresses)}");
            foreach (var app in host.Apps)
            {
                Heading("###", app.Name);
                foreach (var file in app.ComposeFiles)
                {
                    Item(0, file.File is { } path ? $"Compose file: {path} (was {file.HostPath}). {file.Note}" : $"Not included: {file.HostPath}. {file.Note}");
                }

                if (app.EnvNames.Count > 0)
                {
                    Item(0, $".env names: {string.Join(", ", app.EnvNames)}");
                }

                if (app.Containers.Count == 0)
                {
                    Item(0, "It had no containers when this was made (taken down).");
                }

                foreach (var c in app.Containers)
                {
                    Item(0, $"{c.Name}: {c.Pinned} (restart: {c.RestartPolicy})");
                    foreach (var p in c.Ports)
                    {
                        Item(1, $"port {p.HostIp}:{p.HostPort} to {p.ContainerPort}/{p.Protocol}");
                    }

                    foreach (var m in c.Mounts)
                    {
                        Item(1, $"{m.Kind} {m.Folder ?? m.Volume} at {m.Destination}{(m.ReadOnly ? " (read-only)" : "")}");
                    }

                    if (c.Networks.Count > 0)
                    {
                        Item(1, $"networks: {string.Join(", ", c.Networks)}");
                    }
                }
            }
        }

        Heading("##", "DNS records");
        foreach (var zone in records.Dns)
        {
            foreach (var r in zone.Records)
            {
                var follows = zone.FollowsPublicAddress.Contains(r.Name, StringComparer.OrdinalIgnoreCase) ? " (follows your public address)" : "";
                Item(0, $"{r.Name} {r.Type} {string.Join(" ", r.Values)} (TTL {r.Ttl}){follows}");
            }
        }

        Heading("##", "Reverse proxy rules");
        foreach (var r in records.ReverseProxy)
        {
            Item(0, $"{r.Source} to {r.Destination} on {r.Proxy} ({r.Host}): {r.Description}");
        }

        foreach (var portal in records.HomePort)
        {
            Heading("##", $"{portal.Name} ({portal.Address})");
            foreach (var r in portal.Routes)
            {
                Item(0, $"Route {r.Host}{r.PathPrefix} to {r.Upstream}; {r.Mode}; {r.WhoGetsIn}{(r.Enabled ? "" : "; off")}{(r.Maintenance ? "; in maintenance" : "")}");
            }

            foreach (var t in portal.Tabs)
            {
                Item(0, $"Tab {t.Name}: {t.Address} {t.Category}; {t.WhoSees}{(t.Enabled ? "" : "; hidden")}");
            }
        }

        Heading("##", "Port forwards");
        foreach (var router in records.Routers)
        {
            foreach (var f in router.PortForwards)
            {
                Item(0, $"{router.Name}: {f.Name}, {f.ExternalPort}/{f.Protocol} to {f.ForwardIp}:{f.ForwardPort}, from {f.Source}{(f.Enabled ? "" : " (off)")}");
            }
        }

        Heading("##", "Apps Rigging sent to HomePort");
        foreach (var w in records.Wirings)
        {
            Item(0, $"{w.App} on {w.Host}: {w.Address}{(w.DnsName is null ? "" : $", DNS {w.DnsName} {w.DnsType}")}{(w.ReverseProxyRule ? ", proxy rule" : "")}{(w.ThroughHomePortGate ? ", through HomePort's gate" : "")}");
        }

        return text.ToString();
    }
}
