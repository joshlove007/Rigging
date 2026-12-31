using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Rigging.Agent.Library;
using Rigging.Contracts;

namespace Rigging.Agent.Edge;

/// <summary>The Compose file and Caddy configuration of <c>rigging-edge</c>.</summary>
internal static class EdgeConfig
{
    /// <summary>Caddy (Apache-2.0), pinned by digest. A new pin shows as an update on the Reverse proxy page.</summary>
    public const string Image =
        "docker.io/library/caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0";

    // Inside the container. High ports, so Caddy needs no capability.
    private const int Https = 8443;
    private const int Http = 8080;
    private const int Back = 8081;

    public const string ConfigFolder = "/etc/rigging-edge";
    public const string CertificateFolder = "/certs";
    public const string AdminFolder = "/run/rigging-edge";
    public const string ConfigFile = "caddy.json";
    public const string SocketFile = "admin.sock";

    /// <summary>Headers apps take as who's signed in. Nothing here signs anyone in, so a visitor's are never passed on.</summary>
    private static readonly string[] Identity =
    [
        "Remote-*", "Remote_*", "X-Remote-*", "X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Groups",
        "X-Forwarded-Preferred-Username", "X-Auth-Request-*", "X-Authentik-*", "X-Webauth-*", "Tailscale-User-*",
    ];

    /// <summary>A name for this computer as the destination of a route, which in Caddy's container would be Caddy.</summary>
    public const string HostGateway = "host.docker.internal";

    /// <param name="folder">The agent's <c>edge</c> folder as the Docker daemon sees it.</param>
    /// <param name="user">The agent's user id, so Caddy can read the keys and the agent can use the admin socket.</param>
    public static string Compose(EdgeRecord record, string folder, string user)
    {
        var ports = new JsonArray { $"{record.HttpsPort}:{Https}" };
        if (record.HttpPort is { } http)
        {
            ports.Add($"{http}:{Http}");
        }

        if (record.BackPort is { } back)
        {
            ports.Add($"127.0.0.1:{back}:{Back}");
        }

        JsonObject Bind(string part, string target, bool readOnly) => new()
        {
            ["type"] = "bind",
            // Compose would read a $ in the host's path as a variable.
            ["source"] = $"{folder.TrimEnd('/')}/{part}".Replace("$", "$$", StringComparison.Ordinal),
            ["target"] = target,
            ["read_only"] = readOnly,
            ["bind"] = new JsonObject { ["create_host_path"] = false },
        };

        var caddy = new JsonObject
        {
            ["image"] = record.Image,
            ["user"] = $"{user}:{user}",
            ["restart"] = "unless-stopped",
            ["command"] = new JsonArray("caddy", "run", "--config", $"{ConfigFolder}/{ConfigFile}"),
            ["ports"] = ports,
            ["extra_hosts"] = new JsonArray($"{HostGateway}:host-gateway"),
            ["read_only"] = true,
            ["cap_drop"] = new JsonArray("ALL"),
            ["security_opt"] = new JsonArray("no-new-privileges:true"),
            // Caddy runs as the agent's user, which the image's folders don't know. Each path is one the image already has
            // open to everyone: an older Docker (a Synology's) gives a tmpfs the image folder's permissions, whatever mode
            // is asked for, and /data and /config there are root's.
            ["tmpfs"] = new JsonArray("/data/caddy:mode=1777", "/config/caddy:mode=1777", "/tmp:mode=1777"),
            ["volumes"] = new JsonArray(
                Bind("config", ConfigFolder, true), Bind("certs", CertificateFolder, true), Bind("admin", AdminFolder, false)),
            ["labels"] = new JsonObject
            {
                ["io.rigging.system"] = "edge",
                // Rigging sets its image and its containers: a manager that updated or recreated it would undo that.
                ["com.getarcaneapp.arcane.updater"] = "false",
                ["com.getarcaneapp.arcane.auto-heal"] = "false",
            },
        };

        return ComposeWriter.Write(new JsonObject { ["services"] = new JsonObject { ["caddy"] = caddy } });
    }

    /// <summary>Names the image and nothing else: it's only downloaded from this, never started.</summary>
    public static string PullCompose() => ComposeWriter.Write(
        new JsonObject { ["services"] = new JsonObject { ["caddy"] = new JsonObject { ["image"] = Image } } });

    /// <summary>
    /// Caddy's whole configuration. Its automatic HTTPS stays off: the only certificates are the ones the agent put in
    /// place. The admin API listens on a Unix socket, never a port. There's no sign-in here; who gets in is each app's
    /// own sign-in or a gate.
    /// </summary>
    public static JsonObject Caddy(EdgeRecord record)
    {
        var port = record.HttpsPort == 443 ? "" : $":{record.HttpsPort}";
        var routes = record.Routes;
        var servers = new JsonObject
        {
            ["https"] = Server(Https, [.. routes.Select(r => Route(r.Name, Proxy(r, forwardedProto: null))), NotFound()],
                tls: true),
        };
        if (record.HttpPort is not null)
        {
            servers["redirect"] = Server(Http,
            [
                .. routes.Select(r => Route(r.Name, new JsonObject
                {
                    ["handler"] = "static_response",
                    ["status_code"] = 308,
                    ["headers"] = new JsonObject
                    {
                        ["Location"] = new JsonArray($"https://{r.Name}{port}{{http.request.uri}}"),
                    },
                })),
                NotFound(),
            ]);
        }

        if (record.BackPort is not null)
        {
            var server = Server(Back, [.. routes.Where(r => r.Front).Select(r => Route(r.Name, Proxy(r, "https"))), NotFound()]);
            // Only the proxy on this computer reaches this port, so what it says about the visitor is kept.
            server["trusted_proxies"] = new JsonObject
            {
                ["source"] = "static",
                ["ranges"] = new JsonArray("127.0.0.1/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"),
            };
            servers["front"] = server;
        }

        return new JsonObject
        {
            ["admin"] = new JsonObject
            {
                ["listen"] = $"unix/{AdminFolder}/{SocketFile}",
                ["config"] = new JsonObject { ["persist"] = false },
            },
            ["apps"] = new JsonObject
            {
                ["http"] = new JsonObject { ["servers"] = servers },
                ["tls"] = new JsonObject
                {
                    ["certificates"] = new JsonObject
                    {
                        ["load_files"] = new JsonArray([.. routes.Where(r => r.CertificateFile is not null).Select(r => (JsonNode)new JsonObject
                        {
                            ["certificate"] = $"{CertificateFolder}/{r.CertificateFile}.crt",
                            ["key"] = $"{CertificateFolder}/{r.CertificateFile}.key",
                        })]),
                    },
                },
            },
        };
    }

    private static JsonObject Server(int listen, IReadOnlyList<JsonObject> routes, bool tls = false)
    {
        var server = new JsonObject
        {
            ["listen"] = new JsonArray($":{listen}"),
            ["protocols"] = new JsonArray("h1", "h2"),
            ["automatic_https"] = new JsonObject { ["disable"] = true },
            ["routes"] = new JsonArray([.. routes]),
        };
        if (tls)
        {
            // Without a policy a server with automatic HTTPS off would answer in plain HTTP.
            server["tls_connection_policies"] = new JsonArray(new JsonObject());
        }

        return server;
    }

    private static JsonObject Route(string name, JsonObject handler) => new()
    {
        ["match"] = new JsonArray(new JsonObject { ["host"] = new JsonArray(name) }),
        ["handle"] = new JsonArray(handler),
        ["terminal"] = true,
    };

    private static JsonObject NotFound() => new()
    {
        ["handle"] = new JsonArray(new JsonObject
        {
            ["handler"] = "static_response",
            ["status_code"] = 404,
            ["body"] = "There's no app at this name.\n",
        }),
    };

    private static JsonObject Proxy(EdgeRouteRecord route, string? forwardedProto)
    {
        // The visitor's Host, port and all: Caddy would otherwise send the destination's to an https one.
        var set = new JsonObject { ["Host"] = new JsonArray("{http.request.hostport}") };
        if (forwardedProto is not null)
        {
            set["X-Forwarded-Proto"] = new JsonArray(forwardedProto);
        }

        // A proxy in front says who the visitor's address is; without one, only Caddy does.
        string[] delete = forwardedProto is null ? [.. Identity, "X-Real-IP", "Forwarded"] : Identity;
        var handler = new JsonObject
        {
            ["handler"] = "reverse_proxy",
            ["upstreams"] = new JsonArray(new JsonObject { ["dial"] = Dial(route.Host, route.Port) }),
            ["headers"] = new JsonObject
            {
                ["request"] = new JsonObject
                {
                    ["set"] = set,
                    ["delete"] = new JsonArray([.. delete.Select(h => (JsonNode)h)]),
                },
            },
        };
        if (route.Scheme == "https")
        {
            var tls = new JsonObject();
            // An app on this network usually has its own certificate, as DSM's reverse proxy allows for.
            if (IsLocal(route.Host))
            {
                tls["insecure_skip_verify"] = true;
            }

            handler["transport"] = new JsonObject { ["protocol"] = "http", ["tls"] = tls };
        }

        return handler;
    }

    /// <summary>This computer, however it's written.</summary>
    public static bool IsThisComputer(string host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || host.Equals(HostGateway, StringComparison.OrdinalIgnoreCase)
        || (IPAddress.TryParse(host, out var ip) && (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)));

    private static string Dial(string host, int port)
    {
        if (IsThisComputer(host))
        {
            return $"{HostGateway}:{port}";
        }

        return host.Contains(':', StringComparison.Ordinal) ? $"[{host}]:{port}" : $"{host}:{port}";
    }

    private static bool IsLocal(string host)
    {
        if (IsThisComputer(host))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out var ip))
        {
            return ip.AddressFamily == AddressFamily.InterNetwork ? LanAddresses.IsLan(ip) : ip.IsIPv6UniqueLocal || ip.IsIPv6LinkLocal;
        }

        return !host.Contains('.', StringComparison.Ordinal)
            || ((string[])[".local", ".lan", ".home.arpa", ".internal"]).Any(end => host.EndsWith(end, StringComparison.OrdinalIgnoreCase));
    }
}
