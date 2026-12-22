# Configuration

Rigging v0 has few settings. This page lists all of them with their defaults.

## Control plane

The control plane (`joshlove007/rigging`) reads standard ASP.NET Core configuration. As environment variables, a `:`
becomes a double underscore: `Rigging:PublicUrl` is `Rigging__PublicUrl`. Settings can also go on the command line
(`--Rigging:DataPath=/srv/rigging`) or in `appsettings.json`.

| Setting | Default | What it does |
| --- | --- | --- |
| `Rigging:DataPath` | `/data` in the image; `App_Data` next to the app when run from source | Where Rigging keeps its state: `rigging.db` (SQLite), and `keys/` with the Data Protection keys and the control plane's channel signing key (`control-plane.key`). Rigging makes the folder private (mode 0700) and refuses to start if the user it runs as (uid 1654 in the image) doesn't own it. |
| `Rigging:PublicUrl` | Not set | The one address people and agents use to reach Rigging, with its port and any path, for example `https://rigging.example.com:8443`. Every absolute URL comes from here, never from the request's `Host` header. Must be `http` or `https`, with no query or user name. Pairing needs it: without it, **Add host** can't make a command. |
| `Rigging:TrustedProxies` | None, not even loopback | The reverse proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` headers Rigging believes. Addresses or CIDR ranges, as a comma-separated list (`Rigging__TrustedProxies=172.18.0.0/16,10.0.0.2`) or an array (`Rigging__TrustedProxies__0`, `__1`, ...). With none, the forwarded-headers middleware isn't added at all, so those headers are ignored. An entry that isn't an address or range stops Rigging at start. If `PublicUrl` is `https` and this is empty, Rigging logs a warning, because a proxy that ends TLS makes requests look like plain HTTP (no Secure cookie, and every client looks like the proxy). |
| `Rigging:FrameAncestors` | None (no framing) | Origins allowed to show Rigging in a frame, separated by spaces, for example `https://homeport.example.com`. Only bare `http(s)` origins are accepted. The sign-in pages are never framed, whatever this says. |

### Agents

Under `Rigging:Agents` (environment `Rigging__Agents__...`). Durations are written as `hh:mm:ss`. "One address" means an
IPv4 address or an IPv6 /64, after `TrustedProxies` is applied.

| Setting | Default | What it does |
| --- | --- | --- |
| `InventoryInterval` | `00:01:00` | How often each connected agent is asked for its inventory. |
| `CallTimeout` | `00:00:30` | How long the control plane waits for an agent's answer. |
| `HelloTimeout` | `00:00:03` (3 seconds) | How long a new agent connection has to send its signed hello before it's closed. The agent sends it straight away. |
| `PairPermitsPerMinute` | `10` | Pairing attempts per minute from one address. |
| `ConnectPermitsPerMinute` | `30` | Agent connections per minute from one address. |
| `MaxPendingHandshakesPerAddress` | `4` | Connections that haven't said hello yet, from one address. More are refused until one finishes or times out. |
| `MaxPendingHandshakes` | `256` | Connections that haven't said hello yet, from everyone together. A backstop, set high. |
| `PublicUrl` | `Rigging:PublicUrl` | The address put in the pairing command, if agents reach Rigging at a different address than people do. |
| `AgentImage` | `joshlove007/rigging-agent` | The image named in the pairing command. |

### Web server and health check

| Setting | Default | What it does |
| --- | --- | --- |
| `ASPNETCORE_HTTP_PORTS` | `8080` in the image | The port Rigging listens on, inside the container. |
| `ASPNETCORE_URLS` | Not set | Listen addresses, if you need more than a port. When set, it replaces `ASPNETCORE_HTTP_PORTS`. |

The image's health check runs `dotnet Rigging.Web.dll --healthcheck`, which asks the running app for `/healthz`. It
finds the address from `ASPNETCORE_URLS`, then `ASPNETCORE_HTTP_PORTS`, then port 8080. If `ASPNETCORE_URLS` has no
plain `http://` address, override the health check with `--healthcheck <url>`.

### Stored in the UI

These are set on the **Settings** page and kept in the database, not in configuration.

| Setting | Default | What it does |
| --- | --- | --- |
| HomePort address | Not set | HomePort's base URL, `http` or `https`. |
| HomePort API token | Not set | A read-only HomePort token. It's write-only: Rigging stores it encrypted with Data Protection and only ever shows whether one is set. If the Data Protection keys are lost, enter it again. |

With both set, Rigging reads gate apps from HomePort at `/api/admin/v1/gate/apps`, falling back to `/api/v2/gate/apps`
when the first answers 404, and tabs from `/api/admin/v1/tabs`. Each request waits up to 5 seconds.

### Admin accounts

Admins are managed on the server, not in configuration:
`docker exec -it rigging dotnet Rigging.Web.dll admin <create|list|reset-totp|disable|enable> [name]`. See
[deploy/README.md](../deploy/README.md).

## Agent

The agent (`joshlove007/rigging-agent`) takes two environment variables. Everything else is a command-line argument.

| Variable | Default | What it does |
| --- | --- | --- |
| `RIGGING_STATE` | `/state` | The state folder: `agent.key` (signing key), `agent-sealing.key` (sealing key), `pairing.json` and `journal/`. The `--state <folder>` argument of `pair` and `run` wins over it. The folder must be writable by the agent's user (uid 1654 in the image). |
| `DOCKER_HOST` | `/var/run/docker.sock` (the `docker_engine` pipe on Windows) | Where Docker is. Only local endpoints work: `unix:///path/to/docker.sock` or `npipe:////./pipe/<name>`. Anything else (such as `tcp://`) is refused. A `unix://` socket named here also counts as "the Docker socket" when the agent looks for containers that mount it. |

Commands:

| Command | What it does |
| --- | --- |
| `pair --url <url> --code <code> [--state <folder>]` | Pairs this host with Rigging and prints the 6-word fingerprint. |
| `run [--state <folder>]` | Connects to the paired control plane and answers its read requests. |
| `inventory [--json]` | Lists this host's containers, redacted. |
| `facts` | Shows facts about this host. |
| `cert <host> [port]` | Checks the TLS certificate at `host:port` (port 443 by default). |
| `--version` | Prints the agent's version. |
