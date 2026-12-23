# Configuration

Rigging's control plane reads its settings from `appsettings.json`, environment variables (`Rigging__PublicUrl`, two
underscores for each `:`) or the command line (`--Rigging:PublicUrl=...`). Everything else, such as the HomePort
connection, is set in the web UI.

| Setting | Default | What it does |
| --- | --- | --- |
| `Rigging:DataPath` | `/data` in the image, `App_Data` next to the app when run from source | The database, the Data Protection keys and the channel signing key (`keys/control-plane.key`). It must belong to the user Rigging runs as (uid 1654 in the image); otherwise Rigging stops at startup with one line saying how to fix it |
| `Rigging:PublicUrl` | not set | The address people and agents use, for example `https://rigging.example.com:8443`. Every absolute URL Rigging builds comes from it, port included |
| `Rigging:TrustedProxies` | none | Proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed: addresses or CIDR ranges, comma-separated or as an array (`Rigging__TrustedProxies__0`). With none, the headers are ignored |
| `Rigging:FrameAncestors` | `'none'` | Origins that may show Rigging in a frame, space-separated, for example `https://homeport.example.com` |
| `Rigging:SignIn:LocalNetworks` | loopback, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` | Where local (break-glass) admins may be used: addresses or CIDR ranges, or `any`. Checked at sign-in and on every request of their sessions and API tokens |
| `Rigging:SignIn:ClientAddressFrom` | `proxy` when `Rigging:TrustedProxies` is set, otherwise `connection` | Where the client address comes from: `connection` (the TCP peer, no proxy) or `proxy` (the forwarded-for chain from the trusted proxies). Startup refuses a setting that doesn't match `Rigging:TrustedProxies` |
| `Rigging:SignIn:OutageGraceMinutes` | `60` | The one extension an external admin's authorization gets while their provider can't answer, 0 to 60 |
| `Rigging:SignIn:Providers:<id>:...` | none | External sign-in providers (Entra ID, SHIP), see docs/design-signin.md §8. The sign-in itself comes in a later release; links and the settings are read now |

## Public address

`Rigging:PublicUrl` must be the root of a host name. In v0 the web UI is served at `/`, so the setting can't have a
path: `https://rigging.example.com:8443` works, but `https://example.com/rigging` stops Rigging at startup with a
message saying so. Give Rigging its own host name, or its own port, on your proxy.

## Behind a reverse proxy

If a proxy ends TLS in front of Rigging, put its address in `Rigging:TrustedProxies`. Otherwise every request looks
like plain HTTP from the proxy: sign-in limits see one address, and the session cookie can't be a `Secure`,
`__Host-` cookie. Rigging logs a warning at startup when `Rigging:PublicUrl` is https and no proxy is trusted.

Rigging reads `X-Forwarded-For` once per request, right to left: each entry counts only while the hop that added it
is a trusted proxy, and the first one that isn't a proxy is the client. Entries further left are never read, so a
client can't put a local address in front of its own. A missing or unreadable header, a chain longer than 10 hops,
or one naming only proxies leaves the proxy's own address in place, marked unverified: local admins and API tokens
with an address limit are refused then, rather than taking the proxy for a local client.

Don't set ASP.NET's own `ASPNETCORE_FORWARDEDHEADERS_ENABLED`: it believes forwarded headers from anyone, so Rigging
refuses to start with it and asks for `Rigging:TrustedProxies` instead.

## Agents

Rarely needed; the defaults suit a home lab. Times are `hh:mm:ss`.

| Setting | Default | What it does |
| --- | --- | --- |
| `Rigging:Agents:InventoryInterval` | `00:01:00` | How often each connected agent is asked for its inventory |
| `Rigging:Agents:CallTimeout` | `00:00:30` | How long a call to an agent may take; after that Rigging tells the agent to stop it |
| `Rigging:Agents:HandshakeTimeout` | `00:00:10` | How long a new agent connection may take to say hello and be checked, database writes included |
| `Rigging:Agents:HelloTimeout` | `00:00:03` | How long a new connection has to send its hello |
| `Rigging:Agents:PairPermitsPerMinute` | `10` | Pairing attempts per minute from one client |
| `Rigging:Agents:ConnectPermitsPerMinute` | `30` | Agent connections per minute from one client |
| `Rigging:Agents:MaxPendingHandshakesPerAddress` | `4` | Connections that haven't said hello yet from one client |
| `Rigging:Agents:MaxPendingHandshakes` | `256` | The same, from all clients together |
| `Rigging:Agents:PublicUrl` | `Rigging:PublicUrl` | The address in the pairing command, if agents reach Rigging at a different address than people do |
| `Rigging:Agents:AgentImage` | `joshlove007/rigging-agent` | The image named in the pairing command and the agent compose snippet on *Hosts* |

A client is an IPv4 address or an IPv6 /64, after `Rigging:TrustedProxies` is applied.

Two limits are on the agent's side and fixed: it runs at most 8 requests at once on its connection and answers any more
with "busy", and when a call passes `CallTimeout`, Rigging sends the agent a signed cancel event for it and the agent
stops that request.

## Admin accounts

Admins are created on the server, never in the browser. In the container:

```sh
docker exec -it rigging dotnet Rigging.Web.dll admin create josh       # asks for the password twice; prints an enrollment code
docker exec rigging dotnet Rigging.Web.dll admin list
docker exec -it rigging dotnet Rigging.Web.dll admin reset-password josh
docker exec rigging dotnet Rigging.Web.dll admin reset-totp josh       # set up the authenticator again; prints a new enrollment code
docker exec rigging dotnet Rigging.Web.dll admin approve josh          # a new enrollment code for someone who never set one up
docker exec rigging dotnet Rigging.Web.dll admin disable josh          # also revokes their API tokens
docker exec rigging dotnet Rigging.Web.dll admin enable josh
```

Passwords are never accepted on the command line. Without a terminal (`-i` only), the first line of stdin is the
password, for scripts. Every admin signs in with a password and a code from an authenticator app. The first sign-in
sets the authenticator up with a QR code, and only after the person enters the one-time **enrollment code** that
`admin create`, `admin reset-totp` or `admin approve` printed (valid 24 hours, used up by the setup). Hand it over
yourself; it's what stops someone else who learned the password from setting up their own authenticator first. An
admin created before this change who never set up an authenticator needs `admin approve <name>` for a code.
Resetting the password or two-factor, or disabling an admin, signs them out everywhere at once.

Local admins are the break-glass accounts: they sign in only from `Rigging:SignIn:LocalNetworks`, and their sessions
and API tokens work only from there too (a token created with its own address limit works where that limit says).
While one is signed in, every page shows a banner. If you use Rigging from outside your network today, with only a
local admin, set `Rigging:SignIn:LocalNetworks` to include where you come from, or to `any`.

### External admins

These commands prepare external sign-in (Entra ID, later SHIP; docs/design-signin.md). An external admin has no
Rigging password and works only while their provider's authorization is fresh.

```sh
docker exec rigging dotnet Rigging.Web.dll admin link josh entra <object id>          # issuer from the provider's settings, or --issuer
docker exec rigging dotnet Rigging.Web.dll admin link josh ship <objectGUID> --replace  # move an admin to another provider
docker exec rigging dotnet Rigging.Web.dll admin unlink josh entra --force            # the last way in: deprovisions them
docker exec rigging dotnet Rigging.Web.dll admin sso off                              # emergency: external sign-in off
docker exec rigging dotnet Rigging.Web.dll admin sso on
```

`admin link` creates the account if needed, removes a local password, and refuses the last usable local admin, so
there's always a way in when the provider is down. `reset-password` refuses a linked account. `admin sso off` signs
every external admin out, stops their API tokens, and shows a banner on every page until `admin sso on`.

## Sign-in limits

Failed sign-ins are limited; successful ones don't count. A password may fail 5 times per address and user name, 50
times per address, and 200 times per user name from all addresses; a two-factor code may fail 6 times per user name.
An address is an IPv4 address or an IPv6 /64.

The windows are fixed, not sliding. Each one lasts 15 minutes from its first failure, and the count starts again when
it ends. So "5 per address and user name" means up to 5 failures per window that starts at the first failure: in the
worst case, about 10 in any 15 minutes (one at the start of a window, 4 more just before it ends and 5 just after). The
other limits behave the same way. When a user name has reached its limit, an address with no recent failures for it
may still try once every 30 seconds, so the real admin can't be locked out.

## HomePort connection

With HomePort connected, the Apps page shows for each app:

- its **address**: the public host names of the gate routes that point at exactly this app (anything ambiguous shows
  as "unknown", never a guess), and for each, a **DNS** lookup and a **certificate** check;
- its **route**: who gets in, who manages it (in HomePort, by Rigging or by another tool), and whether the gate really
  serves it, or it's turned off, in maintenance, or set up in HomePort but not served;
- the gate's **health** check of the app (for example "the app answers HTTP 503"), together with Docker's own;
- its **tab**, once HomePort's admin API offers tabs (until then the Tab column says "unknown").

Without HomePort these columns say "unknown". Rigging reads all this from HomePort's admin API (`/api/admin/v1`) and
never changes anything in HomePort in v0.

You need HomePort's public address (for example `https://home.example.com`) and a HomePort service token for Rigging.
Enter both on Rigging's **Settings** page, under HomePort (the **HomePort service token** field; Rigging's own API tokens
are a separate section). The token is write-only: Rigging keeps it encrypted with Data Protection, only ever
shows whether one is set, and lets you replace or remove it.

### The token: `read` and `gate:read`, nothing else

Make a **service token** for Rigging, owned by `rigging`, with only the two read scopes v0 uses:

```bash
(umask 077; docker exec homeport dotnet HomePort.Web.dll admin create-token --for <your admin> \
  --service "Rigging on <host>" --owns rigging --scopes read,gate:read --from <Rigging's network> > ~/rigging-token)
```

(The command prints only the token on standard output, so it goes straight into a file only you can read.)

Or on *Admin > API tokens > For an AI agent*, choose *A service integration*, owner *Rigging*, and tick only `read` and
`gate:read`.

- **`read`** lets Rigging read tabs and their categories (`GET /tabs`, `GET /categories`); **`gate:read`** lets it read
  the gate's apps, who gets in and their health.
- **Don't add more scopes for v0.** The service token's default `config:plan` isn't used yet, and `gate:write`,
  `config:apply` and `admin:high` would let a compromised Rigging change your gate. (A service token never gets
  `admin:high` anyway, and when Rigging later proposes changes, HomePort still makes a person approve them.)
- **`--from`** limits the token to the network Rigging's control plane calls from. Leave it out only if that address
  isn't stable.
- The gate's API is for Admins: the token acts for the Admin named in `--for`, who must still be an Admin and able to
  sign in.
- The token is named after Rigging and you ("Rigging on nas for josh"), so HomePort's audit log shows what it read.
  Revoke it on *Admin > API tokens* at any time; Rigging then shows "HomePort refused the token".

Rigging sends the token only as `Authorization: Bearer hp_...`, the only form HomePort's admin API takes, never puts it
in a log or an error message, and doesn't follow redirects, so the token can't be sent anywhere but the address you
gave.

### What Rigging tells you when HomePort refuses

HomePort answers errors as problem details with a stable `code`. Rigging turns the code into a sentence (it never
repeats HomePort's own text):

| HomePort's code | Rigging says |
| --- | --- |
| `auth.token-refused`, `auth.required` | HomePort refused the token, or didn't get one: make a new one. |
| `auth.scope` | The token lacks the `gate:read` (or `read`) scope. |
| `auth.level` | The token's Admin isn't an Admin any more. |
| `rate-limited` | HomePort's rate limit was reached: try again in a minute. |
| `owner.not-yours` | (Writes only, from v1 on.) The item isn't Rigging's in HomePort, so Rigging may not change it. |

### How tabs are matched to apps

A tab that HomePort links to a gate app (`gatedAppId`, a tab made with "This window, with a HomePort bar") belongs to
the app behind that gate route, whatever its address says. Any other tab matches an app when its address leads to one
of the app's gate routes: the same host and, for a path-mode route on HomePort's own host, a path under its prefix
(`/jellyfin` covers `/jellyfin/web`, not `/jellyfin2` or `/sonarr`). The Tab column also says who manages the tab (Rigging, HomePort or another tool), whether
it's turned off or docked, and who sees it, from its group levels ("seen by Admins and Co-Admins").

A HomePort too old to serve tabs in its admin API answers 404; the Tab column then says "HomePort doesn't offer tabs
yet", which isn't an error.

### Test connection

On *Settings*, after saving HomePort's address and the token, use **Test connection**. It reads HomePort once, the way
the Apps page does, and shows how many gate apps it found (and tabs, once HomePort offers them), or one of the
sentences above with what to do next. It never shows the token.

### Expected public addresses

Also on *Settings*, under **Public address**, list the public IP addresses your apps' host names should resolve to
(IPv4, IPv6 or both, separated by commas, at most 16). The DNS column then says **wrong IP** when a name resolves to
an address that isn't listed. Each address family is compared on its own: with only an IPv4 address listed, a
name's AAAA records are never "wrong". Leave it empty and DNS is only checked for resolving. Changes are audited
(`settings.dns.expected`).
## Hosts: HomePort's edge and each host's addresses

Two things about a host can't come from its agent in v0, so you set them on *Hosts* (the pencil next to a host):

- **HomePort's edge runs on this host**, and optionally the edge **container's name** (leave it empty and Rigging
  finds HomePort's container by its image). Only then can a gate route that names a container (`http://sonarr:8989`)
  be matched to an app, and certificates are checked from this host when its agent is connected. Such a route is
  confirmed when the container publishes or exposes the route's port over TCP (container port 8989, mapped to a host
  port or only exposed by the container or, when the container lists none, its image). A route to a container's own
  address on a network the edge container shares (`http://10.250.80.11:8080`) is matched the same way; the same
  address on another host isn't, since Docker gives out the same private addresses on every host.
- **This host's addresses**: the IP addresses or host names gate routes use to reach its published ports (for example
  `192.168.0.10`), separated by commas.

Both are audited. What happens without them:

- **Without the host's addresses**, gate routes to an IP address or host name match no app on this host. Its apps
  show Address "none" and Route "no route" ("No gate route"), as if HomePort had no route for them.
- **Without the edge**, gate routes to a container name or address, `localhost` or `host.docker.internal` can't be
  matched, and the apps they might point at show "unknown" rather than a guess.
## Showing Rigging inside HomePort

HomePort can show Rigging as a tab in a frame (it calls this docking). For that:

- Put HomePort's origin in `Rigging:FrameAncestors`, for example `https://homeport.example.com`.
- Run both on the **same site**: for example `rigging.example.com` inside `homeport.example.com`. Rigging's session
  cookie is `SameSite=Strict`, so a browser only sends it into the frame when HomePort and Rigging share the
  registrable domain (`example.com`). On different sites the frame always looks signed out. HomePort asks you to
  confirm this when you dock Rigging.
- Dock Rigging by a **direct host name**, not through HomePort's gate. HomePort refuses to dock an app on HomePort's
  own host name or on a host name its gate serves. So if Rigging is reached through HomePort's gate, give it a direct
  host name instead (for example `rigging.example.com`, pointing at Rigging or your own proxy, not at HomePort's gate),
  set `Rigging:PublicUrl` to it, and dock that address.
- Sign-in always happens at the top level, never inside the frame, so a password is only typed on Rigging's own page.
  When the frame lands on the sign-in page, it shows "Open Rigging in a new tab to sign in" instead. Sign in there,
  then reload the tab in HomePort.

## Web server and health check

| Setting | Default | What it does |
| --- | --- | --- |
| `ASPNETCORE_HTTP_PORTS` | `8080` in the image | The port Rigging listens on inside the container |
| `ASPNETCORE_URLS` | not set | Listen addresses, if a port isn't enough. When set, it replaces `ASPNETCORE_HTTP_PORTS` |

The image's health check runs `dotnet Rigging.Web.dll --healthcheck`, which asks the running app for `/healthz` at the
address from `ASPNETCORE_URLS`, then `ASPNETCORE_HTTP_PORTS`, then port 8080. If `ASPNETCORE_URLS` has no plain
`http://` address, override the health check with `--healthcheck <url>`.

## The agent

The agent (`joshlove007/rigging-agent`) takes two environment variables; everything else is a command-line argument.

| Variable | Default | What it does |
| --- | --- | --- |
| `RIGGING_STATE` | `/state` | The state folder: `agent.key` (signing), `agent-sealing.key` (sealing), `pairing.json`, `journal/`, and `pair.lock`, which stops two `pair` commands writing at once. The `--state <folder>` argument of `pair` and `run` wins over it. It must be writable by the agent's user (uid 1654 in the image) |
| `DOCKER_HOST` | `/var/run/docker.sock` (the `docker_engine` pipe on Windows) | Where Docker is. Only local endpoints work: `unix:///path/to/docker.sock` or `npipe:////./pipe/<name>`; anything else (such as `tcp://`) is refused. A `unix://` socket named here also counts as "the Docker socket" when the agent looks for containers that mount it |

| Command | What it does |
| --- | --- |
| `pair --url <url> --code <code> [--state <folder>]` | Pairs this host with Rigging and prints the 6-word fingerprint |
| `run [--state <folder>]` | Connects to the paired control plane and answers its read requests |
| `inventory [--json]` | Lists this host's containers, redacted |
| `facts` | Shows facts about this host |
| `cert <host> [port]` | Checks the TLS certificate at `host:port` (port 443 by default) |
| `--version` | Prints the agent's version |

How to run it is in [deploy/README.md](../deploy/README.md).