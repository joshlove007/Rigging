# Configuration

Rigging v0 is configured in two places: the control plane's data folder (below) and, optionally, a connection to
HomePort.

## Data folder

| Setting | Default | |
| --- | --- | --- |
| `Rigging__DataPath` | `/data` in the image, `App_Data` next to the app when run from source | The database and keys. Keep it private to Rigging. |

## HomePort connection

With HomePort connected, Rigging shows each app's address, gate route, who gets in, the gate's health check and its
tab. Rigging reads this from HomePort's admin API (`/api/admin/v1`) and never changes anything in HomePort in v0.

You need HomePort's public address (for example `https://home.example.com`) and an API token for Rigging.

### The token: `read` and `gate:read`, nothing else

Make a **service token** for Rigging, owned by `rigging`, with only the two read scopes v0 uses:

```bash
(umask 077; docker exec homeport dotnet HomePort.Web.dll admin create-token --for <your admin> \
  --service "Rigging on <host>" --owns rigging --scopes read,gate:read --from <Rigging's network> > ~/rigging-token)
```

(The command prints only the token on standard output, so it goes straight into a file only you can read.)

Or on *Admin > API tokens > For an AI agent*, choose *A service integration*, owner *Rigging*, and tick only `read` and
`gate:read`.

- **`read`** lets Rigging read tabs once HomePort serves them in the admin API; **`gate:read`** lets it read the gate's
  apps, who gets in and their health.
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

Tabs aren't in HomePort's admin API yet; until they are, the Tab column shows "unknown" and that isn't an error.

On *Settings*, save HomePort's address and the token, then use **Test connection**: it reads HomePort once and shows
how many gate apps (and tabs) it found, or one of the sentences above with what to do next. It never shows the token.

## Hosts: HomePort's edge and each host's addresses

Two things about a host can't come from its agent in v0, so you set them on *Hosts* (the pencil next to a host):

- **HomePort's edge runs on this host**, and optionally the edge **container's name** (leave it empty and Rigging
  finds HomePort's container by its image). Only then can a gate route that names a container (`http://sonarr:8989`)
  be matched to an app, and certificates are checked from this host when its agent is connected.
- **This host's addresses**: the IP addresses or host names gate routes use to reach its published ports (for example
  `192.168.0.10`), separated by commas.

Both are audited. Without them, those routes show as "unknown" rather than guessed.
