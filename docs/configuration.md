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
| `Rigging:FrameAncestorsLimited` | (none) | Of the sites in `Rigging:FrameAncestors`, the ones where not everything works inside (full-app framing off), space-separated. Listing a site that isn't in `Rigging:FrameAncestors` stops Rigging from starting |
| `Rigging:SignIn:LocalNetworks` | loopback, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` | Where local (break-glass) admins may be used: addresses or CIDR ranges, or `any`. Checked at sign-in and on every request of their sessions and API tokens |
| `Rigging:SignIn:ClientAddressFrom` | `proxy` when `Rigging:TrustedProxies` is set, otherwise `connection` | Where the client address comes from: `connection` (the TCP peer, no proxy) or `proxy` (the forwarded-for chain from the trusted proxies). Startup refuses a setting that doesn't match `Rigging:TrustedProxies` |
| `Rigging:SignIn:OutageGraceMinutes` | `60` | The one extension an external admin's authorization gets while their provider can't answer, 0 to 60 |
| `Rigging:SignIn:Providers:<id>:...` | none | Sign-in providers, imported into the database on first start; then set up in Settings > Sign-in. See [Signing in with a provider](#signing-in-with-a-provider-oidc) |

## Address and framing in the UI

**Settings > Address and framing** changes four of these without a restart: the public address, the address for agents
(`Rigging:Agents:PublicUrl`), the sites that may frame Rigging (`Rigging:FrameAncestors`) and the trusted proxies
(`Rigging:TrustedProxies`). The server's settings stay the floor:

- Frame ancestors and trusted proxies from the environment always apply. The page lists them as "From Compose" and
  can't remove them. Entries added on the page apply on top of them.
- A public address saved on the page replaces `Rigging:PublicUrl`. Clearing it goes back to `Rigging:PublicUrl`. The
  address in effect before the last change stays on the page as a one-click undo.
- An address for agents saved on the page replaces `Rigging:Agents:PublicUrl`, and clearing it goes back. A new host
  connects to it and takes its instructions from whatever answers there, so every change to it, clearing included,
  asks you to [confirm it's you](#confirm-its-you) and raises a security alert. It can't be localhost, and hosts already paired keep theirs.

Each change is audited (`settings.hosting.*`) and counts from the next request. Adding a site or a proxy, and changing
the address, widen who Rigging trusts, so they ask you to [confirm it's you](#confirm-its-you) first. Removing a
framing site asks too, as its group is set; removing a proxy doesn't. Before the address changes, the page
lists what depends on it, such as the redirect URI to register at each sign-in provider. The page itself never shows
inside a frame.

The page refuses values that would open things up too far:

- **Sites**: one https origin each (`https://homeport.example.com`, port allowed). No wildcards, paths, `'self'`,
  `data:` or other keywords. Plain http only for this computer (`http://localhost:5000`). Rigging stores each site in
  the form the CSP, dock.js and the wiring compare (lower case, default port dropped), so the three always agree.
- **Proxies**: an address or a range. A range wider than /24 (IPv4) or /64 (IPv6) must lie in private, unique-local or
  loopback space (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7, loopback), and no range may be wider than /8 or
  /32. Anyone in a trusted range can claim any client address, so a wide public range would let them look local and use
  the local account. If `Rigging:SignIn:ClientAddressFrom` is `connection`, proxies can't be added on the page at all.

Up to 20 sites and 20 proxies can be saved on the page. The address can't be cleared while a sign-in provider is on,
since the provider sends people back to it. If Rigging ever starts with a provider on and no address at all, it starts
anyway with the providers off and logs a critical warning, so the local account can get in and set one.

Each Rigging process keeps these values in memory. A second process on the same database (a CLI command, or a second
container) only sees a change after it restarts.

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
| `Rigging:Agents:InventoryInterval` | `00:01:00` | How often each connected agent is asked for its inventory. A value saved on **Hosts** (*How often Rigging asks*, 15 seconds to 10 minutes) wins |
| `Rigging:Agents:ReconnectingFor` | `01:00:00` | How long a disconnected host shows as Reconnecting before it's Offline (5 minutes to 7 days). The floor: a value saved on **Hosts** (*When a host counts as offline*) wins |
| `Rigging:Agents:CallTimeout` | `00:00:30` | How long a call to an agent may take; after that Rigging tells the agent to stop it. A value saved on **Hosts** (10 seconds to 5 minutes) wins |
| `Rigging:Agents:HandshakeTimeout` | `00:00:10` | How long a new agent connection may take to say hello and be checked, database writes included |
| `Rigging:Agents:HelloTimeout` | `00:00:03` | How long a new connection has to send its hello |
| `Rigging:Agents:PairPermitsPerMinute` | `10` | Pairing attempts per minute from one client |
| `Rigging:Agents:ConnectPermitsPerMinute` | `30` | Agent connections per minute from one client |
| `Rigging:Agents:MaxPendingHandshakesPerAddress` | `4` | Connections that haven't said hello yet from one client |
| `Rigging:Agents:MaxPendingHandshakes` | `256` | The same, from all clients together |
| `Rigging:Agents:PublicUrl` | `Rigging:PublicUrl` | The address in the pairing command, if agents reach Rigging at a different address than people do. One saved on **Settings > Address and framing** wins |
| `Rigging:Agents:AgentImage` | `joshlove007/rigging-agent` | The image named in the pairing command on *Hosts*. The command pulls it first, so it must be in a registry |

A client is an IPv4 address or an IPv6 /64, after `Rigging:TrustedProxies` is applied.

Two limits are on the agent's side and fixed: it runs at most 8 requests at once on its connection and answers any more
with "busy", and when a call passes `CallTimeout`, Rigging sends the agent a signed cancel event for it and the agent
stops that request.

## Admin accounts

Admins are created on the server, never in the browser. In the container:

```sh
docker exec -it rigging dotnet Rigging.Web.dll admin create alex       # asks for the password twice; prints an enrollment code
docker exec rigging dotnet Rigging.Web.dll admin list
docker exec -it rigging dotnet Rigging.Web.dll admin reset-password alex
docker exec rigging dotnet Rigging.Web.dll admin reset-totp alex       # set up the authenticator again; prints a new enrollment code
docker exec rigging dotnet Rigging.Web.dll admin approve alex          # a new enrollment code for someone who never set one up
docker exec rigging dotnet Rigging.Web.dll admin disable alex          # also revokes their API tokens
docker exec rigging dotnet Rigging.Web.dll admin enable alex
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

External admins sign in with a provider ([below](#signing-in-with-a-provider-oidc)). An external admin has no
Rigging password and works only while their provider's authorization is fresh: for `RecheckHours` (8 by default) after
they signed in. Then their sessions and API tokens stop until they sign in again (automatic renewal comes in a later
release).

```sh
docker exec rigging dotnet Rigging.Web.dll admin link alex entra <object id>          # issuer from the provider's settings, or --issuer
docker exec rigging dotnet Rigging.Web.dll admin link alex ship <objectGUID> --replace  # move an admin to another provider
docker exec rigging dotnet Rigging.Web.dll admin unlink alex entra --force            # the last way in: deprovisions them
docker exec rigging dotnet Rigging.Web.dll admin sso off                              # emergency: external sign-in off
docker exec rigging dotnet Rigging.Web.dll admin sso on
```

`admin link` creates the account if needed, removes a local password, and refuses the last usable local admin, so
there's always a way in when the provider is down. `reset-password` refuses a linked account. `admin sso off` signs
every external admin out, stops their API tokens, and shows a banner on every page until `admin sso on`.

## Users, names and pictures

**Users** lists every admin with their picture, how they sign in and when they last did, and can add a local admin,
approve, disable, reset two-factor, unlink or sign someone out (the same rules as the `admin` command). **Your
account** (the menu at the top right) changes your display name and picture.

A display name and picture otherwise come from where you sign in: the `name` claim, the Microsoft Graph photo (Entra;
add `User.Read` to the provider's scopes, with the delegated permission on the app registration) or the `picture` claim, and
`displayName` and `thumbnailPhoto` from the directory. Pictures are kept in `<data>/avatars`; one you upload is never
replaced.

## Local account options

**Sign-in > Local account options** sets the lockout (failed attempts and how long), "Remember me", registration with a
registration password (accounts wait for approval on Users), and "Forgot password?" by email (SMTP; links work once, for
30 minutes, and only from the local networks). On **Your account** a local admin changes their password and email and
makes recovery codes, which stand in for the authenticator once each.

## The sign-in page

**Sign-in > Sign-in page** sets the layout (provider buttons first, form first, or buttons only; `/signin?local=1` still
shows the form), a heading and text, links to your identity provider's "Forgot password?", "Forgot username?" and
"Create account" pages, and a background photo (up to 5 MB, shown to anyone who opens the page).

## Signing in with a directory account (LDAP)

Off by default; set it up in **Settings > Sign-in > Set up LDAP**: Active Directory, OpenLDAP (including Synology LDAP
Server) or FreeIPA; the `ldaps://` servers (or `ldap://` with StartTLS); the base DN; your root CA (when the system
doesn't already trust it); and the groups (name or DN, nested membership counts) whose members may be admins. Rigging
never sends a password unencrypted.

It finds people with a read-only search account, or, without one, binds as them with a prefix and suffix around their
name (for example the suffix `@example.com`, or `uid=` and `,cn=users,dc=example,dc=com`). **Test a sign-in** checks a
name and password against the saved settings without signing anyone in.

People use the normal sign-in form, then Rigging's authenticator code. A first sign-in by a group member leaves the
account waiting for `admin approve <name>`, which prints the enrollment code (turn off "Create accounts" to allow only
people already linked). A sign-in lasts 8 hours. Three wrong passwords for one account in 30 minutes stop further tries
from Rigging, so the form can't lock the account in the domain (keep the domain's lockout threshold above 3).

**Directory only** refuses local admin passwords while the directory answers; they work again when it can't be reached.
Sign-in through an OIDC provider isn't affected.

## Signing in with a provider (OIDC)

Admins can sign in with Microsoft Entra ID, SHIP, Synology SSO, Authentik, Keycloak, Pocket ID, Zitadel, Google or
another OpenID Connect provider.

**Your account** can link you to a provider (from then on you sign in there) and sign out your other sessions. A provider
can also link an existing local admin with the same user name at their first sign-in: off by default, only with a group
mapping and the provider's proof of MFA, and never the last local admin.

Providers are set up in **Settings > Sign-in**: add, change, turn on or off and delete them without a restart. Client
secrets are stored encrypted, and for Entra Rigging can make a certificate and give you its public `.cer` to upload.
**Sign in automatically with** sends `/signin` straight to a provider; `/signin?local=1` always shows the local form.

A provider's page also has: whether group members get accounts automatically (`AutoCreate`), a client secret expiry date
(Sign-in warns 30 days before it, or before a certificate runs out), and, except for Entra, back-channel logout
(`BackChannelLogout`): register the shown `/signin/oidc/<id>/backchannel` address so signing out or deactivating
someone at the provider ends their Rigging sessions and pauses their API tokens until they sign in again.

The `Rigging:SignIn:Providers:<id>` settings below still work for the first start: they're imported once, and from then
on the database wins (changing or removing them does nothing). The sign-in page shows a "Sign in with <Name>"
button for every enabled provider. Rigging uses the authorization code flow with PKCE (S256), `state` and `nonce`, checks
the ID token against the OwnWaters sign-in profile and creates its own session, as a password sign-in does. It needs
`Rigging:PublicUrl`: the callback address it sends the provider comes from there, so startup stops when a provider is
enabled without it.

```json
{
  "Rigging": {
    "PublicUrl": "https://rigging.example.com",
    "SignIn": {
      "Providers": {
        "entra": {
          "Enabled": true, "Preset": "entra", "Name": "Microsoft",
          "TenantId": "<your tenant's GUID>", "ClientId": "<application (client) id>",
          "ClientAuth": "certificate", "CertificateFile": "/run/secrets/rigging-entra.pfx",
          "GroupMappings": { "Rigging.Admin": "admin" }
        }
      }
    }
  }
}
```

| Setting | Default | |
| --- | --- | --- |
| `Enabled` | `false` | Off keeps the settings without a button. An enabled provider must be complete, or startup stops and says what's missing |
| `Preset` | none | `entra` or `ship`: fills in the defaults this table names |
| `Name` | the id | The button's text, "Sign in with <Name>" |
| `Issuer` | Entra: `https://login.microsoftonline.com/<TenantId>/v2.0` | The provider's issuer, an https address. Its discovery document (`<Issuer>/.well-known/openid-configuration`) is read from there, and every ID token must name exactly this issuer |
| `TenantId` | none | Entra only, required: the tenant's GUID. `common`, `organizations`, `consumers` and domain names are refused, and each token's `tid` must be this tenant |
| `ClientId` | none | Required: Rigging's client id at the provider |
| `ClientAuth` | `certificate` for Entra, `secret` otherwise | `secret`: the client secret in an HTTP Basic header. `certificate` or `private_key_jwt`: a client assertion signed with the certificate's key |
| `ClientSecretFile` | none | A file with the client secret (its first line), for `secret`. Read at each sign-in, so a new secret needs no restart |
| `CertificateFile`, `CertificatePasswordFile` | none | A PKCS#12 (`.pfx`) file with the certificate and its private key, and an optional file with its password |
| `Scopes` | `openid profile email` | What Rigging asks for (`openid` always) |
| `GroupClaim` | `roles` for Entra, `groups` otherwise | The ID token claim whose values `GroupMappings` looks at |
| `GroupMappings:<value>` | none | `admin` for an app role or group whose members may be admins. A first sign-in by a member creates their admin account (named after `preferred_username`). Without any mapping, only admins linked with `admin link` sign in |
| `TwoFactor` | `provider-or-totp` for Entra, `provider` otherwise | Who proves the second factor. `provider`: the provider must (its `amr` has `mfa`, or its `acr` is `TwoFactorAcr`), or the sign-in is refused. `provider-or-totp`: without the provider's proof, the admin enters a code from Rigging's authenticator too. `trust-provider`: every sign-in counts as two-factor, and Settings warns about it |
| `TwoFactorAcr` | `mfa` for SHIP | Asked for with `acr_values`; an `acr` with this value proves a second factor |
| `PinnedKeys` | none | RFC 7638 thumbprints of the keys allowed to sign ID tokens. Empty allows any key in the provider's JWKS. Settings lists keys the JWKS has that aren't pinned, and any key a refused sign-in was signed with, so a provider's next key can be pinned before it's used |
| `TrustedAudiences` | none | Other audiences an ID token may name besides `ClientId` |
| `RecheckHours` | `8` | How long a sign-in keeps an external admin authorized, 1 to 8 |
| `SignOutAtProvider` | `true` | Signing out of Rigging goes on to the provider's sign-out page, which comes back to Rigging's sign-in page |

A first sign-in creates an active admin only when the provider proved a second factor. Otherwise the account waits for
`admin approve <name>`, and then sets up Rigging's authenticator with the enrollment code that command prints.

### Registering Rigging at the provider

- **Redirect URI:** `<PublicUrl>/signin/oidc/<id>/callback`, exactly as `Rigging:PublicUrl` writes it, port included
  (`https://rigging.example.com/signin/oidc/entra/callback`). For Entra, on the **Web** platform.
- **Sign-out:** `<PublicUrl>/signin` as the post-logout redirect URI.
- **Entra:** an app registration in your tenant, with an app role `Rigging.Admin` assigned to the people or a group
  that may be admins. A certificate credential is better than a secret: upload the certificate (`.cer`) to the
  registration and give Rigging the `.pfx`. Entra proves a second factor with `amr` only when the registration lets it
  (docs/design-signin.md §8); without that, `provider-or-totp` asks for Rigging's own code too. To have Entra ask for
  the second factor again on a schedule, set a sign-in frequency on the Conditional Access policy that covers Rigging.

### Behind HomePort's gate

The provider sends the browser back with a cross-site link to the callback. With **Host-only cookie** on for Rigging's
app on the gate (the default for new apps), the gate's own cookie comes along and the callback gets through. With it
off, the gate has only the shared Organizr cookie, which it ignores on cross-site requests, so it turns the callback
away: then give the app a **Public** path rule with the prefix `/signin/oidc`. HomePort's rules match whole path
segments, not globs, so `/signin/oidc/*` would match nothing. The path is safe to open: `state`, PKCE and `nonce`
protect it. HomePort raises its "a path was made public" alert for it, which is expected.

Inside HomePort's frame, Rigging's sign-in page is a short notice with a link that opens sign-in in its own tab:
sign-in pages never show inside another site.

`tests/Rigging.GateTests` checks this in a real browser, with HomePort in a container in front of Rigging and both
cookie settings. It runs with `RIGGING_GATE_TESTS=1` and Docker; CI runs it on every pull request.

## Confirm it's you

Before sensitive changes Rigging asks you to confirm it's you. It asks in a box over the page, and then carries on with
what you clicked. **Settings > Sign-in > Confirm it's you before sensitive changes** holds one setting for the whole
install (the suite's standard, OwnWaters `docs/suite/confirm-its-you.md`):

- **On, every N hours** (the default, N = 8, from 1 to 24): it asks once N hours have passed since you last confirmed.
  Using Rigging doesn't move that time. Signing in with a two-factor code counts as a confirm. So does a provider
  sign-in whose ID token says a second factor was used then (`amr` contains `mfa`), counted from its `auth_time`.
- **Off**: it doesn't ask after sign-in.

Each group of changes then picks **Follow the setting**, **Every time** or **Don't ask**. All of them start at Follow
the setting:

| Group | What it covers |
|---|---|
| Recovery | Show, replace and use a host's recovery key; download the disaster recovery export |
| Host control | Let Rigging change more on a host (writes on, a folder, fewer protected images); remove an app |
| Adopt all | Adopt every app on a host at once |
| Sensitive installs | A tunnel or remote-access app (also from your own compose file), SHIP Directory, and setting up Rigging's Caddy (not updating a running one) |
| Host alerts | Save or remove where a host's own alerts go |
| Address and proxy settings | Public and agent addresses, adding a trusted proxy, removing a framing site, turning **Everything works inside** off |
| Dynamic DNS | Keep another record on your public address |

- Making any choice weaker (Off, more hours, Every time to Follow, Follow to Don't ask) asks right then, even inside the
  hours, is audited (`settings.confirm.weakened`) and raises a security alert. Only a signed-in admin can change it.
- Giving a home portal more always asks, with a confirm made for that change, whatever is set: pairing it, adding a
  framing site, turning **Everything works inside** on, and turning **Settings > Portals > Let HomePort's search find
  apps, containers and hosts** back on (Dock protocol section 12.2).
- Inside another site (docked in HomePort) the same rules apply. A browser that can't run all of Rigging's checks in a
  frame asks for a new code for each change there.
- An account that confirms at its sign-in provider can't do that at the provider in such a frame. If it also has
  Rigging's authenticator it types that code there. Otherwise Rigging offers **Open in Rigging**, and the change is made
  in Rigging's own tab.
- Restoring an older database never weakens the setting. Rigging keeps a copy of it in `confirm-its-you.json` in the
  data folder, and at start keeps the stronger of the two for the setting and for each group. The settings card says so.
- **How you confirm:** if your account has Rigging's authenticator, a code from it, or an unused recovery code, wherever
  you signed in from. If your provider proved the second factor when you signed in, you can sign in there again instead,
  and without an authenticator in Rigging that's the only way. It opens in a small window (`prompt=login`, `max_age=0`);
  if the browser blocks it, the box has a button that opens it. A provider that doesn't send a newer `auth_time` is
  refused, except for an account with no password or authenticator in Rigging that signed in within the last 10 minutes.
- **Separate confirms that aren't part of this setting:** **Link my account** on your account page (it proves you own the
  other account), your current password when you change your password, email or recovery codes, the code from a test
  alert that activates a host's alert target, and approving a change on the host's command line.
- Every sensitive change is in the audit log, whatever is set.

## Sign-in limits

Failed sign-ins are limited; successful ones don't count. A password may fail 5 times per address and user name, 50
times per address, and 200 times per user name from all addresses; a two-factor code may fail 6 times per user name.
An address is an IPv4 address or an IPv6 /64.

The windows are fixed, not sliding. Each one lasts 15 minutes from its first failure, and the count starts again when
it ends. So "5 per address and user name" means up to 5 failures per window that starts at the first failure: in the
worst case, about 10 in any 15 minutes (one at the start of a window, 4 more just before it ends and 5 just after). The
other limits behave the same way. When a user name has reached its limit, an address with no recent failures for it
may still try once every 30 seconds, so the real admin can't be locked out.

Sign-ins with a provider are limited too: one address may start 20 a minute. Each attempt can redeem one code, and a
failed one is audited once, however often its callback is sent again.

## HomePort connection

With HomePort connected, Rigging shows for each app (on **Overview**, **Apps** and the app's own page):

- its **web address**: the public host names of the gate routes that point at exactly this app (anything ambiguous shows
  as "unknown", never a guess), and for each, a **DNS** lookup and a **certificate** check;
- its **route**: who gets in, who manages it (in HomePort, by Rigging or by another tool), and whether the gate really
  serves it, or it's turned off, in maintenance, or set up in HomePort but not served;
- the gate's **health** check of the app (for example "the app answers HTTP 503"), together with Docker's own (apps
  the gate doesn't list are [checked by Rigging](#health-rigging-checks-itself));
- its **tab**, once HomePort's admin API offers tabs (until then it says "unknown").

Without HomePort these say "unknown". Rigging reads all this from HomePort's admin API (`/api/admin/v1`).
The only thing it ever asks to change is an app you rig yourself ([Rigging an app](#rigging-an-app)).

### Rigging an app

Open **Apps** and choose **Rig** on the app (or **Rig it** on its page). Rigging fills in everything; check the web
address and who gets in, then press **Rig** with the app's name. It runs four steps and shows each one:

1. **Find where the app listens**: its published port on the host's LAN address, else its container name on a network
   HomePort's container shares. The LAN address comes from the host's page under **Hosts**, or is inferred (for example
   from Arcane's own address). A port published on `127.0.0.1` only can't be used, and Rigging says so.
2. **DNS record**: if the name doesn't resolve and Azure DNS is set up, Rigging creates it, pointing at your public IP,
   else HomePort's host name.
3. **HomePort gate and tab**: a gate route with identity headers off, a tab and, if needed, a category. Rigging writes
   them directly if the token may; otherwise it makes a HomePort plan and waits while you approve it in HomePort.
4. **Check the address**: the name resolves and `https://<name>/` answers.

**Unpublish** reverses what was made: the gate app and tab (a category stays), then the DNS record if Rigging created
it. The app's own port stays open, so anyone who can reach it directly skips the gate.

Wiring needs a service token owned by `rigging` with `read,gate:read,config:plan,gate:write`, entered in the same
**HomePort service token** field. On its own, that token only proposes: every wiring waits for your approval.

**Without approval.** A newer HomePort lets an Admin turn on **Apply without approval** for that token (*Admin > API
tokens*, confirmed with their two-factor code). Rigging then writes its own gate apps and tabs directly, with no new
scope. It always tries the direct write first and falls back to a plan when HomePort refuses, for example for a host
name outside your domain, one a tab already uses, something that isn't Rigging's, or a HomePort without the switch.

You need HomePort's public address (for example `https://home.example.com`) and a HomePort service token for Rigging.
Enter both in Rigging under **Settings > Portals** (the **HomePort service token** field; Rigging's own API
tokens are a separate section). The token is write-only: Rigging keeps it encrypted with Data Protection, only ever
shows whether one is set, and lets you replace or remove it.

### The token: `read` and `gate:read` for status

Make a **service token** for Rigging, owned by `rigging`. For status alone it needs only the two read scopes (add
`config:plan` and `gate:write` to [rig apps](#rigging-an-app)):

```bash
(umask 077; docker exec homeport dotnet HomePort.Web.dll admin create-token --for <your admin> \
  --service "Rigging on <host>" --owns rigging --scopes read,gate:read --from <Rigging's network> > ~/rigging-token)
```

(The command prints only the token on standard output, so it goes straight into a file only you can read.)

Or on *Admin > API tokens > For an AI agent*, choose *A service integration*, owner *Rigging*, and tick only `read` and
`gate:read`.

- **`read`** lets Rigging read tabs and their categories (`GET /tabs`, `GET /categories`); **`gate:read`** lets it read
  the gate's apps, who gets in and their health.
- **Add no scopes you don't use.** `config:plan` only proposes changes, which a person approves. `gate:write` (which
  plans with gate steps need) also allows some direct gate writes, such as turning an app off or deleting one of
  Rigging's, so leave it off if you don't wire apps. Rigging never needs `config:apply` or `admin:high`: to skip
  approvals, use [Apply without approval](#rigging-an-app).
- **`--from`** limits the token to the network Rigging's control plane calls from. Leave it out only if that address
  isn't stable.
- The gate's API is for Admins: the token acts for the Admin named in `--for`, who must still be an Admin and able to
  sign in.
- The token is named after Rigging and you ("Rigging on nas for alex"), so HomePort's audit log shows what it read.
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
| `owner.not-yours` | (Plans only.) The item isn't Rigging's in HomePort, so Rigging may not change it. |

### How tabs are matched to apps

A tab that HomePort links to a gate app (`gatedAppId`, a tab made with "This window, with a HomePort bar") belongs to
the app behind that gate route, whatever its address says. Any other tab matches an app when its address leads to one
of the app's gate routes: the same host and, for a path-mode route on HomePort's own host, a path under its prefix
(`/jellyfin` covers `/jellyfin/web`, not `/jellyfin2` or `/sonarr`). The app's page also says who sees the tab, from its
group levels ("seen by Admins and Co-Admins"), and whether it's turned off.

A HomePort too old to serve tabs in its admin API answers 404; the app's page then says "HomePort doesn't offer tabs
yet", which isn't an error.

### Test connection

On *Connections*, the HomePort card says whether the saved connection works, and **Test** tries it (or what you've
typed) again. It reads HomePort once, the way the status check does, and shows how many gate apps it found (and tabs,
once HomePort offers them), or one of the sentences above with what to do next. It never shows the token.

### Expected public addresses

Also on *Connections*, under **Your public IP**, list the public IP addresses your apps' host names should resolve to
(IPv4, IPv6 or both, separated by commas, at most 16). DNS then says **Wrong address** when a name resolves to
an address that isn't listed. Each address family is compared on its own: with only an IPv4 address listed, a
name's AAAA records are never "wrong". Leave it empty and DNS is only checked for resolving. Changes are audited
(`settings.dns.expected`). While it's empty, the card offers the address your UniFi router reports, or else the one
your names resolve to. **Find my public IP** asks the router, or else an address service (`https://api.ipify.org`
unless you chose one for Dynamic DNS), once, from the control plane, and saves the answer.

### Dynamic DNS

Also on *Settings > DNS providers*, **Dynamic DNS** keeps your records on your public IP when your internet provider
changes it (Azure DNS has no dynamic DNS of its own). Switch it on, and pick where Rigging reads the address:

- **Ask my router**: the connected UniFi console's WAN address.
- **Ask an address service**: an `https` address you choose that answers with your IP as plain text, such as
  `https://api.ipify.org`. Rigging calls it from the control plane, without cookies, not following redirects and never
  to a local or private address.

**Also keep these records on my address** lists the A records in Rigging's zones that Rigging didn't make and that
point at your public IP now, such as a `*` wildcard or the domain itself. Tick one and it moves along with Rigging's
own records. Ticking asks you to [confirm it's you](#confirm-its-you), and ticking and unticking
are audited (`settings.dns.dynamic.keep`). Ticking also needs the host's own alerts (**Settings > Alerts**, under
*Alerts from each host's agent*): the host's agent
alerts you through them straight away, shows the record as **Waiting** for 15 minutes (with **Cancel**), and alerts you
again when it starts following. Unticking is immediate. A ticked record that someone points somewhere else is never overwritten: it
shows **Problem** on the card and is audited once (`dns.public-address.kept-changed`).

Rigging checks every 5 minutes, and at once when you save or press **Check now**. A new address has to be read twice in
a row, at least 4 minutes apart, before anything happens, so one wrong answer can't move your records. Then Rigging:

1. replaces the IPv4 address in **Your public IP** with the new one (IPv6 addresses stay as they are). The first
   time, when Your public IP is empty, that's all it does;
2. moves every A record Rigging made, every ticked record, and each DuckDNS name, that held exactly the old address, to
   the new one. The host's agent checks each record still holds the old address as it writes it, so an edit made
   meanwhile wins. CNAMEs, records with several addresses and records pointing anywhere else are never touched;
3. audits it (`dns.public-address.changed`, as "system (dynamic DNS)") and sends a tier-0 alert, which can't be
   switched off, naming what moved and what didn't.

Records move at most once an hour. A change sooner than that is held, audited (`dns.public-address.held`) and sent as a
tier-0 alert, and applied after the hour if the address still reads the same. If **Your public IP** lists more than one
IPv4 address, an address on the list counts as no change, and a new one moves nothing, since Rigging can't tell which
it replaces: dynamic DNS follows one address.

Before a host's agent moves a record, or takes a ticked one, it reads the address itself: it asks `api.ipify.org`,
`checkip.amazonaws.com` and `ipv4.icanhazip.com`, and two have to agree with what Rigging asked for. So that host has to
reach at least two of them, from the network whose address the records follow (not through a VPN). If it can't confirm
the address, nothing moves and the card says why. A ticked record also only moves off an address the agent has itself
seen as yours: while anything is ticked it reads the address every hour.

A record that couldn't be updated (the agent was offline, say) is tried again on every check until it is
(`dns.public-address.retried`). An address the internet can't reach (private, carrier-grade NAT like `100.64.0.1`, or a
documentation range such as `203.0.113.0/24`) or that can't be read leaves everything alone; that's audited once
(`dns.public-address.unreadable`) and shown on the card. Only IPv4 is followed for now. Changes to the setting are
audited (`settings.dns.dynamic`). Moving a record needs an agent from this release (`dns.follow`).
## Hosts: HomePort's edge and each host's addresses

On *Hosts* (the pencil next to a host) you say whether HomePort runs there, and can correct the address Rigging found:

- **HomePort's edge runs on this host**, and optionally the edge **container's name** (leave it empty and Rigging
  finds HomePort's container by its image). Only then can a gate route that names a container (`http://sonarr:8989`)
  be matched to an app, and certificates are checked from this host when its agent is connected. Such a route is
  confirmed when the container publishes or exposes the route's port over TCP (container port 8989, mapped to a host
  port or only exposed by the container or, when the container lists none, its image). A route to a container's own
  address on a network the edge container shares (`http://10.20.80.11:8080`) is matched the same way; the same
  address on another host isn't, since Docker gives out the same private addresses on every host.
- **This host's addresses**: the IP addresses or host names gate routes use to reach its published ports (for example
  `192.168.0.10`), separated by commas. Leave it empty and Rigging uses the one it found, which the field shows.

Rigging finds a host's LAN address (private IPv4) from, in order: the agent's own network interfaces when it can see the
host's (it runs on the host, or in a container on the host's network); what the pairing command read on the host
(`RIGGING_HOST_ADDRESS`, which goes stale if the address changes); and, failing those, the address the agent connects
from, unless that is a proxy, Docker or Rigging's own gateway. An address found on two hosts is used for neither, and
one typed for a host isn't taken from another host's report. The host's page says why a found address isn't used.
Changes to what's found are audited (`host.address.detected`), as is what you type. What happens
without an address:

- **Without the host's addresses**, gate routes to an IP address or host name match no app on this host. Its apps
  show Address "none" and Route "no route" ("No gate route"), as if HomePort had no route for them.
- **Without the edge**, gate routes to a container name or address, `localhost` or `host.docker.internal` can't be
  matched, and the apps they might point at show "unknown" rather than a guess.
## Container addresses (firewall helper)

On Docker Engine before 28, a device on your network can add a route to a container's own address and reach any port on
it, published or not. The host page's **Container addresses** panel says whether the host needs a rule against that and,
if so, gives you the scripts. Rigging never changes a firewall itself (design-isolation.md section 4).

The rule stops devices outside the host's Docker networks. **It doesn't keep containers on different Docker networks
apart**, and it doesn't cover IPv6 addresses.

- **Start-up script**, run as root at every boot. It adds a chain to the `raw` table that lets through what is addressed
  to the host itself and what arrives from Docker's own bridges, and drops everything else addressed to a container. It
  changes nothing if a range it would block is also how the host reaches something (your LAN, a VPN, the gateway), or if
  an interface that isn't Docker's is named like one of its bridges. It can only check what's there when it runs: an
  interface that appears later isn't checked. Set `DRY_RUN=1` in it to see the commands first.
- **Report script**, run as root every five minutes. It writes `iptables -t raw -S` to a folder the agent mounts
  read-only: `/path/to/docker/rigging/host-evidence:/host-evidence:ro`. Make the folder as root first (owner root, mode
  755). The panel says **In place** only when that report is root's own, from this boot, under ten minutes old and shows
  exactly the rule for the host's networks now. Otherwise it says **Not covered** or **Can't verify**.
- **Undo script**, to take the rule away again. Remove the start-up task too.

Make and run the scripts again after a network is added or removed. Networks with masquerading off, in routed mode or
with trusted interfaces are left alone, and the panel lists them. On a Docker Engine of 28 or newer without those
settings, Rigging says no rule is needed; it assumes Docker's own protection is on and can't see the daemon's settings.

## Showing Rigging inside HomePort

HomePort can show Rigging as a tab in a frame (it calls this docking). For that:

- Pair it from HomePort (Dock section 10): HomePort opens Rigging's pairing page, `/connect/dock` (the manifest names
  it as `pairing.url`). A Rigging admin who has just confirmed it's them (pairing always asks) sees HomePort's address, ticks what it may do
  (follow its light or dark mode, keep its address in step, show Rigging's menu, include Rigging in its search, open
  its search with Ctrl+K) and whether everything works inside it, then chooses **Allow** or **Cancel**. Allow adds the
  site to **Settings > Address and framing**, keeps what was ticked, is audited and raises an alert. Pairing again
  starts from what the site may do now, so it never quietly gets more. A site served through its own gate
  (`gated=1`) must be https and on the same site as Rigging, or the request is cancelled at once. Removing the site
  unpairs it.
- Or add HomePort's origin by hand on **Settings > Address and framing**, for example `https://homeport.example.com`
  (the page offers your connected HomePort in one click), or put it in `Rigging:FrameAncestors` and restart Rigging.
  A site added by hand may use everything.
- Run both on the **same site**, over https: for example `rigging.example.com` inside `homeport.example.com`. Rigging's
  session cookie is `SameSite=Strict`, so a browser only sends it into the frame when HomePort and Rigging share the
  registrable domain (`example.com`). On different sites the frame always looks signed out. HomePort asks you to
  confirm this when you dock Rigging.
- In HomePort, add or edit the tab for `https://rigging.example.com/` and choose **Docked**. Rigging may be served by
  HomePort's gate (`embed.hostGate`): HomePort then sees everything Rigging shows, which it already does as its proxy,
  and asks you to acknowledge that.
- Docked, HomePort's top bar is the only one: Rigging hides its own and its menu (Overview, Apps, Containers, Hosts,
  DNS, Reverse proxy, Network, Settings) moves into HomePort's bar, so the frame shows one menu. **Settings > Portals >
  Keep Rigging's own side menu when docked** keeps the side menu instead. Light or dark follows HomePort. Sign-out is on Rigging's Settings page.
- HomePort's Ctrl+K finds Rigging's pages, apps, containers and hosts, and Ctrl+K inside Rigging opens it. **Settings >
  Portals > Let HomePort's search find apps, containers and hosts** (on by default) narrows it to Rigging's pages. Turning it off takes something away, so
  it asks you to confirm it's you only as **Address and proxy settings** is set, like removing a framing site.
- Docked, every page works inside the frame, Alerts, Users, Sign-in settings, API tokens and Your account included,
  as long as **Everything works inside** is on for that site (Dock section 12.2, full-app framing). It's on for every
  site unless you turn it off on **Settings > Address and framing**, and Compose's sites take it from
  `Rigging:FrameAncestorsLimited`. Turning it on asks you to confirm it's you, is audited and raises an alert; turning
  it off, or removing the site, asks as the Address and proxy settings group is set. With it off, those five pages show a
  link that opens them in a new tab there, while the rest of Rigging still works inside. Rigging tells the site its choice (`fullApp` in `dock:hello`).
- Pages send the docking list (the sites under **Settings > Address and framing**, plus `Rigging:FrameAncestors`) as
  `frame-ancestors`, and the five pages above only the sites with everything working inside. It's never a wildcard,
  so the clickjacking guard still stops any site that isn't on the list. Every
  confirmation stays as it is, "Confirm it's you" asks inside the frame as it does outside it, and
  a new API token or new recovery codes still show once, with a Copy button. A step that needs a provider's own sign-in
  opens it outside the frame, in a small window (confirming it's you) or a new tab (linking an account), because
  providers won't show it inside a frame.
- Three pages stay top-level only: sign-in, **Address and framing** and the pairing page, since those two decide who
  may frame Rigging. When the frame lands on the sign-in page, it shows "Open Rigging in a new tab to sign in" instead. Sign in
  there, then reload the tab in HomePort. HomePort can send the frame to any page (its search, a link in HomePort),
  except sign-in and its links, sign-out, **Address and framing**, the pairing page, and any link that acts or opens
  a dialog by itself (such as `?do=`). The account, token, sign-in settings, users and alerts pages are only open to it
  where everything works inside (Dock protocol sections 8.1 and 12.2). Either way the page checks who you are and asks
  you to confirm it's you as usual.

## Web server and health check

| Setting | Default | What it does |
| --- | --- | --- |
| `ASPNETCORE_HTTP_PORTS` | `8080` in the image | The port Rigging listens on inside the container |
| `ASPNETCORE_URLS` | not set | Listen addresses, if a port isn't enough. When set, it replaces `ASPNETCORE_HTTP_PORTS` |

The image's health check runs `dotnet Rigging.Web.dll --healthcheck`, which asks the running app for `/healthz` at the
address from `ASPNETCORE_URLS`, then `ASPNETCORE_HTTP_PORTS`, then port 8080. If `ASPNETCORE_URLS` has no plain
`http://` address, override the health check with `--healthcheck <url>`.

## The agent

The agent (`joshlove007/rigging-agent`) takes these environment variables, plus the [DNS ones](#dns-records-azure-dns)
and the [Arcane ones](#arcane) as fallbacks for what isn't set in the UI; everything else is a command-line argument.

| Variable | Default | What it does |
| --- | --- | --- |
| `RIGGING_STATE` | `/state` | The state folder: `agent.key` (signing), `agent-sealing.key` (sealing), `pairing.json`, `journal/`, `pair.lock`, which stops two `pair` commands writing at once, `pair-code` (the hash of the last one-command code), `settings/`, and the [secret store](#the-agents-secret-store) (`secrets/` and its key, `secret-store.key`). The `--state <folder>` argument of `pair`, `run` and `store` wins over it. It must be writable by the agent's user (uid 1654 in the image) |
| `DOCKER_HOST` | `/var/run/docker.sock` (the `docker_engine` pipe on Windows) | Where Docker is. Only local endpoints work: `unix:///path/to/docker.sock` or `npipe:////./pipe/<name>`; anything else (such as `tcp://`) is refused. A `unix://` socket named here also counts as "the Docker socket" when the agent looks for containers that mount it |

| Command | What it does |
| --- | --- |
| `pair --url <url> --code <code> [--state <folder>]` | Pairs this host with Rigging and prints the 6-word fingerprint |
| `run [--url <url> --code <code>] [--state <folder>]` | Connects to the paired control plane and answers its requests; with a code it hasn't used, pairs first |
| `inventory [--json]` | Lists this host's containers, redacted |
| `facts` | Shows facts about this host |
| `cert <host> [port]` | Checks the TLS certificate at `host:port` (port 443 by default) |
| `store status [--state <folder>]` | Says what the secret store holds: names, kinds and what uses them, never a value |
| `store restore [--state <folder>]` | Unlocks a restored secret store with its recovery key, read from input (not shown as you type) |
| `--version` | Prints the agent's version |

How to run it is in [deploy/README.md](../deploy/README.md).

### The agent's secret store

Every secret a host's agent keeps (the Azure DNS client secret, API keys, tokens and passwords of its connections, and
later its certificates) is in one encrypted store in its state folder: `secrets/store.json`, opened by the key in
`secret-store.key`. An agent from before the store moves its old secret files into it when it starts, and keeps a copy
of them until it has checked that everything reads back the same. Nothing changes in the UI. Once that's done, an
older agent image can't read them: rolled back, it runs without its Azure DNS, Arcane and connection secrets. Nothing is
lost, as the store stays in the state folder, so update the agent again instead of entering the secrets into the old one.

The store is made with the first secret saved. It then has a one-time **recovery key**. The host's page in Rigging asks
you to show it: copy it into your password manager or write it down, then click **I've saved it**, and the agent forgets
it. Lost it, or think someone else has it? **Replace recovery key** on the same page makes a new one and shows it the same way;
the old one stops working straight away. A backup made before the replace still opens with the old key, and replacing
the key doesn't change the secrets inside. If the old key may have leaked along with a backup, replace the secrets
themselves (new API keys, tokens and passwords), and delete or replace those backups.

Before it shows, replaces or uses a recovery key, Rigging asks you to [confirm it's you](#confirm-its-you) (the
Recovery group). Keep it away from the host's backups: the recovery key and a backup of the state folder together open every secret.
A backup of the whole state folder includes `secret-store.key` and so opens the store by itself; leave that file out
of backups you keep elsewhere, and keep the recovery key instead.

To bring the agent back on a new machine, or after restoring a backup without `secret-store.key`:

1. Restore the state folder (owned by uid 1654, mode 700) and start the agent as usual. The host's page says the secret
   store is locked, and its connections can't use their secrets yet.
2. On the host's page, enter the recovery key and click **Unlock**. Dashes, spaces and lower case are fine. Without
   Rigging, run `docker exec -it rigging-agent rigging-agent store restore` on the host and enter it there.
3. The agent writes a new `secret-store.key` and opens the store; the same recovery key keeps working. Check with
   `docker exec rigging-agent rigging-agent store status`.

If the store can't be opened because it was changed or damaged, the agent says so and never overwrites it. Restore the
state folder from a backup.

## Connections

Connections are added in Rigging under **Settings** (DNS providers, Container managers, Portals, Reverse proxies), and
there can be several of each kind:

- **DNS:** Azure DNS (one connection can cover several zones, one per line as `subscription ID/resource group/zone`) and
  [DuckDNS](#duckdns-free-names).
- **Container managers:** Arcane. A host's actions use the first one that's set up.
- **Portals:** HomePort. The first one is the portal Rigging wires apps into; the status page reads all of them.
- **Reverse proxies:** each portal's HomePort gate, and Synology DSM.

Azure DNS and Arcane connections are kept by a host's agent in its state folder (`settings/`, readable only by the
agent, with their secrets in its [encrypted secret store](#the-agents-secret-store)); portals are kept by Rigging, with
the token encrypted. The settings saved before there could be several stay as
the first connection of their kind. Secrets are **write-only**: Rigging encrypts them to the agent's key and never
stores or logs them, and the agent only ever says whether one is set. A secret is only sent to the address it was saved
for. An agent shown as unable to receive secrets needs pairing again. For the first Azure DNS and Arcane connections, a
value saved in the UI wins over the matching environment variable; clear the field to fall back to it. **Test** checks a
connection, before or after saving. Every save and every change Rigging makes is audited, and the agent logs each change
too. There's no approval step on the host.

## Image updates

Rigging checks whether each app's image has a newer version under the same tag, and shows **update available** on
**Apps** and on the app's **Containers** tab, with how long the update has been there. It doesn't update anything:
do that in Arcane for now (Rigging's own update policy comes later).

Each host's agent asks its images' registries every 6 hours, and when you press **Check for updates** on an app's
Containers tab (an image checked in the last 10 minutes isn't asked again). It only asks about the images of its own
containers, one at a time and at most 100 per host. It sends a manifest `HEAD` over HTTPS, which doesn't count against
Docker Hub's pull limit. If a registry answers "too many requests", the agent doesn't ask it
again until the registry says it may (an hour if it doesn't say, a day at most).
One check stops after 2 minutes; images it didn't reach say so and are checked next time. A registry can be on your LAN, but the token address it names can't be a local or private one on another host.

**Private images** need a sign-in: **Settings > Image registries > Add Image registry**. Give the registry as your image
names have it (`ghcr.io`, `registry.example.com:5000`, or `docker.io` for Docker Hub), a user name and an access token
that can only read, and pick the host that runs those images. That host's agent keeps the token in its secret store and
uses it only for images from that registry: it sends it when the registry asks for a sign-in, over HTTPS, to the
registry itself or its token service (`auth.docker.io` for Docker Hub, `gitlab.com` for `registry.gitlab.com`). A
registry that wants the password sent anywhere else doesn't get it, so a self-hosted GitLab whose registry has another
host name than GitLab itself can't be checked yet. **Test** tries the sign-in without reading any image.

What the Updates line on a container means:

- **Up to date**: the tag points at the image the container runs.
- **Update available**: the tag points at a newer image.
- **Pinned to a digest**: the image is named by its digest (`name@sha256:...`), so it only changes when you change it.
- **The registry wants a sign-in**: private images aren't checked yet; signing in to registries comes later.
- No registry digest: the image was built on the host, or never pulled from a registry.

An agent from before this feature can't check; the page says so, and updating the agent fixes it.

## Backups of Rigging's database

**Settings > Backups** backs Rigging's database up every day by default (or every week, or only on request), keeps
the newest 14 (1 to 365), and has **Back up now**. Each backup is a consistent copy made with SQLite's online backup
while Rigging runs, checked with SQLite's integrity check, and saved as one self-contained file (no `-wal` or `-shm`
beside it) in `backups` beside the database (`<Rigging:DataPath>/backups/rigging-<UTC time>.db`), readable only by
the user Rigging runs as. Every backup, failure and settings change is in the audit log, and a failed backup sends
an alert (see [Alerts](#alerts)), at most one a day, saying how long it's been since the last good one.

Rigging refuses a backup when the disk is nearly full (it needs room for the copy plus 64 MB), and when `backups` is
a link to somewhere else rather than a plain folder. After a failed scheduled backup it waits an hour before the
next try. Retention never deletes the backup it just made.

A backup holds exactly what the database holds: hosts, apps, settings, admin accounts with their password hashes,
the audit log, and the secrets Rigging keeps itself, still encrypted. It doesn't hold the Data Protection keys in
`<Rigging:DataPath>/keys`, which those secrets need, so keep a copy of that folder somewhere safe too. Nor does it
hold anything an agent keeps on its host (its secret store and state): back those up with the host.

These backups sit on the same volume as the database and the keys, so they protect against a bad change or a
damaged database, not against losing the volume or the machine. Copy `backups` and `keys` off the volume too (with
your NAS's own backup task, for example), and keep those copies private: they hold password hashes and the keys
that decrypt Rigging's secrets.

Restoring from the page comes later (see [plan.md](plan.md)). To restore by hand:

1. Stop Rigging.
2. Copy the backup over `rigging.db`, and delete any `rigging.db-wal` and `rigging.db-shm` beside it.
3. Make sure `rigging.db` is owned by the user Rigging runs as, with mode `0600` (for example
   `chown <rigging user> rigging.db && chmod 600 rigging.db`).
4. Start Rigging.

Use a backup from the same version of Rigging or an older one. A backup made by a newer version can't be restored
onto an older one, because its database may already have been upgraded past what the older version knows.

## Disaster recovery export

**Settings > Backups > Disaster recovery export** downloads one file to rebuild your apps and routes on a new
computer, without a Rigging to restore into. It's a zip holding:

- `README.md`: what's in it, what it can't rebuild, how to rebuild, and what couldn't be read this time.
- `inventory.md` and `records.json`: the hosts, each app's images with their digests, ports, volumes, folders and
  networks, the DNS records, reverse proxy rules, HomePort routes and tabs, port forwards, and what **Rig** made.
- `compose/<host>/<app>/`: the compose files of apps that are [adopted](security-model.md#the-project-registry-and-container-writes-optional) or managed by Arcane, with their
  values blanked, and `env.example` with the variable names of their `.env`. No `.env` file is included.

It can't rebuild app data, passwords and keys, or HomePort's and the router's own settings. Back those up
separately.

The agent blanks each compose file before it leaves the host: every literal environment value and build argument,
inline configs, and whatever else looks like a password or key or is called one (in a command, health check, label,
driver option or address), plus copies of those passwords elsewhere in the file. References such as `${DB_PASSWORD}` stay,
without their defaults. Comments and `x-` sections are dropped. **It can't recognise every secret**: one typed
straight into a command or label with nothing to say it's secret stays, so treat the file as private. A file the
agent can't read with certainty is left out, and the page says which. Each blanked value reads
`${RIGGING_BLANKED:?...}`, so Compose won't start until you've filled it in.

Each download needs a passphrase (at least 12 characters, typed twice) and [Confirm it's you](#confirm-its-you) (the
Recovery group), and is written to the audit log, which raises an [alert](#alerts) like a credential change does. Rigging doesn't keep the passphrase: **if you lose it, the file is useless.** There's no API for the
export.

The file is in the [age](https://age-encryption.org) format (a passphrase with scrypt, work factor 2^17), so it
opens on any computer with `age` installed, no Rigging needed:

```
age -d -o recovery.zip rigging-recovery-<time>.zip.age
unzip recovery.zip -d recovery
```

An app that isn't adopted and isn't in Arcane is listed without its compose file, and so is every app on a host that
isn't connected (the rest of what's listed for it is as of its last report) or whose agent is older than this
feature. Adopted and Arcane apps that are taken down are included. An app with no containers left that is neither
isn't known to Rigging, so it can't be in the export, and neither can taken-down apps on a host that isn't connected.

## HomePort certificates

**Settings > Portals** lists the certificates each HomePort keeps. For Rigging's own, HomePort makes the private key and
a signing request, the agent that manages the names' DNS gets it signed by Let's Encrypt (DNS-01), and Rigging sends the
certificate back. Rigging renews it by itself at about two thirds of its life. HomePort keeps these certificates but
doesn't answer on HTTPS with them yet.

**Test mode** (a switch on the same card) is for trying DNS out without using up Let's Encrypt's real limits: **Renew
now** and **Get a certificate** then order from Let's Encrypt's staging service and check the answer. HomePort is asked
for the signing request but sent no certificate (HomePort refuses staging certificates). The automatic renewals and **Replace key** are always real. A test
doesn't count towards the weekly limit, and a failed one raises no alert and holds nothing back. The host's agent needs
to be up to date for it; with an older one, Rigging says to update it and orders nothing.

Test mode replaces the agent's old `RIGGING_ACME_DIRECTORY` setting. An agent that still has
`RIGGING_ACME_DIRECTORY=staging` orders no real certificate until you remove it, and says so.

## Certificates and secrets that expire

**Settings > Expiring** lists every certificate and secret Rigging knows about: its name, kind, where it's used, the
date it expires, the days left and a status (OK, soon, urgent, expired, or unknown when nobody knows the date).

| What | Where the date comes from |
| --- | --- |
| The TLS certificate on each app's web address and on Rigging's own (`Rigging:PublicUrl`, when it's `https`) | A connected agent (the edge host's first) opens a TLS connection with the name and reads the certificate's end date and issuer. Names that share a certificate, like a wildcard, are one row |
| Sign-in providers' client secrets | The end date entered on the provider's page |
| Sign-in providers' certificates | The certificate's own end date |
| API tokens | Their end date. Ones that ended more than 30 days ago drop off |
| Enrollment codes not used yet | Their end date (listed only, no warnings) |
| Connection secrets (Azure DNS client secret, DuckDNS token, Arcane and UniFi API keys, HomePort service token, DSM password) | Nobody can tell, so **Set date** lets you enter when it expires, or when you want to replace it ("rotate by") |
| Secrets in a host's secret store | Read from what the host's agent last reported, so they show while it's offline too. A certificate's date comes from the certificate; the rest take **Set date**. A connection's secret is listed once, from the store, with when it was last replaced. A store that's locked, damaged or waiting for its recovery key to be saved gets a row that links to the host |

Rigging checks every hour, also when nobody has a page open, and **Check now** checks at once. It warns once when
something has **30, 14 or 3 days** left and once when it has expired (a "rotate by" date that's passed shows as
overdue): on the overview, on the page of each app that uses it, and as an entry in the audit log. For TLS certificates
the first warning is at **21 days**, or a quarter of the certificate's life if that's sooner (about 11 days for a
47-day certificate, 40 hours for a 160-hour one): certificates renew themselves at about a third of their life left, so
a warning earlier would come with every healthy renewal. The app status calls a certificate "expiring" from 14 days
left, or from a quarter of its life if that's sooner, and on its last day it counts hours. Every threshold compares the
exact time left: 30.5 days left hasn't reached the 30-day one. (An agent older than this release doesn't report when a certificate
started, so 21 days is used.) A threshold longer than the whole life of the thing is skipped, so a 7-day API token only
warns at 3 days. A renewed certificate, or a later date set by hand, starts the warnings over. Setting or clearing a
date updates the list at once from the last check, without asking the hosts again. Rigging sees only names and dates,
never a secret's value; a date set by hand is stored with the item's name and kind and nothing else.

Where Rigging can act (a sign-in provider, API tokens, a connection's settings) the row links straight to that page;
otherwise it gives the steps. Rigging doesn't renew certificates or rotate secrets yet (see [plan.md](plan.md)).

## Alerts

**Settings > Alerts** sends alerts by email, to a webhook or to ntfy, straight from Rigging, so they work without
HomePort. Changes to Rigging's own trust always go out, ahead of anything else, and can't be switched off or held
back: admin accounts created, approved, enabled, disabled, linked or reset; sign-in settings and single sign-on; hosts
paired or removed; connection, DNS, Arcane, portal and HomePort credentials, secret store recovery keys, new API
tokens and downloads of the disaster recovery export; Rigging's public address and the address for agents, the sites
that may frame it (Dock pairing included) and the proxies it believes; and changes to where alerts go. When alerts are
moved elsewhere, the old channels are told too. Expiry
warnings (see above), container problems (see Health over time) and changes made outside Rigging (see Drift) can be
switched off. A public IP change or a held
one (see Dynamic DNS) is tier 0 too. Anything else alerts at most once per thing every 10 minutes.

| Channel | What it needs |
| --- | --- |
| Email | The mail server on **Settings > Sign-in > Local accounts**, and the admins to send to. Each gets their own email at the address on their account; a disabled admin gets no more |
| Webhook | An `https` address and a signing secret of at least 16 characters. Rigging posts JSON (`id`, `event`, `title`, `text`, `time`, `tier0`, `test`, `source`) with `X-Rigging-Event` and `X-Rigging-Signature-256: sha256=<hex HMAC-SHA256 of the body>` |
| ntfy | A server (`https://ntfy.sh` or your own), a topic and, for a server that needs one, an access token. On ntfy.sh anyone who knows the topic can read it, so pick a long random one |

The webhook address, signing secret, ntfy topic and token are stored encrypted in Rigging's database and never shown
again or written to the audit log; leave a field empty to keep what's stored. Changing the ntfy server drops its token
unless you type it again. Alerts only go to `https` addresses; never to this computer, link-local or cloud metadata
addresses; and to private (LAN) addresses only with **Allow LAN addresses** on. Redirects aren't followed. **Send
test** sends a test alert through a saved channel and shows the result. A failed delivery is retried after 10 seconds
and a minute, then audited with the channel and reason. The page lists the latest deliveries. Tier-0 alerts are stored
in the database (encrypted) with the channels and email recipients in effect when they happened, including the admin
an alert is about even if it disabled them, and stay there until every channel is done with them, so a full queue, a
restart or switching channels off can't lose one. Rigging also saves how far it got through the audit log, so after a
restart it sends what was still waiting, and never one it already delivered. A checkpoint that can't be read is
reported as a tier-0 alert. If more than 200 are waiting, or some are over a day old, those older ones become one alert saying how many
were missed (switched-off expiry warnings aren't counted), with their audit log entries.

## Health Rigging checks itself

HomePort checks the health of every app it lists, and Rigging shows that. Rigging checks an app itself only when HomePort
isn't connected, or is connected and has no route to the app. While HomePort can't be read, nothing is checked. There's
nothing to set up.

- The host's agent sends a plain `GET` to the host's own LAN address, on a port the running app publishes: the port a
  known app usually uses, else 80, 443, 8080, 8443, 8000 or 3000 inside the container. An app you rigged that publishes
  only one port is asked there whatever it is. Other ports are never asked, so a database isn't. An app on the host's own
  network publishes no ports, so it isn't checked.
- An app you rigged is asked on the port you rigged it to, at the health path you gave, else `/`. If that port isn't
  published, another is picked as above and asked for `/`. A rig from before this release saved no port, so its path is
  asked on the picked one.
- It asks over HTTP, then HTTPS (HTTPS first for 443, 8443 and 9443). A `400` to HTTP also tries HTTPS, and an answer
  there counts.
- No redirect is followed, nothing is sent but the request itself, and only the status code comes back. A certificate
  isn't checked here. An answer under 500 is healthy, also `401` or `404`; 500 and above, a refused connection or no
  answer within 5 seconds is unhealthy. If the agent can't connect at all (a firewall on the host, say), that says
  nothing about the app, and the app page says so.
- It runs when the status is worked out: at most once a minute while someone is looking. It doesn't send alerts; those
  follow Docker's own health checks and stopped containers ([Health over time](#health-over-time)).
- The agent finds the host's LAN address itself when it runs on the host's network, and the pairing command passes it on
  (`RIGGING_HOST_ADDRESS`). There's nothing to set: an agent in a container that knows neither asks the Docker host at the
  address of a bridge network the agent is on, for ports published on every address. There, a connection it can't make
  says nothing about the app. A port published on one address only, or an agent with no such network, isn't checked, and
  the app page says so.

## Health over time

Each time Rigging reads a host's inventory (every few minutes, and after a change) it compares each container with what
the earlier reads said about it, by name, so a recreated container keeps its history. It remembers this in its database,
so a restart of Rigging doesn't forget. **Home > Attention** shows, linked to the host:

| Problem | When |
| --- | --- |
| Keeps restarting | Docker restarted it 3 times or more in 15 minutes, or it was restarting on two reads in a row |
| Ran out of memory | The system's out-of-memory killer stopped it in the last 24 hours |
| Is unhealthy | It is running and its health check has failed for 10 minutes or more |
| Has stopped | On two reads in a row: Docker couldn't start it (restart policy `always`, `unless-stopped` or `on-failure`), or it exited under `on-failure` with an exit code that is not 0, 137 or 143 |

Stopping a container yourself doesn't count. Docker doesn't record who stopped one, so a stopped container with
`always` or `unless-stopped` is taken as your choice, and so are exit codes 137 and 143 (what a stop leaves behind).

Problems that start are audited (`health.problem`, as "system (health)") and send an alert, unless
**Containers crashing, out of memory, unhealthy or stopped** is switched off on *Settings > Alerts*. Everything that
starts on a host at the same read goes in one entry and one alert, however many containers it is. The same problem on
the same container alerts at most once an hour, so one that comes and goes doesn't flood you; one that is back within the
hour and stays is alerted when the hour is up. A problem ending is
audited (`health.problem.cleared`) without an alert. A container that's removed takes its problems with it. Low memory on a
host only shows on Attention after two low readings in a row, so a short spike doesn't. A container Docker couldn't
inspect this time keeps the problems it had. Restart counts, start failures and the
out-of-memory flag need an agent from this release; an older one still gets the unhealthy and stopped checks. Docker
clears the out-of-memory flag when a container starts again, so one that is restarted straight away shows as "keeps
restarting" (if it happens often enough) rather than "ran out of memory".

## CPU and memory

An app's page shows the CPU and memory each of its running containers uses now, and asks the host again every 10 seconds
while the page is open. CPU is the share of the whole host. Memory leaves out the file cache, as `docker stats` does, and
is set against the container's limit (the host's memory when it has none). Nothing is stored, and Rigging reads no logs
and runs nothing inside a container.

The agent gets it from Docker's stats (`GET /containers/{id}/stats`). A host added with **Add host** from this release on
has the socket proxy rule for it. A host added earlier doesn't, and the page says so:

- **Set up with Add host** (there's no compose file): run **Hosts > Add host** again with the host's name and run the new
  command there. Tick **Let Rigging start and stop apps** again if the host had it, or running it again takes that away.
- **Run from a compose file:** add this line to the proxy's `command:`, next to the other `-allowGET` lines:

```yaml
      - '-allowGET=(/v[\d.]+)?/containers/[a-f0-9]{64}/stats'
```

Then recreate the proxy (`docker compose up -d`). It needs an agent from this release too.

## Disk use

A host's page shows what Docker's images, volumes and build cache take, how much of each nothing uses, the biggest
unused images and the biggest volumes. An image's unused size counts only what it shares with no other image, so it's
the least that removing it frees.

The agent gets it from Docker (`GET /system/df`). Docker reads through every volume to size it, which can take minutes on
a big host, so the agent measures about once a day and keeps the answer; **Measure again** asks now. When unused images
hold 10 GB or more, the host's **Health** and **Home > Attention** say so.

**Cleaning up** goes through [Arcane](#arcane), never the agent's own Docker access:

| Button | What Arcane removes |
| --- | --- |
| Remove leftover images | Images with no name that no container uses |
| Remove unused images | Every image no container uses, also ones built on the host, which can't be pulled again |
| Clear build cache | Build cache nothing uses |

Nothing here removes a volume, a container or a network. Before it removes anything, the agent checks that Arcane's
environment has one of this host's containers, so a wrong environment doesn't get another host cleaned.

The image buttons need the `images:prune` and `containers:read` permissions. **Clear build cache** also needs
`system:prune`, which is optional: Arcane 3 has no permission for the build cache alone, and this one also lets whoever
holds the key remove volumes. Without it the other two buttons work and this one says what's missing. Arcane clears the
build cache after it has answered, so figures measured in the next ten minutes are marked as possibly out of date.

The audit log records each clean-up, and says **not confirmed** when Rigging lost the answer or stopped waiting.

A host added with **Add host** from this release on has the socket proxy rule for the measuring. A host added earlier
doesn't, and the page says so:

- **Set up with Add host** (there's no compose file): run **Hosts > Add host** again with the host's name and run the new
  command there. Tick **Let Rigging start and stop apps** again if the host had it, or running it again takes that away.
- **Run from a compose file:** add this line to the proxy's `command:`, next to the other `-allowGET` lines:

```yaml
      - '-allowGET=(/v[\d.]+)?/system/df'
```

Then recreate the proxy (`docker compose up -d`). It needs an agent from this release too.

## VPN containers

**VPN** lists the VPN containers on your hosts: every gluetun, and another VPN client (its image name says VPN or
WireGuard, and it has the `NET_ADMIN` capability) that others use as their network (`network_mode: "container:..."`, or
`service:` in Compose). For each it shows whether it
is healthy, the apps that use it and, for gluetun, where it goes out from and the forwarded port it reports. Some
providers' forwarded ports (AirVPN's among them) are set up outside gluetun, which then reports none.

**How it's read.** The host's agent sends `GET` requests to gluetun's control server on port 8000
(`/v1/publicip/ip`, `/v1/vpn/status`, `/v1/portforward`). It finds it where port 8000 of the container is published, or on
the container's own address when the agent shares a Docker network with it. If it can do neither, or the control server
asks for a key (gluetun 3.42 and newer do for every request), save its address and an API key under *VPN > Control
servers*. Rigging never reads a VPN container's environment or logs, where its keys are.

**The leak check.** The agent reads the public address its host goes out from (two of `api.ipify.org`,
`checkip.amazonaws.com` and `ipv4.icanhazip.com` have to agree), and Rigging compares gluetun's address with that. Apps
that use the VPN's network go out where it does. The address gluetun reports is the one it looked up when its tunnel last
connected. It's checked about every 5 minutes.

When it can't be sure, it says **Leak not checked**, never **Not leaking**: the agent couldn't read your address, the VPN
is off, the exit is IPv6 (only your IPv4 address is read), the agent isn't connected, or the last reading is more than 15
minutes old. The addresses under *Settings > Address and framing* count as yours too: an exit that matches one is a leak,
but differing from them proves nothing.

**Alerts and Attention.** A VPN that goes out from your own address, or an app that used a VPN and now has its own
network, always alerts. An app left with no network (its VPN container restarted, stopped or was recreated) is said after
two minutes and alerts with **Containers crashing, out of memory, unhealthy or stopped**. If an app no longer needs its
VPN, say so on the VPN page and Rigging stops warning about it.

**Restart VPN and its apps** restarts the VPN container, waits for it to start (up to 90 seconds for its health check),
then restarts each app that uses its network and is running (or that Docker couldn't start); stopped ones stay stopped.
It needs [Arcane](#arcane) on that
host, with a key that may restart containers. If a step fails, the message names the apps that may have no network. An app
that was left pointing at a recreated VPN container has to be redeployed: a restart can't fix it.

## Drift

Every 15 minutes, and when you press **Check again** on the Overview page, Rigging reads back what it set up and lists
what isn't as it left it, under **Needs attention** there and on the app's page. DSM's reverse proxy rules are read
hourly instead (and on **Check again**), since reading them signs in to DSM, which logs each sign-in.

| What | Listed when | Put it back |
| --- | --- | --- |
| A rigged app's DNS record | it's gone, changed or replaced | A missing record |
| Other DNS records Rigging made | someone changed them | No |
| A rigged app's DSM reverse proxy rule | it's gone, changed in DSM or made again by hand | A missing rule |
| DSM's rule that sends a rigged app's name to Rigging's Caddy | it's gone or changed in DSM | A missing rule |
| A rigged app's HomePort gate route | it's gone, turned off, renamed, sends people elsewhere, or who gets in changed (red unless it's surely fewer people) | No: unrig and rig again |
| A rigged app's HomePort tab | it's gone or points elsewhere | No: unrig and rig again |
| Router port forwards Rigging made | someone changed or removed them | A removed forward |

Who gets in is what HomePort says about the route: its mode, minimum group, allowed users and groups, home networks and
path rules. Renaming a group or user it names counts as a change too. Deleting a record or rule on Rigging's own **DNS**
or **Reverse proxy** page isn't listed (unless Rigging restarts before the next check).

Checking only reads. **Put it back** asks first, looks again, and then makes the missing thing as Rigging last saw it,
with the same guarded change that made it, so it never writes over what someone else put there. **Keep the change** stops
listing it until it changes once more. A DNS record, rule or forward can only be put back once a check has seen it, and
a removed forward is only noticed after that. What Rigging can't read (a host offline, HomePort or DSM not answering)
says nothing either way. A change that is still there after 10 minutes is audited (`drift.found`, as "system (drift)")
and sends one alert, unless switched off on *Settings > Alerts*. Changes to an app's compose file show on the app's page,
as before.

## DuckDNS (free names)

No domain? Add a **DuckDNS (free)** DNS connection under **Connections**: sign in at [duckdns.org](https://www.duckdns.org),
add a name such as `myhome`, and enter the name and your token. Apps are then published as `app.myhome.duckdns.org`.
Every name under `myhome.duckdns.org` shares its address, so Rigging sets that address only when the name has none, and
removing an app leaves it. Forward port 443 on your router to the host that serves your apps. The host's agent keeps the
token and sends it only to `www.duckdns.org`. Rigging gets certificates for these names only for HomePort (**Settings >
Expiring**). A wildcard, `*.myhome.duckdns.org`, covers every app name, but one certificate can't also hold
`myhome.duckdns.org`. Otherwise the proxy in front of your apps needs its own.

## DNS records (Azure DNS)

Optional. With Azure DNS set up on a host (under **Settings > DNS providers**, or with these variables on the **agent**), Rigging
lists the zone's records and creates, updates and deletes A and CNAME records of its own. With several zones, a name
goes to the longest zone it ends in.

**Sign in with Azure.** Instead of typing IDs, sign in from **Connections**: Rigging shows a code to enter at
Microsoft's device sign-in page, lists the DNS zones your account can see, and for the zones you tick creates an app
registration with a secret (valid two years) and **DNS Zone Contributor** on those zones only. Your account needs to be
allowed to register apps and to assign roles on the zones (Owner or User Access Administrator). The host's agent does
all of it: your tokens stay in its memory until the connection is made (at most 20 minutes), and the new secret is
stored only on the agent. It signs in with the Azure CLI's public client; set another in the sign-in form or with
`RIGGING_AZURE_CLIENT_ID` on the agent. Conditional access policies that block device code sign-in will refuse it.

| Setting (variable) | What it is |
| --- | --- |
| Tenant ID (`RIGGING_DNS_TENANT_ID`) | The Entra tenant of the app registration |
| Subscription ID (`RIGGING_DNS_SUBSCRIPTION_ID`) | The subscription holding the zone |
| Resource group (`RIGGING_DNS_RESOURCE_GROUP`) | The zone's resource group |
| DNS zone (`RIGGING_DNS_ZONE`) | The one zone Rigging may write, such as `lab.example.com` |
| Client ID (`RIGGING_DNS_CLIENT_ID`) | The app registration's client id |
| Client secret (`RIGGING_DNS_CLIENT_SECRET_FILE`) | The secret itself, or a file whose first line is it. Or use a certificate |
| (`RIGGING_DNS_CERTIFICATE_FILE`) | A PEM file with the certificate and its unencrypted RSA key (environment only) |
| TTL (`RIGGING_DNS_TTL`) | Seconds, `3600` by default |

Secret or certificate files must be readable by uid 1654 and by nobody else; mount them read-only.

**Azure role.** Assign the app's service principal a role **on the zone only**. The narrowest is a custom role with
`Microsoft.Network/dnsZones/read`, `.../recordsets/read`, and `read`, `write` and `delete` on `.../CNAME/` and
`.../A/`. The built-in **DNS Zone Contributor** also works but allows every record type. Azure can't limit a role to
record names, so use a separate subzone that nothing else depends on (design-v1.md §4.2).

**What Rigging won't do:** write outside its zones, a zone's own name, wildcard or underscore names (such as
`_acme-challenge`), or over (or delete) a record it didn't create. It marks each record it writes with a `rigging`
metadata hash of exactly what it wrote; a record changed by hand since is left alone.

## Synology DSM reverse proxy

Optional. Add a **Synology DSM** connection under **Connections** on the host whose agent can reach the NAS: DSM's
https address (such as `https://192.168.1.10:5001`), an account and its password, and, for a self-signed certificate, the
certificate's SHA-256 fingerprint. DSM only lets administrators edit the reverse proxy, so make a dedicated account in
the administrators group, without 2-step verification. That is an administrator protected by its password alone:
anyone who has the password controls the NAS. Make one only for Rigging, with a long password used nowhere else. To
close file sharing to it, give it no access to any shared folder and deny it every application except DSM (Control
Panel > User & Group). It stays an administrator and can undo these from DSM, so they don't replace a strong password.
The agent on that host keeps the password. Rigging reads the rules (Control Panel > Login Portal >
Advanced > Reverse Proxy), adds HTTPS rules when asked, and changes or removes only the rules it made and that nobody
has edited since. DSM picks the certificate by name from its certificate list, so a wildcard certificate is easiest.
DSM's WebAPI for this isn't published by Synology and may change between DSM versions.

## Rigging's own Caddy

Optional. On a host with Arcane set up, an admin can have the agent deploy [Caddy](https://caddyserver.com) (Apache-2.0,
pinned by digest) as the Compose project `rigging-edge`. Nothing is made until someone asks for it, and no existing
container or DSM rule is changed.

- **Ports.** It takes 443, and 80 to redirect to it. Where something else holds 443 (DSM on a Synology NAS) it takes
  8443, and a plain HTTP port on the computer itself (8480) that DSM can send a name to.
- **Names and certificates.** Each name gets its own certificate from the agent's DNS-01 (the zone has to be set up on
  that host's agent). Keys are made and kept on the host, and the agent renews them.
- **Admin API.** A Unix socket in the agent's state folder, shared with that container only. Never a port.
- **No sign-in.** Caddy lets everyone through to each app's own sign-in, and removes identity headers a visitor sends.
- The agent has to find its state folder on the host, which it reads from its own container's mounts.
- The Arcane key needs `projects:delete` as well to update or remove it.
- An update downloads the new image before it touches the Caddy that's running, through a project named
  `rigging-edge-pull` that's never started and is removed again. If the download fails, nothing changes. If the new one
  doesn't start, the version from before is started again.
- A DSM rule that sends a name to Caddy is removed first. While DSM can't remove it, the route and Caddy stay, and the
  page says why.

## Arcane

Optional. With Arcane set up on a host (under **Settings > Container managers**, or with the variables below), Rigging installs from the
*Library* through it, starts, stops, restarts and redeploys apps, and shows and takes their
[backups](#app-backups). It needs Arcane 3, and the Arcane environment must
be the Docker host the agent runs on: Rigging picks the free port from that host and checks there that the container
runs.

1. In Arcane, make an API key on that one environment (a dedicated user with a custom role is best) with these
   permissions. Treat it as root on the host: whoever holds it can deploy any compose project. A missing one is named
   when it's needed.

   | Permission | For |
   | --- | --- |
   | `projects:list`, `projects:read` | Showing each app's Arcane project and compose file (secrets masked) |
   | `projects:create`, `projects:deploy` | Library installs; redeploying a project |
   | `containers:start`, `containers:stop`, `containers:restart` | Starting, stopping and restarting an app |
   | `containers:redeploy` | Redeploying an app that isn't an Arcane project |
   | `volumes:read` | Showing when each volume was last backed up |
   | `projects:backup`, `volumes:backup` | **Back up now** |
   | `projects:down` | **Back up now** on a running project, which Arcane stops for the copy |
   | `images:prune`, `containers:read` | Removing unused images ([disk use](#disk-use)), and checking first that it's this host |
   | `system:prune` (optional) | Only **Clear build cache**. In Arcane it also lets the key remove volumes, so leave it out unless you want that button |
2. Under **Settings > Container managers**, enter Arcane's address (for example `http://192.168.1.10:3552`), the key and, unless it's
   the local environment `0`, the environment. **Test**, then **Save**. Over plain `http` the key crosses the network
   in clear, so use `https` or a Docker network only the two share. A saved key is only ever sent to the address it was
   entered for.

| Variable | Default | What it does |
| --- | --- | --- |
| `RIGGING_ARCANE_URL` | not set | Arcane's `http` or `https` address. Redirects and proxies aren't followed |
| `RIGGING_ARCANE_API_KEY_FILE` | not set | A file holding the API key, readable by uid 1654 |
| `RIGGING_ARCANE_ENVIRONMENT` | `0` | The Arcane environment to use (`0` is Arcane's local one) |
| `RIGGING_ARCANE_WEB_URL` | the address above | Where people open Arcane, for links |

The *Library* installs a built-in app (Vaultwarden, Immich, Forgejo, Actual Budget, Audiobookshelf, Uptime
Kuma or whoami) as a new project as soon as you ask, with every image pinned by digest. A password an app needs (Immich's
database) is made on the host and kept in that project's `.env` in Arcane. Each install's network gets a random ending,
as a pasted file's does, so it never joins one that's already there. Rigging can't remove what it installed yet, so use
Arcane for that. A failed install can leave the project in Arcane: delete it there before trying the same name again.

**Vaultwarden starts with sign-ups on**, because your first account needs them. Until you turn them off, anyone who can
reach it, on your home network or through a web address you rig, can make an account. Once you have yours, open the
project's compose file in Arcane, add these lines under the `vaultwarden` service and redeploy:

```yaml
    environment:
      SIGNUPS_ALLOWED: "false"
```

### SHIP Directory

[SHIP Directory](https://github.com/joshlove007/SHIP-Directory) is a Samba Active Directory and SHIP's broker in one
container. SHIP's setup can link to Rigging to install it (the link is OwnWaters contract C28):

```text
https://<rigging>/library/install/ship-directory?realm=home.example.com&firstUser=ann&returnUrl=<SHIP's page>
```

**It can't be installed yet:** SHIP Directory hasn't published its first image, so the button is off. A later version of
Rigging pins that image and turns it on.

The link only fills in the boxes, and nothing in it is secret. You check the directory name (**it can never be changed
later**), the first person's user name and the port, click **Install** and [confirm it's you](#confirm-its-you).
Rigging installs the project `ship-directory` through Arcane, with a new volume for `/data`.

Only LDAPS is published, on 636. Tick **Also publish plain LDAP** for an app that can't use LDAPS and needs 389
(StartTLS). When a container already has 636 or 389, Rigging picks 6360 or 3890. It can't see a port that a program
outside Docker holds; the install then fails and says so, and you remove the project in Arcane before trying other ports.

The directory's certificate names only `dc1.<directory name>`, `dc1` and `localhost`. For apps that connect by the
computer's name or address, add `SD_LDAPS_NAMES` (for example `nas.example.com,192.168.1.10`) under the service's
`environment` in Arcane and redeploy.

The first person's password is made inside the container, in `/data/secrets/users`. Rigging never reads it:

```sh
docker exec ship-directory cat /data/secrets/users/<user name>.password
```

**Back to SHIP** is offered only when the link's `returnUrl` has the same scheme, host and port as the address saved for
SHIP under **Settings > Sign-in**. With no SHIP sign-in saved, go back to SHIP yourself.

This is the apps-only profile (LDAPS, and LDAP if you ask). The full domain controller needs a network of its own and isn't offered.

### Your own compose file

**Install apps > Use your own compose file** takes a compose file, and a `.env` if it needs one, pasted or uploaded (up
to 24,000 characters each). **Check it** shows in plain words what Rigging won't allow (red) and what you should know
before installing (yellow); **Install** deploys it through Arcane as a new project, then you can rig it.

Rigging deploys one complete file of ready-made images. It refuses anything that reaches the host or another app:
`privileged`, host networking, devices, added capabilities, the Docker socket, `build`, `include`, `extends`,
`secrets`, other apps' volumes and networks, and any setting it doesn't know. For folders on the host:

- A **named volume** needs nothing. It's always new: its real name gets a random ending, so it never picks up what
  another app left behind.
- A **folder** must be the app's own, `<allowed folder>/<project name>/...`, with no files in it yet and no other
  container using it. The allowed folder is added under **Settings > Container managers** (it takes 15 minutes), and
  the agent must be able to see it: mount it read-only into the agent at the same path. Folders must sit side by side,
  not one inside another that the app can write.
- `./data` is kept in Arcane's own folder for the project.

The `.env` is sent encrypted to the host. Every variable in the file must be in it or have a default. Values used in
`environment`, `command`, `entrypoint`, `healthcheck` and `labels` stay in the project's `.env` in Arcane, under names
starting `RIGGING_ENV_`, and Rigging hides them on the app's page; others (an image tag, a port, a folder) are written
into the compose file. A value with `$` in it needs single quotes. Rigging keeps neither file.

### Reach apps without a port forward

**Install apps > Reach apps without a port forward** installs Cloudflare's connector (`cloudflared`) through Arcane,
for a tunnel you made in Cloudflare. Your domain's DNS has to be at Cloudflare. Paste the tunnel's token (or the command
Cloudflare shows) and [confirm it's you](#confirm-its-you). The host's own alerts must be set up first
(**Settings > Alerts**, under *Alerts from each host's agent*), so the agent can say a way in was opened. Then, in Cloudflare, add each name as a public hostname
pointing at your reverse proxy, not at the app, so the proxy's sign-in still applies.

The token is sent encrypted to the host, kept only in that project's `.env` in Arcane, and hidden on the app's
page. Earlier agents also kept a copy in the secret store; an updated agent removes it when it starts. Cloudflare
handles https for these names, so it can see the traffic. Rigging doesn't write the hostnames, and its router checks
don't see them. A pasted compose file that runs a tunnel or remote-access client asks for the second factor too.

**App actions.** Start, stop and restart act on the app's containers (a compose `down` would remove them, and the app
would vanish from Rigging). Redeploy uses the app's Arcane project when there is one. Rigging refuses to stop itself or
Arcane.

### App backups

Arcane makes and keeps the backups. Set their schedules, remote storage and restores in Arcane. Rigging reads what
Arcane recorded, about once an hour, and each app's page says when every volume and host folder it uses was last backed
up, and whether that copy is off the host. An app is only as backed up as its oldest one. If Rigging can't check, it
says **unknown**, never "no backup". Project backups need Arcane 3.2 or newer; on 3.0 and 3.1 only volumes are counted
and copied. A backup whose copy off the host failed doesn't count, and neither does one made before the volume it's
named after (a volume removed and made again starts with none).

**Back up now** (also offered before a redeploy) backs up the app's Arcane project, stopping it for the copy so a
database in it is whole, then any volume that isn't in the project backup. Without an Arcane project only its volumes
are copied, while the app runs. A copy off the host is made when the last backup had one, and if that copy fails, Back
up now fails and the redeploy doesn't happen.

Host folders (bind mounts) are only in a backup when they're inside the project's folder, or you chose them for the
project's backup in Arcane. Rigging lists the others as having no Arcane backup, though something else on the host may
copy them.

## Router (UniFi)

Optional. Connect a UniFi console (**Network > Router settings**, through a host's agent on your network) and the
**Network** page shows the router and its internet link, the public address, UniFi devices, connected clients and port
forwards.
It flags risky forwards (a container reachable without your reverse proxy, plain HTTP, admin and database ports, wide
port ranges), offers to forward port 443 to your reverse proxy when nothing does, and adds, changes and deletes port
forwards. Changes reach the router right away, with no approval on the host, and every one is audited. Rigging never
touches firewall, VLAN or DHCP settings.

1. In the UniFi Network app, sign in as an admin that can change settings, then open **Settings > Control Plane >
   Integrations** and create an API key (name it `Rigging`). UniFi shows it once. The key is as powerful as that admin.
2. In Rigging, open **Network**, press **Connect UniFi** and choose the host whose agent is on your network. Enter:

   | Field | What to enter |
   | --- | --- |
   | Console address | `https://` and the console's LAN address, such as `https://192.168.1.1` |
   | API key | The key from step 1 |
   | Site | `default`, unless the console has several sites (the short name in the Network app's address bar) |
   | Certificate SHA-256 | For the console's self-signed certificate: see below. Empty for a publicly trusted one |

3. Press **Test**. With a self-signed certificate it answers with the certificate's SHA-256 fingerprint without sending
   the key. Check it against the one your browser shows for the console, paste it in, **Test** again and **Save**.

The key is kept by the agent, write-only, and only sent to the address it was saved for. Port forwards go through the
Network app's own API (`/proxy/network/api/s/{site}/rest/portforward`), which accepts the same key: UniFi's official
integration API has no port forwards.

Rigging changes and deletes the forwards it made. Any other one (made in UniFi, or changed there since) needs you to
confirm first.