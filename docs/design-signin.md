# Rigging sign-in design

**Status: proposal for Josh's review, 2026-12-22.** Nothing here is built yet. Sections end with a decision; the open
questions for Josh are at the end, each with a recommended default.

Josh's goal: "sign-ins figured out. It needs to do both LDAP and SSO with at least Entra ID but also SHIP."

## 1. Summary

| Topic | Decision |
| --- | --- |
| Main path | OIDC with ASP.NET Core's OpenIdConnect handler: authorization code, PKCE S256, `state`, `nonce` |
| Providers | From configuration, one to three, each with its own callback path. Entra ID now (a preset), and the only real SSO for a while. SHIP's provider comes after SHIP 1.2; once SHIP says its discovery URL is live, it's added as a generic OIDC issuer with configuration only |
| Break-glass | Today's local admin stays: password + TOTP, LAN-only by default, every use audited |
| LDAP | Optional, off by default, a transitional choice for standalone installs. LDAPS with a pinned CA, search with a read-only account, bind as the user, link by `objectGUID`. Always followed by Rigging's TOTP |
| Who becomes an admin | Just-in-time on first sign-in, only for people in a mapped group (or app role), and only active once the provider proved MFA or an existing admin approved it. Never linked by name or email |
| Roles | One role, Admin. The mapping already names the role, so a Viewer role can be added later without changing the config format |
| MFA | OIDC must prove MFA (`amr`/`acr`); otherwise Rigging's TOTP, or a refusal where the provider is set to require it (SHIP). LDAP and break-glass always use Rigging's TOTP |
| Sessions | Today's server-side sessions and `CredentialStamp`. An external admin's authorization has a stored deadline, enforced for pages, live pages and API tokens; losing the group ends everything |
| Shared code | None for now (agreed with HomePort and SHIP). Rigging mirrors HomePort's setting names and CLI shape, and runs SHIP's "Suite sign-in profile" test vectors once they exist |

## 2. Sign-in methods

| Method | Proves | Second factor | Where it works | Default |
| --- | --- | --- | --- | --- |
| SHIP (OIDC) | AD account via SHIP's broker | Required from SHIP (`acr=mfa`) | Anywhere | Off until SHIP announces its discovery URL (after SHIP 1.2) |
| Entra ID (OIDC) | Entra account in the tenant | From Entra if `amr` proves it, else Rigging's TOTP | Anywhere | Off until configured |
| LDAP (AD) | AD password, checked by a bind | Always Rigging's TOTP | Anywhere | Off |
| Local break-glass | Rigging password | Always Rigging's TOTP | Trusted networks only (LAN by default) | On (as today) |

The sign-in page shows one button per enabled provider and a "Sign in with a password" form (local accounts, and
directory accounts when LDAP is on). Every method ends in the same place: a server-side session for one row of
`Admins`.

## 3. Account model

### Schema (one migration)

- `Admins` (exists): `PasswordHash` becomes nullable, since external admins have no Rigging password. Add `Origin`
  (`local`, `oidc:<provider>`, `ldap`), `Status` (`active`, `pending`), `AuthorizedUntil` (null for local
  admins; section 4) and `EnrollmentCodeHash` (section 5).
- `AdminLinks` (new): `Id`, `AdminId`, `Provider` (the config id: `entra`, `ship`, `ldap`), `Issuer`, `Subject`,
  `CreatedAt`, `LastUsedAt`. Unique on (`Provider`, `Issuer`, `Subject`).
- `AdminSessions` (exists): add `Method` (`password`, `oidc:<provider>`, `ldap`), `SecondFactor` (`totp`,
  `provider`), `ProviderSid` (for back-channel logout), `IdTokenProtected` (encrypted, only for the logout hint),
  `CheckedAt` (the last group recheck).
- `ConsumedStates` (new, or in memory with a TTL): hashes of OIDC `state` values already used, kept 15 minutes.

### What identifies a person

| Provider | Link key | Why |
| --- | --- | --- |
| Entra | `tid` + `oid` | Entra's `sub` differs per application; `oid` is the object id. Same as HomePort |
| SHIP | `iss` + `sub` | SHIP's `sub` is the AD `objectGUID`, stable across renames |
| Generic OIDC | `iss` + `sub` | The standard |
| LDAP | `objectGUID` | Stable across renames and moves; `sAMAccountName` is only for lookup |

Email and user names are never used to link (SHIP sends `email_verified=false` by default, and AD `mail` isn't
verified).

### JIT provisioning or pre-linking

- **Pre-linking only:** every admin is linked with the CLI, which needs shell access for each new person.
- **JIT gated by group (recommended):** a person whose groups map to Admin gets an account and a link at first sign-in.
  "Who can become a Rigging admin?" is then one line of config naming one group or app role, managed in AD, Entra or SHIP.

**Decision: JIT gated by group, with these rules.**
- No mapping configured means no JIT. Only pre-linked accounts (via the CLI) can sign in with that provider.
- A JIT account is `active` at once only when the provider proved MFA on that very sign-in. Otherwise it's
  `pending`: it can't sign in or enroll until an existing admin approves it (section 5). LDAP JIT is always pending.
- JIT never attaches to an existing account. If the derived user name (from `preferred_username`, lower-cased and made
  valid) is taken, the sign-in is refused and audited, and an admin links it by hand.
- The Settings page and `admin list` show, per provider, the mapped groups and which admins came from each.
- The break-glass account is local only and never linked, so an IdP problem can't lock it out.

## 4. Authorization

- **Mapping:** per provider, `GroupMappings` maps a group key to a role, as HomePort's `GroupMappingRows` (which maps to
  a group id). Keys match exactly, case-insensitively for names: group name (SHIP, AD), DN or SID (AD), object id
  (Entra groups), or app role value (Entra `roles` claim).
- **Entra:** recommend an **app role** (`Rigging.Admin`) assigned to a group, read from the `roles` claim. It avoids
  the groups overage (more than 200 groups turns into `_claim_names`) and sends only what Rigging needs.
- **SHIP:** the `groups` claim already holds only the client's filter (`Rigging-Admins`, `Rigging-Operators`), and SHIP
  refuses anyone outside `AllowedGroups` before issuing a code.
- **Incomplete lists fail closed.** Entra overage, `_ship_groups_truncated=true`, an LDAP read that `LdapGroupReader`
  marks truncated, or a referral means no role: the sign-in is refused and audited with the reason.
- **Viewer role: not now.** Rigging v0 is mostly read-only already, and read-only API tokens exist. The mapping values
  are role names (`admin`), so `viewer` can be added later without a config change.

### Authorization freshness (ships with external sign-in)

A removed admin must lose access in bounded time on every path, not only when they next load a page.

- **Deadline:** every external admin has `AuthorizedUntil`. Each sign-in or successful recheck that finds the role sets
  it to now + the provider's window: `RecheckHours` for OIDC (default 8 hours), 15 minutes for LDAP.
- **Enforced everywhere:** past the deadline the admin isn't authorized, whatever the session or token says. The
  session handler checks it on every request, the live-page check (`SessionRevalidation`, and `LiveSession` before
  every write) checks it on Blazor operations, and the API token handler checks it on every call.
- **What a renewal must prove, all three:** the same identity (the link key), the role (group or app role), and an
  **enabled, unexpired account** at the provider. A disabled account can keep its groups and app-role assignments, so
  membership alone never renews. A status that can't be read (an attribute hidden from the search account, a missing
  field in an answer) is not an outage and never counts as success: the deadline isn't extended, and the audit says why.
- **Renewal per provider:**
  - LDAP: a background check with the search account, a few minutes before each deadline, for admins with live
    sessions or tokens. It reads `objectGUID`, the groups and the account state: `userAccountControl` without
    ACCOUNTDISABLE (0x2), and `accountExpires` 0, never (0x7FFFFFFFFFFFFFFF) or in the future. A lockout doesn't end
    access: anyone can lock an account with wrong passwords, so that would hand attackers a way to sign the admin out.
  - OIDC: a top-level page load after the deadline goes to the provider with `prompt=none` and back (HomePort's
    `OidcRecheck`; SHIP has no refresh tokens). The provider refuses disabled, expired or paused accounts there (Entra
    and SHIP both do), so a fresh token is the account check. Live pages, fetches and API calls can't do that, so they
    get "sign in again" or 401 until a page load or a fresh sign-in renews it.
  - Entra without a browser (optional): Microsoft Graph with an application permission, reading the user's
    `accountEnabled` (must be `true`) and the app role assignment. Without it, API tokens of an Entra admin stop at the
    deadline until that admin signs in; long-running automation should use a token of the local break-glass admin.
  - SHIP: `prompt=none` as above. SHIP also sends back-channel logout when it disables or pauses an account (S5).
- **Outages, bounded:** if the provider or directory can't be reached at all when a deadline passes, Rigging extends
  it once by `OutageGraceMinutes` (default 60), audited. After that, access stops until a check succeeds; the
  break-glass admin covers longer outages.
- **A definite "no"** (not in the group, disabled, expired, not found, another person) ends all of that admin's sessions, clears
  `AuthorizedUntil` (so tokens stop at once) and is audited.

## 5. MFA policy

| Method | Rule |
| --- | --- |
| OIDC, provider proves MFA | Signed in; `SecondFactor=provider`. Proof is `amr` containing `mfa`, or `pwd` plus one of `otp`, `hwk`, `swk`, `fido`, `sms`, or `acr` equal to the provider's `TwoFactorAcr` (HomePort's `OidcAssurance`, ported) |
| OIDC, no proof, `TwoFactor: provider-or-totp` | Rigging's TOTP step. A first enrollment needs an enrollment code (below) |
| OIDC, no proof, `TwoFactor: provider` | Refused, audited ("the provider didn't prove MFA") |
| LDAP | Always Rigging's TOTP: a bind can't prove MFA. A first enrollment needs an enrollment code |
| Break-glass | Always Rigging's TOTP (as today) |

- `TwoFactor` per provider: `provider-or-totp` (default), `provider` (refuse without proof) or `trust-provider`.
- **SHIP:** Rigging sends `acr_values=mfa`; `TwoFactor: provider` with `TwoFactorAcr: mfa`, as SHIP asks for Rigging admins.
- **Entra:** v2.0 ID tokens don't reliably carry `amr`, so the default is `provider-or-totp`. If a Conditional Access
  policy requires MFA for the Rigging app, Josh can set `TwoFactor: trust-provider` (open question 2).

### First enrollment establishes nothing by itself

Whoever first enrolls an authenticator owns the account from then on, so self-enrollment must never count as MFA. If
the provider allows password-only sign-in (or for LDAP, always), someone holding a mapped admin's password could win
that race. **Decision: provider-proven MFA activates; otherwise an existing admin approves.**

- A JIT account whose first sign-in carried MFA proof (or `trust-provider`) is active, with `SecondFactor=provider`. Later sign-ins without
  proof (under `provider-or-totp`) need an enrolled TOTP, which needs an enrollment code.
- Otherwise the account stays `pending` and the sign-in page says an admin must approve it. Nothing is enrolled yet.
- **Approval:** `admin approve <user>` (later also a button for an active admin) makes the account active and prints a
  one-time **enrollment code** (10 characters, 24 hours, only its hash stored). The approver hands it over out of band;
  the TOTP setup page asks for it before showing the QR code. A wrong code counts against the code throttle.
- The same code is required for every first TOTP enrollment: after `admin link`, `admin link-ldap`, `reset-totp` of an
  external admin, and (a small change to today) `admin create` and `reset-totp` of a local admin.

## 6. Sessions and logout

- **Same sessions:** an OIDC or LDAP sign-in creates the same `AdminSessions` row and `__Host-rigging` cookie as today,
  inside the same transaction as the link check. The `CredentialStamp` rules stay: disable, enable, unlink or a role
  loss replaces the stamp and ends sessions.
- **Logout:** always local (revoke the row). For OIDC, also RP-initiated logout: redirect to the provider's
  `end_session_endpoint` with `id_token_hint` and `post_logout_redirect_uri=<PublicUrl>/signin`.
- **"Sign out everywhere":** revokes all of the admin's Rigging sessions; it doesn't sign them out of Entra or SHIP.
- **API tokens** act for an admin, so they stop working when that admin loses the role, is disabled, or is past
  `AuthorizedUntil`; the token handler checks the admin row on every call (section 4).
- **Back-channel logout (later work package):** `POST /signin/oidc/<provider>/backchannel`, validating the logout token
  like HomePort's `OidcLogoutToken` and ending sessions by `sid` (or `sub`). SHIP sends it when it disables or pauses an
  account, so it's worth doing as soon as SHIP's provider ships.

## 7. Security

### OIDC checks

- `state` (128 bits, single use, recorded in `ConsumedStates`), `nonce`, PKCE S256, all per attempt.
- Exact `iss` from discovery, `aud` = client id, signature, `exp`/`iat`/`nbf` with a two-minute skew, `azp` when
  present, `auth_time` against `max_age` when requested.
- Optional JWKS key pins (`PinnedKeys`, as HomePort's `OidcKeyPins`). Recommended for SHIP, which plans pinned keys.
- **Entra tenant:** `TenantId` must be the tenant's GUID; `common`, `organizations`, `consumers` and domain names are
  refused at startup. Every token's `tid` must equal it, besides the exact issuer check.
- Discovery and JWKS over HTTPS only, no redirects, short timeouts. Secrets never in logs or errors.

### The callback, SameSite and the gate

- Rigging's session cookie is `SameSite=Strict`, so the provider's cross-site response can't rely on it. **Decision:**
  `response_mode=query` (a top-level GET; the code is single use and bound to PKCE), with `__Host-`, `SameSite=Lax`
  correlation and nonce cookies of at most 10 minutes. Not `form_post`: it needs `SameSite=None` cookies, and a
  cross-site POST doesn't carry a gate's Lax cookie either.
- After a successful callback, Rigging sets the session cookie and answers with a small same-origin "continue" page that
  navigates to the return URL. A redirect would still count as cross-site, and the Strict cookie would look missing.
- **HomePort's gate in front:** the callback is a top-level GET, so a Lax gate cookie is sent and the gate lets it
  through. If the gate's cookie is Strict, add a gate path rule for `/signin/oidc/*` (safe: state, PKCE and nonce
  protect it). Rigging inside HomePort's frame still signs in at the top level (the existing `FramedSignIn` notice).
- **Return URL:** kept inside the encrypted state, checked with `SignInPaths.LocalOrHome` before and after.

### LDAP

- `ldaps://` only (no StartTLS, no plain LDAP). The CA is pinned with the same checks as HomePort's
  `LdapCertificateAuthority`: PEM in `<data>/certs/ldap-ca.pem`, chain to it only, host name checked. For Josh: the
  AD CS root `local-WIN25VM01-CA`, not the DC's leaf certificate.
- Flow: bind as the read-only search account; search by `sAMAccountName` (RFC 4515 filter escaping) for one user with
  `objectGUID` and groups; bind as that user's DN with the typed password; read nested groups with
  `LdapGroupReader`'s rules (`tokenGroups` or the matching-rule-in-chain OID, truncation fails closed).
- No anonymous or empty-password binds. User passwords are never stored or logged.
- **Throttle:** `SignInThrottle` with `accountExists` from the search. For a name that isn't found, Rigging binds a
  fixed decoy DN so the round trips match, and answers "That didn't work." like any failure.
- The search account's password is in a file (`BindPasswordFile`).

### Secrets and audit

- Secrets only in files named by settings ending in `File` (Docker secrets): Entra client secret or certificate,
  SHIP client secret, LDAP bind password. Never in `appsettings.json`, the database or the UI.
- **Audit actions:** `admin.signin` (with method), `admin.signin.failed` (with reason code, never a password, code or
  token), `admin.signin.refused` (no role, no MFA, truncated groups, name taken), `admin.jit-created`,
  `admin.approved`, `admin.linked`, `admin.unlinked`, `admin.recheck.ended`, `admin.authorization.grace`,
  `admin.authorization.expired`, `signin.sso.disabled`, `signin.sso.enabled`.

### Break-glass, LAN-only

`Rigging:SignIn:LocalNetworks` (default loopback, RFC 1918 and `fc00::/7`; `any` allows everywhere) decides where the
local admin may sign in. The address it checks depends on an explicit topology, `Rigging:SignIn:ClientAddressFrom`:

- `connection` (no proxy): the TCP peer. Startup refuses this if `Rigging:TrustedProxies` is set.
- `proxy`: requires `Rigging:TrustedProxies`. The client address comes from **one authoritative pass** over the
  original headers, run once at the start of the pipeline. It replaces ASP.NET's forwarded-headers middleware (not
  layered on it), and its result (address, scheme, and whether the address was verified) is what break-glass, the
  sign-in throttle, sessions and the audit all use:
  1. Start at the TCP peer. If it isn't a trusted proxy, it's the client and every forwarded header is ignored.
  2. Otherwise walk the original `X-Forwarded-For` list right to left. Each entry is what the hop to its right saw, so
     it's believable only while that hop is a trusted proxy. The first entry that isn't a trusted proxy is the client
     (verified); entries further left are never read, so a spoofed prefix like `10.0.0.5, 203.0.113.7` resolves to
     `203.0.113.7`. The scheme comes from the `X-Forwarded-Proto` entry of the same hop.
  3. Break-glass is refused (the address is unverified) when the header is missing, any entry it had to read is
     unparsable, the chain is longer than 10 hops, or every entry is a trusted proxy. The proxy's own address (for
     example HomePort's gate on the LAN) is never the client. Leftover headers are never scanned again.

### CLI (HomePort's shape)

| Command | What it does |
| --- | --- |
| `admin list` | As today, plus links per admin and the providers each can use |
| `admin link <user> <provider> <subject> [--issuer <issuer>]` | Links an OIDC identity (Entra: object id; SHIP: objectGUID). Issuer from discovery unless given |
| `admin link-ldap <user> [--as <sAMAccountName>]` | Looks the person up with the search account and links their `objectGUID` |
| `admin approve <user>` | Activates a pending external admin and prints a one-time enrollment code for their TOTP setup |
| `admin unlink <user> <provider> [--force]` | Removes a link and ends that admin's sessions from it. Refused when it's their last way in, unless `--force`, and then it's deprovisioning (below) |
| `admin disable <user>` | As today, and also clears `AuthorizedUntil` and revokes the admin's API tokens, all in one transaction |
| `admin sso off` / `admin sso on` | Emergency switch: refuses every OIDC and LDAP sign-in and ends their sessions; break-glass still works from the LAN. Stored as a setting and shown on every page while on |

Every command is one transaction with its audit entry and the stamp change, as today.

**Removing the last link is deprovisioning.** `unlink --force` on an admin's last way in runs `admin disable` in the
same transaction: the account is disabled, the stamp replaced, every session ended, `AuthorizedUntil` cleared and
every API token revoked. There's no state where an admin has no way in but still holds live sessions or tokens.

## 8. Configuration for Josh's NAS

Example only; ids are placeholders, secrets live in files. Rigging's address here is `https://rigging.josh-nas.com`.
Setting names follow HomePort's `oidc` and `ldap` settings where they mean the same thing.

```json
{
  "Rigging": {
    "PublicUrl": "https://rigging.josh-nas.com",
    "SignIn": {
      "LocalNetworks": [ "127.0.0.0/8", "192.168.0.0/16", "fc00::/7" ], "ClientAddressFrom": "proxy",
      "Providers": {
        "entra": {
          "Enabled": true, "Preset": "entra", "Name": "Microsoft",
          "TenantId": "<tenant GUID of josh-nas.com>", "ClientId": "<application (client) id>",
          "ClientAuth": "certificate", "CertificateFile": "/run/secrets/rigging-entra.pfx",
          "GroupClaim": "roles", "GroupMappings": { "Rigging.Admin": "admin" },
          "TwoFactor": "provider-or-totp", "RecheckHours": 8, "SignOutAtProvider": true
        },
        "ship": {
          "Enabled": false, "Name": "SHIP", "Issuer": "https://ship.josh-nas.com",
          "ClientId": "rigging", "ClientSecretFile": "/run/secrets/rigging-ship-secret",
          "Scopes": [ "openid", "profile", "email", "groups" ],
          "GroupClaim": "groups", "GroupMappings": { "Rigging-Admins": "admin" },
          "TwoFactor": "provider", "TwoFactorAcr": "mfa", "PinnedKeys": [ "<SHIP JWKS key thumbprint>" ],
          "RecheckHours": 8, "SignOutAtProvider": true, "BackChannelLogout": true
        }
      },
      "Ldap": {
        "Enabled": false, "Hosts": [ "ldaps://win25vm01.local.josh-nas.com:636" ],
        "BaseDn": "DC=local,DC=josh-nas,DC=com",
        "BindUsername": "svc-ldap-read@local.josh-nas.com", "BindPasswordFile": "/run/secrets/rigging-ldap-bind",
        "GroupMappings": { "CN=Rigging-Admins,OU=Groups,DC=local,DC=josh-nas,DC=com": "admin" }, "NestedGroups": true
      }
    }
  }
}
```

- Redirect URIs to register: `https://rigging.josh-nas.com/signin/oidc/entra/callback` (Entra, web platform) and
  `.../signin/oidc/ship/callback` (SHIP, Settings > Apps, with `AllowedGroups` and `GroupClaimFilter`).
- Entra: an app registration in the `josh-nas.com` tenant (configured by its GUID) with an app role `Rigging.Admin` assigned to a group, and
  certificate credentials (preferred over a secret).
- The LDAP block is shown off, following SHIP's advice for the NAS (open question 1). The AD CS root goes in with
  `admin set-ldap-ca` (same as HomePort's command).

## 9. Test plan

- **Fake IdP in xunit:** an in-process issuer serving discovery, JWKS, the token endpoint and end-session, plugged into
  the OpenIdConnect handler's backchannel `HttpMessageHandler`. Tokens signed with a test RSA key. Cases:
  - a happy path for each preset;
  - wrong `iss`, wrong `aud`, wrong `nonce`, a replayed `state`, a missing PKCE verifier, an expired token, an unpinned
    key;
  - MFA proof present, absent with `provider-or-totp`, absent with `provider`, and `trust-provider`;
  - JIT with and without a mapping, a taken user name, Entra overage, `_ship_groups_truncated`;
  - first sign-in with and without MFA proof (active or pending), approval, a wrong or expired enrollment code;
  - a wrong `tid`, and `common` or `organizations` as the tenant;
  - a `prompt=none` recheck that keeps the session, ends it, or meets an outage; the provider refusing a disabled
    account at `prompt=none` ends it;
  - the Entra Graph check with `accountEnabled: false` and the app role still assigned (no renewal), and with the field
    missing (no renewal, no outage extension);
  - `AuthorizedUntil` with a fake clock: a page, a live-page write and an API token all refused after the deadline,
    one outage extension and no second one;
  - RP logout parameters; the continue page and the Strict cookie; an open-redirect `returnUrl` inside the state.
- **Fake LDAP:** `ILdapDirectory` (search, bind, read groups) with an in-memory fake; the real one wraps
  `System.DirectoryServices.Protocols`. Cases:
  - filter escaping, unknown user with the decoy bind, wrong password;
  - nested groups, truncation, a referral;
  - CA pin refusals;
  - throttle answers identical for known and unknown names;
  - the background recheck renewing, ending and meeting an outage;
  - **a disabled account whose groups haven't changed** (ACCOUNTDISABLE set) ends access at the deadline, and so do an
    expired `accountExpires` and an account state the search account can't read (no outage extension); a locked-out
    account renews.
- **Linux LDAPS integration tests** (trait `Needs=Docker`, skipped without Docker): a throwaway `rigging-test-*`
  Samba AD container with its own CA, testing the real `System.DirectoryServices.Protocols` path on Linux: the CA pin,
  a wrong host name, nested groups, binds. Josh's real AD stays a manual check.
- **Real browser through HomePort's gate** (Playwright, in a CI job before any OIDC release): a HomePort container in
  front of Rigging, Entra replaced by the fake IdP served over HTTPS, checking the callback with Lax and Strict gate
  cookies, the continue page, the framed sign-in notice, RP logout, and a `prompt=none` recheck after the deadline
  through the gate.
- **SHIP's "Suite sign-in profile" vectors:** SHIP is drafting the profile (OIDC checks, group mapping, LDAP rules,
  break-glass, logout) with test vectors; its path follows when it's merged. Its vector files run through one theory
  each, so new vectors need no code. Until then, the same cases come from this list.
- **CLI:** link, link-ldap, approve, unlink (last way in, with and without `--force`), disable, `sso off/on`, each
  with its audit and stamp change. `unlink --force` of the last link leaves no session, no `AuthorizedUntil` and no
  usable API token.
- **Break-glass topology:** a missing, malformed or over-long `X-Forwarded-For`, one naming only proxies, a spoofed
  one from an untrusted peer, and a trusted proxy forwarding `spoofed-private, actual-public-client` (refused: the
  client is the public address).

## 10. Work packages

| WP | Content | Depends on |
| --- | --- | --- |
| S1 | Shared core: schema (links, `Status`, `AuthorizedUntil`, enrollment codes, session columns, nullable password), the providers config model, sign-in completion shared by OIDC and LDAP (JIT, the MFA policy, approval and enrollment codes, session creation), `AuthorizedUntil` enforcement in the session, live-page and token checks, the **renewal interfaces** (an account-status check per provider returning renewed, refused, unreadable or unreachable, and the `prompt=none` contract) with fakes, `admin link/approve/unlink/disable/sso`, the single-pass client address that replaces the forwarded-headers middleware, the break-glass topology | |
| S2 | OIDC: handler per provider, Entra preset with the tenant checks, callback and continue page, consumed states, key pins, RP logout, the real-browser gate test | S1 |
| S3 | Renewal, implementing S1's interfaces: `prompt=none` for OIDC, the LDAP background recheck with the account state, the bounded outage grace, the optional Entra Graph check, the gate recheck test | S1 |
| S4 | LDAP: `ILdapDirectory`, LDAPS with a CA pin, `admin set-ldap-ca`, `admin link-ldap`, group and account-state reads, throttle and decoy, Linux LDAPS tests | S1 |
| S5 | Back-channel logout, the SHIP config profile, the SHIP vectors | S2, SHIP's provider |
| S6 | Docs: configuration, Entra and SHIP setup, LDAP as a transitional option | S2, S4 |

**Release rule:** S2 and S4 ship only together with S3. These are release criteria for any external sign-in, not later
hardening: expiry of authorization for sessions, live pages and API tokens; renewal that checks the account state; the
LDAP rechecks; and, for OIDC, the real-browser gate test and the `prompt=none` recheck test through the gate.

Later, not sign-in: SSO clients for wired apps (v1) should use `private_key_jwt` with SHIP where apps support it.

## 11. Open questions for Josh

1. **Enable LDAP sign-in on the NAS?** *Recommended: no.* It works without SHIP, but Rigging would then see AD
   passwords, and a bind can't prove MFA, so every LDAP sign-in also needs Rigging's TOTP. Use Entra now and SHIP when
   it ships. LDAP stays built and documented for standalone installs.
2. **Trust Entra for MFA?** *Recommended: `provider-or-totp` (ask for Rigging's TOTP unless `amr` proves MFA).* Switch to
   `trust-provider` only if a Conditional Access policy requires MFA for the Rigging app.
3. **JIT admins from the group, or pre-linking only?** *Recommended: JIT gated by the `Rigging.Admin` app role (Entra)
   and `Rigging-Admins` (SHIP), active at once only with provider-proven MFA, otherwise after `admin approve`.*
4. **Break-glass from the internet?** *Recommended: LAN only (`LocalNetworks` default).* Through HomePort's gate from
   outside, use Entra or SHIP.
5. **Authorization windows?** *Recommended: 8 hours for OIDC, 15 minutes for LDAP, and one 60-minute extension during
   an outage.* A shorter OIDC window removes people faster but sends browsers through `prompt=none` more often and
   pauses API tokens of Entra admins sooner (unless the optional Graph check is on).
