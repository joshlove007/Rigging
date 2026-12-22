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
| Who becomes an admin | Just-in-time on first sign-in, but only for people in a mapped group (or app role). No mapping, no new admins. Never linked to an existing account by name or email |
| Roles | One role, Admin. The mapping already names the role, so a Viewer role can be added later without changing the config format |
| MFA | OIDC must prove MFA (`amr`/`acr`); otherwise Rigging's TOTP, or a refusal where the provider is set to require it (SHIP). LDAP and break-glass always use Rigging's TOTP |
| Sessions | Today's server-side sessions and `CredentialStamp`. Group membership rechecked at every sign-in and periodically; losing the group ends the sessions |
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
  (`local`, `oidc:<provider>`, `ldap`), only for display and audit.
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

- **Pre-linking only:** an admin runs `admin link` for each person. Obvious, but every new admin needs shell access to
  the server, and removing someone in Entra or AD doesn't stop the link (only the group recheck would).
- **JIT gated by group (recommended):** on first sign-in, a person whose token (or directory groups) maps to Admin gets
  an `Admins` row and a link. The answer to "who can become a Rigging admin?" is then one line of config pointing at
  one group or app role, managed where people are managed (AD, Entra, SHIP).

**Decision: JIT gated by group, with these rules.**
- No mapping configured means no JIT. Only pre-linked accounts (via the CLI) can sign in with that provider.
- JIT never attaches to an existing account. If the derived user name (from `preferred_username`, lower-cased and made
  valid) is taken, the sign-in is refused and audited, and an admin links it by hand.
- The Settings page and `admin list` show, per provider, the mapped groups and which admins came from each.
- The break-glass account is local only and never linked, so an IdP problem can't lock it out.

## 4. Authorization

- **Mapping:** per provider, `GroupMappings` maps a group key to a role (HomePort's setting name; HomePort maps to a group id, Rigging to a role name)
  (`GroupMappingRows`). Keys match exactly, case-insensitively for names. Key kinds: group name (SHIP, AD), DN (AD), SID
  (AD), object id (Entra groups), or app role value (Entra `roles` claim).
- **Entra:** recommend an **app role** (`Rigging.Admin`) assigned to a group, read from the `roles` claim. It avoids
  the groups overage (more than 200 groups turns into `_claim_names`) and sends only what Rigging needs.
- **SHIP:** the `groups` claim already holds only the client's filter (`Rigging-Admins`, `Rigging-Operators`), and SHIP
  refuses anyone outside `AllowedGroups` before issuing a code.
- **Incomplete lists fail closed.** Entra overage, `_ship_groups_truncated=true`, an LDAP read that `LdapGroupReader`
  marks truncated, or a referral means no role: the sign-in is refused and audited with the reason.
- **Rechecks:**
  - every sign-in uses the fresh groups;
  - OIDC sessions recheck with `prompt=none` on the first top-level page load after `RecheckHours` (default 8),
    as HomePort's `OidcRecheck` does. SHIP has no refresh tokens, so this is the only way;
  - LDAP sessions recheck server-side every 15 minutes with the search account (no browser round trip);
  - a definite "no" (not in the group, disabled, not found, another person) ends **all** of that admin's sessions from
    that method and is audited. "Can't reach the provider" keeps the session and retries in 15 minutes; the session's
    12-hour idle and 7-day absolute limits still apply.
- **Viewer role: not now.** Rigging v0 is mostly read-only already, and read-only API tokens exist. The mapping values
  are role names (`admin`), so `viewer` can be added later without a config change.

## 5. MFA policy

| Method | Rule |
| --- | --- |
| OIDC, provider proves MFA | Signed in; `SecondFactor=provider`. Proof is `amr` containing `mfa`, or `pwd` plus one of `otp`, `hwk`, `swk`, `fido`, `sms`, or `acr` equal to the provider's `TwoFactorAcr` (HomePort's `OidcAssurance`, ported) |
| OIDC, no proof, `TwoFactor: provider-or-totp` | Rigging's TOTP step, with the same enrollment page as today on first use |
| OIDC, no proof, `TwoFactor: provider` | Refused, audited ("the provider didn't prove MFA") |
| LDAP | Always Rigging's TOTP: a bind can't prove MFA |
| Break-glass | Always Rigging's TOTP (as today) |

- `TwoFactor` per provider: `provider-or-totp` (default), `provider` (refuse without proof) or `trust-provider`.
- **SHIP:** Rigging sends `acr_values=mfa`; `TwoFactor: provider` with `TwoFactorAcr: mfa`, as SHIP asks for Rigging admins.
- **Entra:** v2.0 ID tokens don't reliably carry `amr`, so the default is `provider-or-totp`. If a Conditional Access
  policy requires MFA for the Rigging app, Josh can set `TwoFactor: trust-provider` (open question 2).

## 6. Sessions and logout

- **Same sessions:** an OIDC or LDAP sign-in creates the same `AdminSessions` row and `__Host-rigging` cookie as today,
  inside the same transaction as the link check. The `CredentialStamp` rules stay: disable, enable, unlink or a role
  loss replaces the stamp and ends sessions.
- **Logout:** always local (revoke the row). For OIDC, also RP-initiated logout: redirect to the provider's
  `end_session_endpoint` with `id_token_hint` and `post_logout_redirect_uri=<PublicUrl>/signin`.
- **"Sign out everywhere":** revokes all of the admin's Rigging sessions; it doesn't sign them out of Entra or SHIP.
- **API tokens** act for an admin, so they stop working when that admin loses the role, is disabled or has no way in
  left; the token handler checks the admin row on every call.
- **Dependency:** SHIP's "Suite sign-in profile" (the shared OIDC, group, LDAP, break-glass and logout rules with
  test vectors) is being drafted by SHIP; its path follows when it's merged. This design follows it, and its tests run
  the vectors (section 9).
- **Back-channel logout (later work package):** `POST /signin/oidc/<provider>/backchannel`, validating the logout token
  like HomePort's `OidcLogoutToken` and ending sessions by `sid` (or `sub`). SHIP sends it when it disables or pauses an
  account, so it's worth doing as soon as SHIP's provider ships.

## 7. Security

### OIDC checks

- `state` (128 bits, single use, recorded in `ConsumedStates`), `nonce`, PKCE S256, all per attempt.
- Exact `iss` from discovery, `aud` = client id, signature, `exp`/`iat`/`nbf` with a two-minute skew, `azp` when
  present, `auth_time` against `max_age` when requested.
- Optional JWKS key pins (`PinnedKeys`, as HomePort's `OidcKeyPins`). Recommended for SHIP, which plans pinned keys.
- Discovery and JWKS over HTTPS only, no redirects, short timeouts. Secrets never in logs or errors.

### The callback, SameSite and the gate

- Rigging's session cookie is `SameSite=Strict`. A cross-site response from the provider therefore can't rely on it.
  **Decision:**
  - Use `response_mode=query` (a top-level GET; the code is single use and bound to PKCE).
  - Keep the correlation and nonce cookies `SameSite=Lax`, `__Host-`, at most 10 minutes long.
  - Not `form_post`: it needs `SameSite=None` cookies, and a cross-site POST doesn't carry a gate's Lax cookie either.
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

### Secrets, audit, break-glass

- Secrets only in files named by settings ending in `File` (Docker secrets): Entra client secret or certificate,
  SHIP client secret, LDAP bind password. Never in `appsettings.json`, the database or the UI.
- **Audit actions:** `admin.signin` (with method), `admin.signin.failed` (with reason code, never a password, code or
  token), `admin.signin.refused` (no role, no MFA, truncated groups, name taken), `admin.linked`, `admin.unlinked`,
  `admin.jit-created`, `admin.recheck.ended`, `signin.sso.disabled`, `signin.sso.enabled`.
- **Break-glass, LAN-only:** `Rigging:SignIn:LocalNetworks`, default loopback, RFC 1918 and `fc00::/7`. It only
  works with correct `Rigging:TrustedProxies` behind a proxy; Rigging warns at startup otherwise. Set to `any` to allow
  it everywhere.

### CLI (HomePort's shape)

| Command | What it does |
| --- | --- |
| `admin list` | As today, plus links per admin and the providers each can use |
| `admin link <user> <provider> <subject> [--issuer <issuer>]` | Links an OIDC identity (Entra: object id; SHIP: objectGUID). Issuer from discovery unless given |
| `admin link-ldap <user> [--as <sAMAccountName>]` | Looks the person up with the search account and links their `objectGUID` |
| `admin unlink <user> <provider> [--force]` | Removes a link and ends that admin's sessions from it. Refused when it's their last way in, unless `--force` |
| `admin sso off` / `admin sso on` | Emergency switch: refuses every OIDC and LDAP sign-in and ends their sessions; break-glass still works from the LAN. Stored as a setting and shown on every page while on |

Every command is one transaction with its audit entry and the stamp change, as today.

## 8. Configuration for Josh's NAS

Example only; ids are placeholders, secrets live in files. Rigging's address here is `https://rigging.josh-nas.com`.
Setting names follow HomePort's `oidc` and `ldap` settings where they mean the same thing.

```json
{
  "Rigging": {
    "PublicUrl": "https://rigging.josh-nas.com",
    "SignIn": {
      "LocalNetworks": [ "127.0.0.0/8", "192.168.0.0/16", "fc00::/7" ],
      "Providers": {
        "entra": {
          "Enabled": true,
          "Preset": "entra",
          "Name": "Microsoft",
          "TenantId": "josh-nas.com",
          "ClientId": "<application (client) id>",
          "ClientAuth": "certificate",
          "CertificateFile": "/run/secrets/rigging-entra.pfx",
          "GroupClaim": "roles",
          "GroupMappings": { "Rigging.Admin": "admin" },
          "TwoFactor": "provider-or-totp",
          "RecheckHours": 8,
          "SignOutAtProvider": true
        },
        "ship": {
          "Enabled": false,
          "Name": "SHIP",
          "Issuer": "https://ship.josh-nas.com",
          "ClientId": "rigging",
          "ClientSecretFile": "/run/secrets/rigging-ship-secret",
          "Scopes": [ "openid", "profile", "email", "groups" ],
          "GroupClaim": "groups",
          "GroupMappings": { "Rigging-Admins": "admin" },
          "TwoFactor": "provider",
          "TwoFactorAcr": "mfa",
          "PinnedKeys": [ "<SHIP JWKS key thumbprint>" ],
          "RecheckHours": 8,
          "SignOutAtProvider": true,
          "BackChannelLogout": true
        }
      },
      "Ldap": {
        "Enabled": false,
        "Hosts": [ "ldaps://win25vm01.local.josh-nas.com:636" ],
        "BaseDn": "DC=local,DC=josh-nas,DC=com",
        "BindUsername": "svc-ldap-read@local.josh-nas.com",
        "BindPasswordFile": "/run/secrets/rigging-ldap-bind",
        "GroupMappings": { "CN=Rigging-Admins,OU=Groups,DC=local,DC=josh-nas,DC=com": "admin" },
        "NestedGroups": true
      }
    }
  }
}
```

- Redirect URIs to register: `https://rigging.josh-nas.com/signin/oidc/entra/callback` (Entra, web platform) and
  `.../signin/oidc/ship/callback` (SHIP, Settings > Apps, with `AllowedGroups` and `GroupClaimFilter`).
- Entra: an app registration in tenant `josh-nas.com` with an app role `Rigging.Admin` assigned to a group, and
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
  - a `prompt=none` recheck that keeps the session, ends it, or meets an outage;
  - RP logout parameters; the continue page and the Strict cookie; an open-redirect `returnUrl` inside the state.
- **Fake LDAP:** `ILdapDirectory` (search, bind, read groups) with an in-memory fake; the real one wraps
  `System.DirectoryServices.Protocols`. Cases:
  - filter escaping, unknown user with the decoy bind, wrong password;
  - nested groups, truncation, a referral;
  - CA pin refusals;
  - throttle answers identical for known and unknown names.
  Live AD stays a manual check on Docker Desktop, never in CI.
- **SHIP's "Suite sign-in profile" vectors:** data files (OIDC checks, group mapping, LDAP rules, break-glass,
  logout) run by one theory each, so new vectors are added without code. A dependency on SHIP's doc; until it exists,
  the same cases come from this list.
- **CLI:** link, link-ldap, unlink (last way in), `sso off/on`, each with its audit and stamp change.

## 10. Work packages

| WP | Content | Depends on |
| --- | --- | --- |
| S1 | Schema (links, session columns, nullable password), the providers config model, `admin link/unlink/sso`, `LocalNetworks` for break-glass | |
| S2 | OIDC sign-in: handler per provider, Entra preset, callback and continue page, consumed states, key pins, MFA policy, JIT with role mapping, RP logout | S1 |
| S3 | Rechecks: `prompt=none` for OIDC, the server-side role check in `SessionRevalidation` | S2 |
| S4 | LDAP: `ILdapDirectory`, LDAPS with a CA pin, `admin set-ldap-ca`, `admin link-ldap`, group reads, throttle and decoy | S1 |
| S5 | Back-channel logout, the SHIP config profile, the SHIP vectors | S2, SHIP's provider |
| S6 | Docs: configuration, Entra and SHIP setup, LDAP as a transitional option | S2, S4 |

Later, not sign-in: SSO clients for wired apps (v1) should use `private_key_jwt` with SHIP where apps support it.

## 11. Open questions for Josh

1. **Enable LDAP sign-in on the NAS?** *Recommended: no.* It works without SHIP, but Rigging would then see AD
   passwords, and a bind can't prove MFA, so every LDAP sign-in also needs Rigging's TOTP. Use Entra now and SHIP when
   it ships. LDAP stays built and documented for standalone installs.
2. **Trust Entra for MFA?** *Recommended: `provider-or-totp` (ask for Rigging's TOTP unless `amr` proves MFA).* Switch to
   `trust-provider` only if a Conditional Access policy requires MFA for the Rigging app.
3. **JIT admins from the group, or pre-linking only?** *Recommended: JIT gated by the `Rigging.Admin` app role (Entra)
   and `Rigging-Admins` (SHIP).*
4. **Break-glass from the internet?** *Recommended: LAN only (`LocalNetworks` default).* Through HomePort's gate from
   outside, use Entra or SHIP.
5. **Recheck interval?** *Recommended: 8 hours for OIDC (`prompt=none`), 15 minutes for LDAP.* Shorter for OIDC means
   more redirects through the provider.
