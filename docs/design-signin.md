# Rigging sign-in design

**Status: agreed design, 2026-12-22.** The owner decided the open questions (section 11), and SHIP reviewed it against its
provider plan. Nothing here is built yet. Rigging's work packages are R1 to R6 (section 10), so they don't clash with
SHIP's S numbers.

Rigging is part of OwnWaters, the owner's family of self-hosted apps (with HomePort, SHIP and others), and follows the
OwnWaters sign-in profile. The profile lives in SHIP's repository for now and moves to joshlove007/ownwaters later.

The owner's goal: "sign-ins figured out. It needs to do both LDAP and SSO with at least Entra ID but also SHIP."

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
| Sessions | Today's server-side sessions and `CredentialStamp`. An external admin's authorization has a stored deadline, enforced for pages, live pages and API tokens. Losing access at the provider stops everything within one window (section 4) |
| Shared code | None for now (agreed with HomePort and SHIP). Rigging mirrors HomePort's setting names and CLI shape, and follows the OwnWaters sign-in profile 1.4 (in joshlove007/OwnWaters: `docs/suite/sign-in-profile.md`), running its vectors (`docs/suite/sign-in-vectors.json`) |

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

**One password form, two routes.** A name that matches a local account with a password goes the local route only;
everything else goes to LDAP when it's on. A local password is never sent to the directory. When LDAP is on, every
attempt costs the same on both routes, so the answer and its timing don't reveal which names are local:
- local route: the real PBKDF2 check, plus a decoy search (for a random name that can't exist), a decoy group read on
  `DecoyDn` and one decoy LDAP bind with a fixed random password (never the typed one), so it makes the same round
  trips as the LDAP route.
  The decoys never decide anything: an error, a timeout or a full LDAP concurrency limit is waited out for the
  same time and then ignored, so break-glass works during a directory outage or flood;
- LDAP route: one decoy PBKDF2, plus the search, the group read and the real bind (for an unknown name, or past the
  lockout cap, the group read and the bind go to `DecoyDn`, the bind with the random password);
- a local name from outside `LocalNetworks` (section 7): a decoy PBKDF2, the decoy search, group read and bind, the password isn't
  checked at all, the answer is "That didn't work", and the attempt is audited.

The throttle never learns whether an account exists: every name uses the same tables (as PR #48 makes it for
today's form). An empty password is refused before routing, for every name, with the same answer and no directory
traffic or PBKDF2 on any route. A directory
person whose `sAMAccountName` equals a local admin's name can't use the password form until one is renamed, so
LDAP JIT refuses a taken name and `admin link-ldap` refuses a `sAMAccountName` that is a local admin's name.

## 3. Account model

### Schema (one migration)

- `Admins` (exists): `PasswordHash` becomes nullable, since external admins have no Rigging password. Add `Origin`
  (`local`, `oidc:<provider>`, `ldap`; display and audit only), `Status` (`active`, `pending`), `AuthorizedUntil`,
  `DeauthorizedAt` and `GraceUsedAt` (section 4), and `EnrollmentCodeHash` with `EnrollmentCodeExpiresAt`
  (section 5).
- **An external admin is any admin with an `AdminLinks` row**, however it was created (JIT, `admin link`,
  `admin link-ldap`). The deadline applies to every external admin, never by `Origin` and never by a null: for an
  external admin a null `AuthorizedUntil` means **not authorized**. Linking an account removes its Rigging password
  (`PasswordHash` cleared, `Origin` set), so one account is either the local break-glass kind or external, never both.
  Every link command (`admin link`, `admin link-ldap`) refuses the last local admin, counting only enabled local
  admins with TOTP enrolled. `admin reset-password` refuses an account with any link, so a linked account can never
  get a local password back. Making it local again is deliberate: `admin unlink --force` (which deprovisions it),
  then `reset-password`, `reset-totp` (a local first enrollment needs a code) and `admin enable`. Today `AdminCli.cs` sets the new hash
  whatever the account is; R1 changes that.
- `AdminLinks` (new): `Id`, `AdminId`, `Provider` (the config id: `entra`, `ship`, `ldap`), `Issuer`, `Subject`,
  `CreatedAt`, `LastUsedAt`, and `Grant`. `Issuer` is
  never null (SQLite's unique index treats nulls as distinct): the token's `iss` for OIDC, the fixed value `ldap`
  for LDAP. `Grant` is `cli` for a link made by `admin link` or `admin link-ldap`, `jit` for
  one made at a first sign-in. Unique on (`Provider`, `Issuer`, `Subject`). **An admin has links to one provider
  at most**, so one deadline always has one window and one recheck (a 15-minute LDAP bound can't be stretched by an
  8-hour Entra sign-in). Link commands and JIT refuse a second provider; `admin link ... --replace` moves an admin
  to another provider in one transaction, removing the old links, clearing `AuthorizedUntil`, recording
  `DeauthorizedAt`, replacing the `CredentialStamp` and ending sessions, so nothing in flight from the old provider lands.
- `AdminSessions` (exists): add `Method` (`password`, `oidc:<provider>`, `ldap`), `SecondFactor` (`totp`,
  `provider`), `ProviderIssuer` and `ProviderSid` (for back-channel logout), `IdTokenProtected` (encrypted, only for the logout hint),
  `CheckedAt` (the last group recheck).
- `RevokedIdentities` (new): `Provider`, `Issuer`, `Subject`, `RevokedAt`, `Kind` (`logout` or
  `deprovisioned`). It keeps a revocation even when no admin row or link exists (sections 4 and 6).
- `SsoGeneration` (a setting): a counter that `admin sso off` and `admin sso on` increment (section 4).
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
- No mapping configured means no JIT. Only pre-linked accounts (links with `Grant=cli`) can sign in with that
  provider, and for them **the link itself grants Admin**: sign-in and renewal still check the same identity and an enabled,
  unexpired account, and access is removed with `admin unlink` or by disabling the account at the provider. With a
  mapping, a pre-linked account also needs the role, at sign-in and at every renewal. A `jit` link never grants
  anything by itself: if the mapping is later removed, those admins have no role, so sign-in is refused and renewal
  is sign-in-again (section 4) until a mapping returns or an admin re-links them with the CLI, which turns the link
  into `cli`.
- `admin link` and `admin link-ldap` create the account when it doesn't exist yet (external, no password, active),
  so pre-linking never needs a local account first. When the account has no TOTP enrolled they print a one-time
  enrollment code (section 5), so a pre-linked admin without provider MFA isn't stuck.
- A JIT account is `active` at once only when the provider proved MFA on that very sign-in. Otherwise it's
  `pending`: it can't sign in or enroll until an existing admin approves it (section 5). LDAP JIT is always pending.
- JIT never attaches to an existing account. If the derived user name (from `preferred_username`, lower-cased and made
  valid) is taken, the sign-in is refused and audited, and an admin links it by hand.
- The Settings page and `admin list` show, per provider, the mapped groups and which admins came from each.
- The break-glass account is local only and can't be linked (every link command refuses the last local admin), so an IdP
  problem can't lock it out.

## 4. Authorization

- **Mapping:** per source (each provider, and LDAP), `GroupMappings` maps a group key to a role, as HomePort's
  `GroupMappingRows` (which maps to a group id). Mappings are never shared between sources (profile §2.5). Keys match
  exactly; names compare with ASCII-only case folding, as the profile says. Key kinds: the group's sAMAccountName (SHIP's
  `groups` claim; never a CN or DN), DN or SID (LDAP), object id (Entra groups), or app role value (Entra `roles`).
- **Entra:** recommend an **app role** (`Rigging.Admin`) assigned to a group, read from the `roles` claim. It avoids
  the groups overage (more than 200 groups turns into `_claim_names`) and sends only what Rigging needs.
- **SHIP:** the `groups` claim holds sAMAccountNames, already filtered to the client's `GroupClaimFilter`
  (`Rigging-Admins`, `Rigging-Operators`), and SHIP refuses anyone outside `AllowedGroups` before issuing a code.
- **Incomplete lists fail closed** (profile §2.5): no groups claim, an empty one, Entra's overage (`_claim_names`
  or `hasgroups: true`), `_ship_groups_truncated: true`, an LDAP `tokenGroups` read that fails or comes back incomplete, a mapping key that couldn't be resolved to a SID, or a
  referral means no role: the sign-in is refused and audited with the reason. With several matches the highest role
  wins (today there's only Admin).
- **Viewer role: not now.** Rigging v0 is mostly read-only already, and read-only API tokens exist. The mapping values
  are role names (`admin`), so `viewer` can be added later without a config change.

### Authorization freshness (ships with external sign-in)

A removed admin must lose access in bounded time on every path, not only when they next load a page.

- **Deadline:** every external admin (one with a link) has `AuthorizedUntil`; a null one means not authorized,
  never "no deadline". Each sign-in or successful recheck that finds the role (or, for a provider with no mapping, a `Grant=cli` link) sets it to now + the provider's window:
  `RecheckHours` for OIDC (default and maximum 8 hours, as profile §2.6 asks), 15 minutes for LDAP.
  `OutageGraceMinutes` (below) is at most 60 (§2.7). Startup refuses larger values.
- **No stale renewals or sign-ins:** an end-access, a back-channel logout and `admin sso off` record `DeauthorizedAt`. A
  renewal, and also a fresh sign-in, is applied only in the transaction that renews or creates the session, and only
  if `DeauthorizedAt` isn't later than the moment the attempt started (when its `state` was created). A renewal also
  needs the session still live and the `CredentialStamp` unchanged. Otherwise it's discarded, so a code SHIP issued
  just before it disabled the account can't undo that.
- **Checks that don't need an admin row:** a first JIT sign-in has no admin to carry `DeauthorizedAt`, so every
  attempt also records `SsoGeneration` and its start time in its state. The transaction that creates the account,
  link and session (and every renewal) refuses it if `SsoGeneration` changed since, or if `RevokedIdentities` has
  the identity with a `logout` later than the attempt's start, or any `deprovisioned` entry. So a code issued
  before `sso off` can't create an admin after `sso on`, and a logout that lands mid-way through a first sign-in
  wins.
- **Enforced everywhere:** past the deadline the admin isn't authorized, whatever the session or token says. The
  session handler checks it on every request, the live-page check (`SessionRevalidation`, and `LiveSession` before
  every write) checks it on Blazor operations, and the API token handler checks it on every call.
- **What a renewal must prove, all three:** the same identity (the link key), the role (group or app role), and an
  **enabled, unexpired account** at the provider. A disabled account can keep its groups and app-role assignments, so
  membership alone never renews. When Rigging reads the status itself (LDAP, the Graph check), a status that can't
  be read (an attribute hidden from the search account, a missing field, a group list cut short or a referral, an
  app-role read that fails) is **sign-in-again**: not an outage, not
  an end-access, audited with the reason. For these background checks, which have no browser, sign-in-again means
  the deadline isn't extended, so it lapses and the admin's sessions and tokens stop until an interactive sign-in. When the provider reads it (SHIP), it answers
  `temporarily_unavailable` instead (§2.7 rule 4), which is an outage.
- **Renewal per provider:**
  - LDAP: a background check with the search account, a few minutes before each deadline, for admins with live
    sessions or tokens. It reads `objectGUID`, the groups and the account state: `userAccountControl` without
    ACCOUNTDISABLE (0x2), and `accountExpires` 0, never (0x7FFFFFFFFFFFFFFF) or in the future. A lockout doesn't end
    access: anyone can lock an account with wrong passwords, so that would hand attackers a way to sign the admin out.
  - OIDC: first, Rigging itself fetches the provider's discovery document and JWKS, server to server. If that fails or
    times out, the result is **outage** (below) and no redirect happens. Otherwise a top-level page load after the
    deadline goes to the provider with `prompt=none` and back (HomePort's
    `OidcRecheck`; SHIP has no refresh tokens). A token that comes back is the account check: SHIP's authorize
    endpoint re-checks the account on every request, `prompt=none` included (enabled, `accountExpires`, Family pause,
    `AllowedGroups`), and Entra refuses disabled accounts. Renewals send `id_token_hint` (the stored ID token), so the
    provider answers for this admin. SHIP's provider answers in the order of the OwnWaters sign-in profile §2.7: a
    missing or bad hint is `invalid_request`; no session, or another person's session (never evaluated), is
    `login_required`; a status or group list it can't read is `temporarily_unavailable`, never `access_denied`; only
    a status it did read (disabled, expired, paused, not allowed, deleted) is `access_denied`. Rigging maps every
    answer as §2.7 says, to one of the profile's results, which R1's renewal interface has (Rigging has one role, so
    the profile's lower-role and same-role cases don't arise: a lower role is no role):
    - **renewed:** a code whose exchange succeeds, with an ID token that passes §2.2, whose `sub` equals the hint's,
      whose groups (or, with no mapping, a `Grant=cli` link) still give Admin, and that **proves a second factor** (`acr` equal
      to `TwoFactorAcr`, or `amr` containing `mfa`). Renewing an admin is an admin sign-in (§2.3), so this holds under
      `provider-or-totp` too: an Entra token without `amr` MFA is **sign-in-again**, and that interactive sign-in asks
      for Rigging's TOTP again. Only `trust-provider` (section 7) counts the provider's own policy as the proof.
      `AuthorizedUntil` moves forward, and the session's `ProviderSid`, `ProviderIssuer` and `IdTokenProtected` are
      updated from the new token, so a later back-channel logout finds it;
    - **end-access**, the definite "no" (below): only `access_denied` from a provider with `DeniedMeansDeprovision`
      on, which declares that it follows §2.7's rules 3 and 4 (it never answers about someone else in the browser,
      and never refuses on a status it couldn't read). The `ship` preset (R2) starts with it false; R5 turns it on
      once SHIP's provider passes the profile's `renewal.provider` vectors. The Entra preset and generic
      providers leave it false: Entra's `access_denied` can be about another account in the browser, or a
      Conditional Access block such as a location rule;
    - **sign-in-again:** `access_denied` from any other provider; `login_required`, `interaction_required` (for SHIP,
      `acr=mfa` can't be met silently), `consent_required`, `account_selection_required`; `invalid_request` and any
      other or unknown error (both logged, since retrying won't help); a code whose exchange gets an OAuth error body
      (`invalid_grant`, `invalid_client` and the like) other than the outage answers below; an ID token failing §2.2; a `sub` other than the hint's
      (checked first, so another person's token never ends this admin's access); groups that no longer map to
      Admin, or a list that's missing, empty or cut short; and a token without second-factor proof. **Never** a "no"
      and never an outage: this Rigging session ends and the browser goes through an interactive sign-in, which
      decides. The account, its links and its other sessions are kept, its deadline isn't extended, and its API
      tokens stay paused until the deadline is renewed. A disabled account, or one without the role, can't finish
      that sign-in (it's refused and audited there), so this never lets one back in;
    - **outage:** `server_error` or `temporarily_unavailable` in the callback; a token exchange that fails in
      transport, times out, or gets a 5xx, a 408 or a 429 (**whatever the body says**, OAuth error or not), a 4xx
      without an OAuth `error` body, or an `error` of `server_error` or `temporarily_unavailable`. This rule wins
      over every other mapping of a token-endpoint answer, as the profile's §2.7 says; no answer (the renewal's `state` expires after 5 minutes with no
      callback); and Rigging's own discovery or JWKS fetch failing before the redirect (then no redirect happens).
      Only this result gets the bounded extension (below). Once that's used or has run out, an outage is
      **sign-in-again**, which fails until the provider is back.
    - **Forged outages are bounded, not prevented.** The callback's error and the `code` come through the browser, so
      a removed admin could fake an outage. Rigging accepts that, as the profile does: it buys at most one extension,
      to the old deadline plus 60 minutes, and never after an end-access, a back-channel logout, `sso off` or a
      disable (they clear `AuthorizedUntil`). SHIP's back-channel logout on a disable or pause cuts it short.
  - Renewals send `acr_values=mfa` to SHIP but no `max_age`, so the session's second factor counts. `max_age`
    only bounds `auth_time`; only SHIP (rule 7, with `acr_values=mfa`) ties it to when the second factor was
    proved. For Entra, how fresh the MFA is depends on Conditional Access sign-in frequency (see section 5). Live pages,
    fetches and API calls can't follow a redirect, so they get "sign in again" or 401 until a page load or a fresh
    sign-in renews the deadline.
  - Entra without a browser (optional): Microsoft Graph with an application permission, reading the user's
    `accountEnabled` (must be `true`) and the app role assignment. Without it, API tokens of an Entra admin stop at the
    deadline until that admin signs in; long-running automation should use a token of the local break-glass admin (LAN-only unless the token has its own
    address limit, section 7).
  - SHIP: `prompt=none` as above. SHIP also sends back-channel logout when it disables or pauses an account (SHIP's
    S8, Rigging's R5).
- **Outages, bounded:** if the renewal's result is **outage** (for LDAP, the directory can't be reached; for the
  optional Graph check, Graph can't be reached) when a deadline passes, Rigging extends it once, audited, and records
  `GraceUsedAt`. The new deadline is the old `AuthorizedUntil` plus `OutageGraceMinutes` (default 60), never now
  plus the grace, and it's granted only while now is still before that; a deadline that lapsed longer ago stays
  lapsed. Only an admin still authorized gets it: `AuthorizedUntil` not null. An end-access, a back-channel logout,
  `admin sso off` and a disable all clear it, so none of them is ever extended, even if the provider then goes down.
  The extension counts as a renewal and is written the same way, as a compare-and-set in one transaction that checks:
  `AuthorizedUntil` still equals the value read when the attempt started (and so isn't null), `GraceUsedAt` is null,
  `DeauthorizedAt` isn't later than when the attempt started, the `CredentialStamp` is unchanged, the session is
  still live (for a check tied to a session) and SSO isn't switched off. So a logout, `sso off`, unlink or successful
  renewal that lands while the fetch is timing out wins, and two concurrent outage results give one extension. A
  second extension needs a successful renewal or interactive sign-in first (either clears `GraceUsedAt`). After that, access stops until a
  check succeeds; the break-glass admin covers longer outages.
- **A definite "no"** (**end-access**: for LDAP and the Graph check, a status Rigging read itself in full, such as not
  in any mapped group (from a complete group read against a configured mapping), disabled, expired or not found; a
  provider with no mapping configured is never end-access for a `jit` link, only sign-in-again; for OIDC, only `access_denied` from a provider with `DeniedMeansDeprovision`
  on, since §2.7 makes a lost group there sign-in-again) ends all
  of that admin's sessions, **revokes their API tokens** (as `admin disable` does, and as the profile's §2.7 asks:
  re-enabling the account later never brings old tokens back), clears `AuthorizedUntil`, records `DeauthorizedAt`
  and is audited. Sign-in-again and back-channel logout only pause tokens until the deadline is renewed.

## 5. MFA policy

| Method | Rule |
| --- | --- |
| OIDC, provider proves MFA | Signed in; `SecondFactor=provider`. Proof, as the OwnWaters sign-in profile defines it: `acr` equal to the provider's `TwoFactorAcr` (`mfa` for SHIP) or `amr` containing `mfa`. HomePort's broader "`pwd` plus `otp`/`hwk`/..." rule is left out so the apps agree |
| OIDC, no proof, `TwoFactor: provider-or-totp` | Rigging's TOTP step. A first enrollment needs an enrollment code (below) |
| OIDC, no proof, `TwoFactor: provider` | Refused, audited ("the provider didn't prove MFA") |
| LDAP | Always Rigging's TOTP: a bind can't prove MFA. A first enrollment needs an enrollment code |
| Break-glass | Always Rigging's TOTP (as today) |

- `TwoFactor` per provider: `provider` (refuse without proof; the default), `provider-or-totp` (the Entra preset's
  default, decision 2) or `trust-provider`. So a SHIP or generic provider that leaves it out never accepts a
  password-only sign-in plus Rigging's TOTP.
- **SHIP:** Rigging sends `acr_values=mfa`; `TwoFactor: provider` with `TwoFactorAcr: mfa`, as SHIP asks for Rigging
  admins. SHIP's `acr` is `mfa` or `pwd`, and its `amr` always includes `mfa` when a second factor was used.
- **Entra:** v2.0 ID tokens don't reliably carry `amr`, so the default is `provider-or-totp`. If a Conditional Access
  policy requires MFA for the Rigging app, the owner can set `TwoFactor: trust-provider` (decision 2).
- **MFA freshness for Entra:** `max_age` only bounds `auth_time`, and Entra ignores `acr_values`, so nothing
  Rigging sends makes Entra prove MFA again. If the owner wants Entra MFA re-proved on a schedule, they set **sign-in
  frequency** on the Rigging app's Conditional Access policy. Otherwise, under `provider-or-totp`, a renewal
  without `amr` MFA falls back to an interactive sign-in with Rigging's TOTP (section 4), which covers it.

### First enrollment establishes nothing by itself

Whoever first enrolls an authenticator owns the account from then on, so self-enrollment must never count as MFA. If
the provider allows password-only sign-in (or for LDAP, always), someone holding a mapped admin's password could win
that race. **Decision: provider-proven MFA activates; otherwise an existing admin approves.**

- A JIT account whose first sign-in carried MFA proof (or `trust-provider`) is active, with `SecondFactor=provider`. Later sign-ins without
  proof (under `provider-or-totp`) need an enrolled TOTP, which needs an enrollment code.
- Otherwise the account stays `pending` and the sign-in page says an admin must approve it. Nothing is enrolled yet.
- **Approval:** `admin approve <user>` (later also a button for an active admin) makes the account active and prints a
  one-time **enrollment code** (10 characters, valid 24 hours). Only its hash and expiry are stored
  (`EnrollmentCodeHash`, `EnrollmentCodeExpiresAt`), so the lifetime holds across restarts. Issuing a code (approve,
  link, `reset-totp`, `admin create`) sets both and replaces any earlier code. Using it is one check-and-clear: the
  transaction that stores the new TOTP secret also checks that the stored hash still matches the code entered and
  hasn't expired, and clears both, so a code works once, two tabs can't both enroll, and a code replaced after the
  prompt can't finish (that tab goes back to the code prompt); a code past its stored expiry is refused. The
  approver hands it over out of band; the TOTP setup page asks for it before showing the QR code. A wrong code counts
  against the code throttle.
- The same code is required for every first TOTP enrollment: after `admin link`, `admin link-ldap`, `reset-totp` of an
  external admin, and (a small change to today) `admin create` and `reset-totp` of a local admin.

## 6. Sessions and logout

- **Same sessions:** an OIDC or LDAP sign-in creates the same `AdminSessions` row and `__Host-rigging` cookie as today,
  inside the same transaction as the link check. The `CredentialStamp` rules stay: disable, enable, unlink, the
  other credential CLI commands and an end-access replace the stamp and end sessions. A lost group found by an OIDC
  renewal is sign-in-again (section 4): only that session ends and the stamp stays.
- **Logout:** always local (revoke the row). For OIDC, also RP-initiated logout: redirect to the provider's
  `end_session_endpoint` with `id_token_hint` and `post_logout_redirect_uri=<PublicUrl>/signin`, registered exactly
  with the provider next to the redirect URI.
- **"Sign out everywhere":** revokes all of the admin's Rigging sessions; it doesn't sign them out of Entra or SHIP.
- **API tokens** act for an admin, so they stop working when that admin loses the role, is disabled, or is past
  `AuthorizedUntil`; the token handler checks the admin row on every call (section 4).
- **Back-channel logout (R5; SHIP's S8):** `POST /signin/oidc/<provider>/backchannel`, validating the logout token like
  HomePort's `OidcLogoutToken`, by the profile's §2.6 rules:
  - signature (pinned keys), `alg`, `iss` and `aud` as for ID tokens;
  - `exp` present and after now minus 60 s; `iat` not after now plus 60 s and not older than 300 s;
  - `jti` present and not seen before, remembered per (`iss`, `jti`) for at least 10 minutes, so one issuer's `jti`
    can't block another's logout;
  - **`events` a JSON object whose `http://schemas.openid.net/event/backchannel-logout` member is itself a JSON
    object** (a string or any other type is refused);
  - `sub` or `sid` present, and `nonce` absent.

  It ends the sessions matching **(`iss`, `sid`)**, or every session of **(`iss`, `sub`)** when there's no `sid`; never
  `sid` alone, since `sid` and `sub` are only unique within an issuer. It then finds the admin: from the
  (`iss`, `sub`) link when `sub` is present, even if no session matched (an admin who only uses API tokens), and
  otherwise from the sessions the (`iss`, `sid`) match found. With `sub`, it also records (`iss`, `sub`) in
  `RevokedIdentities` as `logout`, even when no admin or link exists yet, so a first sign-in in flight can't finish
  (section 4). For that admin it clears `AuthorizedUntil` and records `DeauthorizedAt`, so API tokens and other sessions pause until a later renewal or sign-in succeeds: SHIP sends the same logout when it
  disables or pauses an account, and Rigging can't tell that apart from an ordinary sign-out. Worth doing as soon as
  SHIP's provider ships.

## 7. Security

### OIDC checks

The ID token checks are the OwnWaters sign-in profile's §2.2, with its reason tokens, so its `idToken` vectors apply as is:
- `state` (128 bits) and `nonce` fresh per attempt and single use (`state` recorded in `ConsumedStates`); PKCE S256
  with a 43-character verifier from 32 random bytes, never `plain`.
- `alg` is the provider's (RS256), never `none` or HMAC; `iss` equals the configured issuer exactly; `aud` is the
  client id or an array containing it, and any other value in it must be in `TrustedAudiences` (empty by default, so
  refused; the vector runner fills it from the cases' `context.trustedAudiences`); more than
  one `aud` needs `azp` present and equal to the client id; `sub` present.
- Clock skew is 60 seconds: `exp` after now minus 60 s; `iat` and `nbf` not after now plus 60 s.
- **`auth_time` in the future is refused**, even when `max_age` was sent: not after now plus 60 s. When Rigging sent
  `max_age`, `auth_time` must be present and now minus `auth_time` at most `max_age` plus 60 s.
- **A step-up (`prompt=login`, `max_age=0`)** is judged from when Rigging started the request, never from now, which
  would refuse a sign-in whose second factor took over a minute. The profile allows 60 s before the start; confirming
  it's them is stricter (confirm-its-you): `auth_time` must be later than the start. A token that fails only this can
  still confirm with a provider other than SHIP, where confirm-its-you allows the recent sign-in instead.
- The stock ASP.NET handler doesn't do all of this: it accepts `aud` when any value matches, only warns about a
  missing `azp`, allows five minutes of skew, and doesn't check a future `iat` or `auth_time`. R2 adds its own
  audience validator, a 60 s `ClockSkew` and explicit `iat`, `azp` and `auth_time` checks.
- Discovery and JWKS cached; an unknown `kid` refreshes them at most once a minute.
- **Key pins:** `PinnedKeys` is a list (as HomePort's `OidcKeyPins`), so a provider can pre-announce its next key. A
  pin is the RFC 7638 SHA-256 thumbprint of the key material, compared with the key that actually verified the
  signature, never with a `kid` (anyone serving the JWKS can reuse a `kid`). A token signed by a key that isn't pinned
  is refused. When the JWKS lists a key that isn't pinned, Rigging logs a
  warning and shows it on the Settings page, so the next key can be pinned before it starts signing; a rebuilt DC
  means a new SHIP key and a re-pin. Recommended for SHIP; optional for Entra, whose keys rotate without notice.
- **Client authentication** is switchable per provider with `ClientAuth`: `secret` (SHIP now,
  `client_secret_basic`), `certificate` (Entra) or `private_key_jwt` (SHIP later), so moving is configuration only.
- **Entra tenant:** `TenantId` must be the tenant's GUID; `common`, `organizations`, `consumers` and domain names are
  refused at startup. Every token's `tid` must equal it, besides the exact issuer check.
- Discovery and JWKS over HTTPS only, no redirects, short timeouts. Secrets never in logs or errors.
- **Where Rigging differs from the profile:** the profile's §2.3 has the provider prove the second factor for an admin
  role. Rigging allows two exceptions, both opt-in per provider:
  - `provider-or-totp` (the Entra preset's default, decision 2) accepts Rigging's own TOTP after a sign-in without
    proof, the way the profile already does for LDAP (§4). Entra puts `amr` in ID tokens only when the app's manifest
    enables it, and the TOTP is bound to the account by an enrollment code.
  - `trust-provider` treats every sign-in as MFA-proven, so JIT admins also activate at once. It's only for a
    provider that enforces MFA itself for this app (an Entra Conditional Access policy), and Settings shows it as a
    deviation. Rigging has no non-admin role, so it never offers the
  profile's "sign in again with your second factor" fallback.
  - `provider-or-totp` doesn't weaken renewal: a `prompt=none` renewal still needs the provider's proof (§2.7), and
    without it the admin signs in again interactively, with TOTP. `trust-provider` does: its renewals count the
    provider's policy as proof, a declared deviation from §2.7 that comes with the same Settings warning.

### The callback, SameSite and the gate

- Rigging's session cookie is `SameSite=Strict`, so the provider's cross-site response can't rely on it. **Decision:**
  `response_mode=query` (a top-level GET; the code is single use and bound to PKCE), with `__Host-`, `SameSite=Lax`
  correlation and nonce cookies of at most 10 minutes. Not `form_post`: it needs `SameSite=None` cookies, and a
  cross-site POST doesn't carry a gate's Lax cookie either.
- After a successful callback, Rigging sets the session cookie and answers with a small same-origin "continue" page that
  navigates to the return URL. A redirect would still count as cross-site, and the Strict cookie would look missing.
- **HomePort's gate in front:** the callback (and the `prompt=none` renewal's return) is a cross-site top-level GET.
  With **Host-only cookie** on for gate app 23 (Rigging's app in HomePort; on by default for new apps), the gate's
  own cookie is `SameSite=Lax`, is sent, and the gate lets the callback through. With it off, the gate relies on the
  shared Organizr cookie, which it ignores on cross-site requests, so the callback is turned away. Then app 23 needs
  a **Public** path rule with the prefix `/signin/oidc/` (safe: state, PKCE and nonce protect it), from R2 on.
  HomePort's path rules are literal prefixes matched by whole segments, not globs, so `/signin/oidc/*` would match
  nothing; `/signin/oidc/` (stored as `/signin/oidc`) covers every provider's callback.
- **Back-channel logout through the gate:** SHIP's logout is a server-to-server POST with no gate cookie at all, so
  whatever the cookie settings, the gate would turn it away. It **always** needs a Public path rule: either
  `/signin/oidc/ship/backchannel` alone, or the `/signin/oidc/` rule above if app 23 has it. Inside Rigging the
  endpoint is anonymous and exempt from antiforgery; the signed logout token is its only authentication. This rule
  is a HomePort change on gate app 23, made when R5 lands; HomePort raises its usual "a path was made public" alert,
  which is expected. Rigging inside HomePort's frame still signs in at the top level (the existing `FramedSignIn` notice).
- **Return URL:** kept inside the encrypted state, checked with `SignInPaths.LocalOrHome` before and after.

### LDAP

**What's built** (a first version, adapted from HomePort; the rest of this section is the fuller plan): LDAPS only with
the CA pin, search account then bind as the person, groups by sAMAccountName or DN, a cap of 3 wrong passwords per
account in 30 minutes, settings in the database, and 8-hour sessions until a background recheck exists. Not built yet:
`tokenGroups` and SIDs, the lockout-policy and decoy-DN checks, equal-cost routing and `admin link-ldap`.

- `ldaps://` only. The profile also allows StartTLS; Rigging doesn't, so a downgrade can never leave a plain
  connection. The CA is pinned with the same checks as HomePort's
  `LdapCertificateAuthority`: PEM in `<data>/certs/ldap-ca.pem`, chain to it only, host name checked. With AD CS, for example: the
  AD CS root `example-DC1-CA`, not the DC's leaf certificate.
- Flow: bind as the read-only search account; search by `sAMAccountName` (RFC 4515 filter escaping) for one user with
  `objectGUID`; then **one** base-scope read of that entry's `tokenGroups` with the search account (nested groups and
  the primary group, as SIDs; `tokenGroups` only comes back on a base-scope read), all before the bind; then bind as
  that user's DN (RFC 4514 escaping for any DN Rigging builds) with the typed password. LDAP group mappings are
  matched by SID: keys given as a DN or name are resolved to SIDs at startup and at the daily check, so there are
  no per-attempt name reads (unlike `LdapGroupReader`'s in-chain search and name lookups). Every route is one
  search, one group read, one bind and one PBKDF2, and nothing is read after the bind, so a correct password costs no
  extra round trip. The link key is the `objectGUID` as 36-character lower-case text in .NET's byte order
  (profile §6), the same text as SHIP's `sub`.
- An empty password never reaches the server (AD would accept it as an unauthenticated bind); it's refused before
  routing, as above. No
  anonymous binds. User passwords are never stored or logged. An unknown user, a wrong password, a disabled account
  and an expired password all answer "That didn't work." So do the answers after a successful bind: no role, a
  group list cut short, a taken name, and a new account left pending approval. Such a refusal also counts as a
  failure in `SignInThrottle` and in the lockout count (never `Succeeded()`), so the throttle state can't reveal a
  correct password either. Otherwise the answer would confirm the
  password of any directory account to anyone. The reason goes only to the audit (and Settings shows pending
  accounts). This narrows profile §2.5, which has the app say why; OIDC sign-ins still show the reason, since there
  the provider checked the password.
- **Lockout protection:** AD locks an account after its `lockoutThreshold` bad passwords, domain-wide, so an
  open form could lock anyone out. Rigging caps directory failures **per account, across all addresses**
  (`MaxFailuresPerName`, default 3, no grace allowance), keyed by the found `objectGUID` (made-up names by the typed
  name) and counted the way AD counts: the count goes back to 0 only after a full `lockoutObservationWindow` with
  no failure, and every failure starts that window again. The user search itself also returns the account's
  `badPwdCount`, `badPasswordTime` and `msDS-ResultantPSO` (no extra round trip). These searches go to the PDC
  emulator, which holds the authoritative count: `PdcHost`, or the DC named by the domain's `fSMORoleOwner`, found at
  startup and again at the daily check; LDAP stays off if neither is known or that lookup fails. The count is treated as 0 when `badPasswordTime`
  plus the observation window is in the past, since AD only resets it on the next failure or success, and the
  threshold and window come from the account's resultant policy: the domain's, or a fine-grained policy (PSO) looked up
  in a cache Rigging fills at startup and at the daily check, so there's no per-attempt lookup. An account whose
  policy points at a PSO that isn't in the cache gets no real bind (the decoy instead) and the cache is refreshed.
  When PSOs exist, an empty `msDS-ResultantPSO` is ambiguous (a hidden attribute looks the same as "no PSO"), so
  that account's budget uses the lowest threshold among the domain policy and every PSO. `badPasswordTime` comparisons allow
  60 s of clock skew, counted against the user. **A real bind needs a known budget:** the
  remaining failures are the threshold minus 1, minus `badPwdCount`, minus Rigging's own binds for that `objectGUID`
  that are still in flight or that failed after this attempt's search was sent (its `badPwdCount` can't include
  them). Per `objectGUID`, Rigging keeps a reservation taken atomically before each bind and a log of its failed
  binds with their completion times, kept for the observation window; a bind that times out on Rigging's side counts
  as failed, since the DC may still record it. So two attempts can't both spend the last failure, whether their
  binds overlap or one finishes between the other's search and bind. (With a threshold of 0 there's no budget to keep, and only Rigging's cap applies.) With no budget left the real
  bind is skipped; failures from other apps are covered too. If the budget can't be determined (`badPwdCount`,
  `badPasswordTime` or the policy unreadable), there's no real bind either: the decoy runs instead. Past the cap, or when the bind is skipped, the name gets "That
  didn't work" and Rigging binds `DecoyDn` with the random password instead, so every route stays one search, one
  group read, one bind and one PBKDF2. At startup Rigging reads the domain's `lockoutThreshold` and observation window. A threshold of 0 means accounts never lock: the check passes and the
  cap stays as a brute-force limit. Otherwise LDAP stays off if the cap isn't below the threshold, or if they can't
  be read, or if PSOs exist but the search account can't read them or
  can't read `msDS-ResultantPSO` (checked at startup on the search account's own entry, since an unreadable
  attribute looks like "no PSO"), or if any PSO's threshold (other than 0) isn't
  above the cap. The cost is that a person can be kept out of Rigging's LDAP form (not the domain) by
  someone guessing at their name; Entra, SHIP and break-glass still work.
- **Admission before any LDAP traffic:** an address that has used up its allowance in `SignInThrottle`'s
  per-address table is answered "Too many attempts" before Rigging searches or binds, so a throttled client can't
  keep loading the domain controller. This check doesn't depend on the name, so it reveals nothing about accounts.
  LDAP work also runs through a small concurrency limit (4 at once by default; more wait briefly, then get "That didn't
  work", the same answer the local route gives when its decoys can't run), which bounds the load from many addresses.
- **Throttle:** after admission, `SignInThrottle` per address and per name, with the same tables for every name; it
  never learns whether the account exists. For a name that isn't found, Rigging binds a
  **decoy DN that isn't an object** (`DecoyDn`, under the base) with a fixed random password, never the typed one
  (so a mistyped break-glass name never sends its password to the directory), and the round trips match;
  AD answers it with the same error 49. The decoy must never be a real account: every unknown-name attempt would add
  to its bad-password count, and anyone could lock it out. Rigging checks with the search account that the DN
  doesn't exist when LDAP starts and once a day. LDAP sign-in is turned off (logged, audited and shown in Settings)
  if the DN exists, and also if the check can't complete (an error or a timeout). While it's off because a check
  couldn't complete, the check retries every 5 minutes with backoff, and LDAP comes back on once one succeeds.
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
local admin may sign in (decision 4), and it's checked on **every request** of a local admin's session, not only at
sign-in, so a session cookie carried outside stops working. A local admin's API tokens are limited to
`LocalNetworks` too, unless a token is created with its own `TokenNetworks` limit (audited). That exception, for
automation outside the LAN, is a declared difference from profile §5, which speaks of sign-in. As the profile's §5 asks, every use is audited and a banner shows while it's
signed in; a security alert follows once Rigging has an alert channel. The address it checks depends on an explicit topology, `Rigging:SignIn:ClientAddressFrom`:

- `connection` (no proxy): the TCP peer. Startup refuses this if `Rigging:TrustedProxies` is set.
- `proxy`: requires `Rigging:TrustedProxies`. The client address comes from **one authoritative pass** over the
  original headers, run once at the start of the pipeline. It replaces ASP.NET's forwarded-headers middleware (not
  layered on it), and its result (address, scheme, and whether the address was verified) is what everything uses: it
  sets `Connection.RemoteIpAddress` and the request scheme, so break-glass, the sign-in throttle, sessions, the
  audit, WP2's agent endpoints and `ApiTokenHandler` (`ApiTokenThrottle` and per-token `TokenNetworks` limits) all
  see the same client. An unverified result leaves the TCP peer's address in place, marked unverified, and every
  address check fails closed on it: break-glass and address-limited API tokens are refused.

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
| `admin link <user> <provider> <subject> [--issuer <issuer>] [--replace]` | Links an OIDC identity (Entra: object id; SHIP: objectGUID); issuer from discovery unless given. Creates the account if it doesn't exist; a local account loses its password. Refuses the last local admin, and an admin linked to another provider unless `--replace` |
| `admin link-ldap <user> [--as <sAMAccountName>] [--replace]` | Looks the person up with the search account and links their `objectGUID`. Same rules as `admin link`: creates the account if needed, clears a local password, refuses the last local admin, prints an enrollment code |
| `admin reset-password <user>` | As today for a local admin. Refuses an account with any link; to make one local again: `unlink --force`, `reset-password`, `reset-totp`, `admin enable` |
| `admin approve <user>` | Activates a pending external admin and prints a one-time enrollment code for their TOTP setup. For an active admin who has never enrolled, issues a fresh code (the old one stops working) |
| `admin unlink <user> <provider> [--force]` | Removes a link and ends that admin's sessions from it. Refused when it's their last way in, unless `--force`, and then it's deprovisioning (below) |
| `admin disable <user>` | As today, and also clears `AuthorizedUntil` and revokes the admin's API tokens, all in one transaction |
| `admin sso off` / `admin sso on` | Emergency switch: refuses every OIDC and LDAP sign-in, ends their sessions, clears `AuthorizedUntil` and records `DeauthorizedAt` for every external admin (so their API tokens stop), increments `SsoGeneration` (so sign-ins already in flight, including first JIT sign-ins, can't finish), and stops all renewals and outage extensions while it's on; break-glass still works from the LAN. Stored as a setting and shown on every page while on |

Every command is one transaction with its audit entry and the stamp change, as today.

**Removing the last link is deprovisioning.** `unlink --force` on an admin's last way in runs `admin disable` in the
same transaction: the account is disabled, the stamp replaced, every session ended, `AuthorizedUntil` cleared and
every API token revoked. The removed identity is kept in `RevokedIdentities` as `deprovisioned`, so JIT never
creates a new admin for it, even after a rename gives it an unused user name; only an explicit `admin link` of
that identity clears the entry. There's no state where an admin has no way in but still holds live sessions or
tokens.

## 8. Configuration for a Synology NAS

Example only; ids are placeholders, secrets live in files. Rigging's address here is `https://rigging.example.com`.
Setting names follow HomePort's `oidc` and `ldap` settings where they mean the same thing.

```json
{
  "Rigging": {
    "PublicUrl": "https://rigging.example.com",
    "SignIn": {
      "LocalNetworks": [ "127.0.0.0/8", "192.168.0.0/16", "fc00::/7" ], "ClientAddressFrom": "proxy",
      "Providers": {
        "entra": {
          "Enabled": true, "Preset": "entra", "Name": "Microsoft",
          "TenantId": "<tenant GUID of example.com>", "ClientId": "<application (client) id>",
          "ClientAuth": "certificate", "CertificateFile": "/run/secrets/rigging-entra.pfx",
          "GroupClaim": "roles", "GroupMappings": { "Rigging.Admin": "admin" },
          "TwoFactor": "provider-or-totp", "RecheckHours": 8, "SignOutAtProvider": true
        },
        "ship": {
          "Enabled": false, "Preset": "ship", "Name": "SHIP", "Issuer": "https://ship.example.com",
          "ClientId": "rigging", "ClientAuth": "secret", "ClientSecretFile": "/run/secrets/rigging-ship-secret",
          "Scopes": [ "openid", "profile", "email", "groups" ],
          "GroupClaim": "groups", "GroupMappings": { "Rigging-Admins": "admin" },
          "TwoFactor": "provider", "TwoFactorAcr": "mfa", "PinnedKeys": [ "<RFC 7638 thumbprint, current key>", "<thumbprint, next key>" ],
          "RecheckHours": 8, "SignOutAtProvider": true, "BackChannelLogout": true
        }
      },
      "Ldap": {
        "Enabled": false, "Hosts": [ "ldaps://dc1.example.com:636" ], "PdcHost": "ldaps://dc1.example.com:636",
        "BaseDn": "DC=example,DC=com", "DecoyDn": "CN=rigging-decoy-not-an-account,DC=example,DC=com",
        "BindUsername": "svc-ldap-read@example.com", "BindPasswordFile": "/run/secrets/rigging-ldap-bind",
        "GroupMappings": { "CN=Rigging-Admins,OU=Groups,DC=example,DC=com": "admin" }, "NestedGroups": true
      }
    }
  }
}
```

- Redirect URIs to register exactly: `https://rigging.example.com/signin/oidc/entra/callback` (Entra, web platform)
  and `.../signin/oidc/ship/callback` (SHIP, Settings > Apps, with `AllowedGroups` and `GroupClaimFilter`), each with
  `https://rigging.example.com/signin` as the exact `post_logout_redirect_uri`. For SHIP also the back-channel
  logout URI `.../signin/oidc/ship/backchannel`.
- The `ship` preset (R2) sets `TwoFactor: provider`, `TwoFactorAcr: mfa` and `acr_values=mfa`, with
  `DeniedMeansDeprovision: false` until R5 turns it on (once SHIP's provider passes the `renewal.provider` vectors); the Entra preset sets `DeniedMeansDeprovision: false`.
- SHIP's `ClientAuth` starts as `secret` (SHIP shows it once and keeps a hash) and moves to `private_key_jwt` when
  SHIP supports it, by configuration only.
- Entra: an app registration in the `example.com` tenant (configured by its GUID), with an app role `Rigging.Admin`
  assigned to a group, certificate credentials (preferred over a secret), and `amr` enabled in the app's manifest so
  Entra can prove MFA (profile §2.3).
- The LDAP block is off on the NAS (decision 1), shown only so a standalone install can copy it. The AD CS root goes in with
  `admin set-ldap-ca` (same as HomePort's command).

## 9. Test plan

- **Fake IdP in xunit:** an in-process issuer serving discovery, JWKS, the token endpoint and end-session, plugged into
  the OpenIdConnect handler's backchannel `HttpMessageHandler`. Tokens signed with a test RSA key. Cases:
  - a happy path for each preset;
  - wrong `iss`, wrong `aud`, wrong `nonce`, a replayed `state`, a missing PKCE verifier, an expired token, an unpinned
    key;
  - MFA proof present, absent with `provider-or-totp`, absent with `provider`, and `trust-provider` (at sign-in,
    and a renewal without proof that renews, the declared deviation);
  - the banners: break-glass signed in, and SSO off, on every page; the Settings warning for `trust-provider`;
  - a first JIT sign-in whose code was issued before `sso off` and returns after `sso on` (refused); a back-channel
    logout with `sub` landing between a first sign-in's token exchange and its account transaction (refused, the
    identity recorded); `unlink --force` of the last link, then a rename at the provider and a JIT sign-in (refused
    until `admin link`); an LDAP account with an empty `msDS-ResultantPSO` while PSOs exist (lowest threshold);
  - JIT with and without a mapping, a `jit` link after its mapping is removed (refused; only `cli` links fall back), a taken user name, Entra overage, `_ship_groups_truncated`;
  - first sign-in with and without MFA proof (active or pending), approval, a wrong or expired enrollment code (expired by
    its stored `EnrollmentCodeExpiresAt` across a restart), a reissued code (the old one refused) a used code
    (hash and expiry cleared with the enrollment, so it can't be used twice), a code reissued between the QR step and
    confirmation (refused), and two concurrent confirmations (one wins);
  - a wrong `tid`, and `common` or `organizations` as the tenant;
  - each renewal result, besides the `renewal.client` vectors: renewed (with `ProviderSid` updated from the new
    token); `access_denied` with `DeniedMeansDeprovision` on (end-access: sessions end, `AuthorizedUntil` cleared)
    and off, as for Entra (sign-in-again); `login_required`, `interaction_required`, `invalid_request`, an unknown
    error, `invalid_grant` from the token endpoint, a changed `sub`, and lost or truncated groups (sign-in-again:
    only that session ends; links, account and paused tokens stay); an Entra renewal without `amr` MFA under
    `provider-or-totp` (sign-in-again, then TOTP); `server_error` or `temporarily_unavailable` in the callback, a
    token-endpoint timeout, 408, 429 or 503 (also with an OAuth error body such as `invalid_grant`),
    a callback that never comes, and a discovery or JWKS fetch that times out
    (outage: one extension, then sign-in-again until a renewal succeeds); an outage right after a back-channel logout
    or an end-access (no extension);
  - a pre-linked admin of a provider with no mapping: the deadline applies, renewal checks the account, `unlink`
    removes access; `admin link` and `admin link-ldap` refuse the last local admin and print an enrollment code for
    an account without TOTP;
  - a back-channel logout with only `sub` for an admin with API tokens and no session (tokens pause), and one with
    only `sid` (that admin's other sessions and tokens pause); a sign-in
    whose code was issued before a back-channel logout (refused); `sso off` stopping external admins' API tokens;
  - `aud` with an extra value, more than one `aud` without `azp`, `iat` 61 s in the future, a future
    `auth_time` with and without `max_age`; an extra `aud` listed in `TrustedAudiences` (accepted);
  - a forged callback carrying `error=temporarily_unavailable` (at most the one extension from the old deadline, and
    none after a back-channel logout), a discovery fetch that times out (one extension), a discovery fetch that fails more than `OutageGraceMinutes` after the deadline lapsed (no access),
    a renewal that finishes after a back-channel logout (discarded), a back-channel logout or `sso off` landing while
    a discovery fetch times out (no extension), two concurrent outage results (one extension, old deadline plus
    60 minutes), an end-access admin's API token (still refused after
    `AuthorizedUntil` is cleared, and still refused after a later successful sign-in renews the deadline: revoked,
    not paused), and another person's token without the role (sign-in-again, nothing
    deauthorized);
  - a JWKS announcing an unpinned next key (a warning, tokens still accepted from the pinned key), a token signed by
    it (refused), and a different key reusing a pinned `kid` (refused);
  - the Entra Graph check with `accountEnabled: false` and the app role still assigned (no renewal), and with the field
    missing (no renewal, no outage extension);
  - `AuthorizedUntil` with a fake clock: a page, a live-page write and an API token all refused after the deadline,
    one outage extension and no second one, and a new extension after a successful renewal or interactive sign-in
    clears `GraceUsedAt`;
  - startup refusing `RecheckHours` above 8 and `OutageGraceMinutes` above 60;
  - a local admin's session and API token used from outside `LocalNetworks` (refused), and a token with its own
    `TokenNetworks` (allowed there); an address-limited token through a trusted proxy (checked against the
    resolved client), and with an unverified address (refused);
  - RP logout parameters; the continue page and the Strict cookie; an open-redirect `returnUrl` inside the state.
- **Fake LDAP:** `ILdapDirectory` (search, bind, read groups) with an in-memory fake; the real one wraps
  `System.DirectoryServices.Protocols`. Cases:
  - filter escaping, unknown user with the decoy bind, wrong password;
  - nested groups, truncation, a referral; a recheck whose group read is cut short (the deadline lapses, no end-access,
    no `DeauthorizedAt`);
  - CA pin refusals;
  - throttle answers identical for known and unknown names, and identical answers after a successful bind (no role,
    truncated groups, a taken name, pending);
  - password-form routing: a local name never reaches the directory with the typed password (the fake records no
    such bind), every route makes the same calls (one search, one `tokenGroups` read, one bind, one PBKDF2, nothing after the bind; also past the cap, when `badPwdCount`
    skips the bind, and for an unknown name, whose decoy bind never carries the typed password), an off-LAN local name gets "That didn't
    work" without its password being checked and is audited, and LDAP JIT and `admin link-ldap` refuse a local
    admin's name;
  - lockout protection: an account's failures stop at `MaxFailuresPerName` across addresses with no real bind after
    it (the decoy search and bind still run), made-up names the same; a PSO the search account can't read (LDAP off); a correct password refused for no role
    (counted as a failure, same answer, no read after the bind); an empty password (refused before routing, the same
    for every name); failures on both sides of a window boundary
    (the count doesn't reset while failures are less than a window apart); a `badPwdCount` one below the threshold
    (no real bind), the same count with a `badPasswordTime` older than the window (binds), and a fine-grained policy's
    lower threshold; LDAP stays off when the cap isn't below the domain's `lockoutThreshold` or that can't be read, and
    starts with a threshold of 0;
  - break-glass from the LAN while the directory is unreachable or the LDAP limit is full (signs in);
  - the end-access LDAP admin's token stays refused after a later sign-in; removing the mapping is sign-in-again; an address over its allowance gets no search or bind at
    all; the concurrency limit;
  - the background recheck renewing, ending and meeting an outage;
  - a `DecoyDn` that exists, and a decoy check that errors or times out: LDAP sign-in stays off, at startup and at
    the daily check;
  - **a disabled account whose groups haven't changed** (ACCOUNTDISABLE set) ends access at the deadline, and so does
    an expired `accountExpires`; an account state the search account can't read is sign-in-again (the deadline
    isn't extended, no outage extension, no `DeauthorizedAt` and no token revocation); a locked-out account renews;
  - lockout budget: two concurrent attempts for one account with `badPwdCount` at threshold minus 2 (one real bind,
    one decoy); B's bind failing between A's search and A's bind (A gets the decoy); a timed-out bind (counted); an unreadable
    `badPwdCount`, `badPasswordTime` or policy (decoy, no real bind); no PDC emulator
    known (LDAP off);
- **Linux LDAPS integration tests** (trait `Needs=Docker`, skipped without Docker): a throwaway `rigging-test-*`
  Samba AD container with its own CA, testing the real `System.DirectoryServices.Protocols` path on Linux: the CA pin,
  a wrong host name, nested groups, binds. The owner's real AD stays a manual check.
- **Real browser through HomePort's gate** (Playwright, in a CI job before any OIDC release): a HomePort container in
  front of Rigging, Entra replaced by the fake IdP served over HTTPS, checking the callback with app 23's Host-only
  cookie on, and off with the shared cookie (turned away without the Public `/signin/oidc/` rule, through with it), the continue page, the framed sign-in notice, RP
  logout, and a `prompt=none` recheck after the deadline through the gate. For R5, a SHIP back-channel logout
  POSTed through the gate with no cookie: with the Public rule it reaches Rigging and clears that admin's
  authorization (sessions end, `AuthorizedUntil` cleared, API tokens paused); without it the gate turns it away,
  which the test records so a missing rule shows up.
- **OwnWaters sign-in profile vectors:** the profile is `docs/suite/sign-in-profile.md` in joshlove007/OwnWaters,
  version 1.4, the vectors `docs/suite/sign-in-vectors.json`. Rigging vendors a copy pinned to OwnWaters commit
  `02a1cf3` at `tests/vectors/ownwaters-sign-in-vectors.json`, with that commit noted next to it, and never fetches it
  at test time; a newer version comes in by a deliberate change. Each section runs as one data-driven theory that
  merges a case with its section's `base` as the profile's §7 says (one level deep, `null` removes a key):
  `groupMapping` and `objectGuid` in R1, `idToken` and `pkce` in R2, `ldapFilterEscape`, `ldapDnEscape` and
  `ldapBind` in R4, the `renewal` section's `client` cases in R3 (its `provider` cases are SHIP's own), and
  `logoutToken` in R5. The `renewal` cases run with `TwoFactor: provider` and again with `provider-or-totp`,
  both of which must match. Rigging has one role, so the runner treats any role but admin as unmapped: the
  lower-role and same-role cases (`renewed-lower-role`, `renewed-same-role`) expect sign-in-again instead, an
  exception listed next to the vendored copy. Signatures aren't in the vectors, so the JWKS and pin tests use
  Rigging's own keys. The copy is vendored when R1 is built, not in this design change.
- **CLI:** `admin create` and a local `reset-totp` (first enrollment refused without the code, accepted with it),
  link (including a second provider, refused, and `--replace`), `reset-password` of a linked account
  (refused, no hash written), link-ldap, approve, unlink (last way in, with and without `--force`), disable, `sso off/on`, each
  with its audit and stamp change. `unlink --force` of the last link leaves no session, no `AuthorizedUntil` and no
  usable API token.
- **Back-channel logout:** a token with a `sid` known only under another issuer ends nothing; one with only `sub`
  ends every session of (`iss`, `sub`) and pauses that admin's API tokens; one with only `sid` pauses the admin
  that session belongs to; `events` as a string, or with a
  non-object member, is refused; the same `jti` from two issuers is accepted once from each.
- **Break-glass topology:** a missing, malformed or over-long `X-Forwarded-For`, one naming only proxies, a spoofed
  one from an untrusted peer, and a trusted proxy forwarding `spoofed-private, actual-public-client` (refused: the
  client is the public address).

## 10. Work packages

| WP | Content | Depends on |
| --- | --- | --- |
| R1 | Shared core: the vendored vector copy with the `groupMapping` and `objectGuid` sections, schema (links with their `Grant`, `RevokedIdentities`, `SsoGeneration`, `Origin`, `Status`, `AuthorizedUntil`, `DeauthorizedAt`, `GraceUsedAt`, enrollment codes, session columns, nullable password), the providers config model, sign-in completion shared by OIDC and LDAP (JIT, the MFA policy, approval and enrollment codes, session creation), `AuthorizedUntil` enforcement in the session, live-page and token checks, the **renewal interfaces** (an account-status check per provider returning the profile's results: renewed, sign-in-again, outage or end-access, and the `prompt=none` contract of profile 1.1 §2.7) with fakes, `admin link/approve/unlink/disable/sso`, `reset-password` refusing linked accounts, enrollment codes for local `admin create` and `reset-totp`, the single-pass client address that replaces the forwarded-headers middleware (also feeding `ApiTokenHandler`), the break-glass topology with `LocalNetworks` on every local-admin request and token, password-form routing without LDAP, the break-glass and "SSO off" banners on every page, the Settings views of mapped groups, pending accounts and each provider's admins | |
| R2 | OIDC: handler per provider, Entra preset with the tenant checks, the `ship` preset (`acr_values=mfa`, `DeniedMeansDeprovision` off), callback and continue page, consumed states, key pins (a list), switchable `ClientAuth`, RP logout, the `idToken` and `pkce` vectors, the Settings warning for `trust-provider`, the real-browser gate test, and the Public `/signin/oidc/` rule on gate app 23 if its Host-only cookie is off (section 7) | R1 |
| R3 | Renewal, implementing R1's interfaces: `prompt=none` for OIDC with the profile's `renewal.client` vectors, the LDAP background recheck with the account state, the bounded outage grace, the optional Entra Graph check, the gate recheck test | R1, R2 (OIDC part), R4 (LDAP part) |
| R4 | LDAP: `ILdapDirectory`, LDAPS with a CA pin, `admin set-ldap-ca`, `admin link-ldap`, group and account-state reads, throttle, admission and lockout protection, the decoy DN check, password-form routing with equal cost and the off-LAN decoy, uniform answers after a bind, Settings showing why LDAP is off, the `ldapFilterEscape`, `ldapDnEscape` and `ldapBind` vectors, Linux LDAPS tests | R1 |
| R5 | Back-channel logout (SHIP's S8) with the `logoutToken` vectors, the SHIP configuration, `DeniedMeansDeprovision` on in the `ship` preset, the gate test for a logout through HomePort; with it, the HomePort change adding the Public back-channel path rule on gate app 23 (none if `/signin/oidc/` is already Public; section 7) | R2, a SHIP provider that passes the profile 1.1 `renewal.provider` vectors |
| R6 | Docs: configuration, Entra and SHIP setup, LDAP as a transitional option | R2, R4 |

**Release rule:** R2 and R4 ship only together with R3. These are release criteria for any external sign-in, not later
hardening: expiry of authorization for sessions, live pages and API tokens; renewal that checks the account state; the
LDAP rechecks; and, for OIDC, the real-browser gate test and the `prompt=none` recheck test through the gate.

Later, not sign-in: SSO clients for wired apps (v1) should use `private_key_jwt` with SHIP where apps support it.

## 11. Decisions (the owner, 2026-12-22)

The owner took every recommended default.

1. **LDAP sign-in is not enabled on the NAS.** Rigging would see AD passwords, and a bind can't prove MFA, so every
   LDAP sign-in would also need Rigging's TOTP. Entra now and SHIP later; LDAP stays built and documented for
   standalone installs.
2. **Entra MFA is `provider-or-totp`:** Rigging's TOTP unless the token proves MFA. `trust-provider` only if a
   Conditional Access policy requires MFA for the Rigging app.
3. **Just-in-time admins** are gated by the `Rigging.Admin` app role (Entra) and `Rigging-Admins` (SHIP), and active at
   once only with provider-proven MFA, otherwise after `admin approve`.
4. **Break-glass is LAN only** (`LocalNetworks` default). From outside, through HomePort's gate, use Entra or SHIP.
5. **Authorization windows:** 8 hours for OIDC, 15 minutes for LDAP, and one 60-minute extension during an outage.