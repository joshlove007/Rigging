# Plan: certificates and secrets

Status: agreed direction, stage 1 in progress. Tracked in
[issue #93](https://github.com/joshlove007/Rigging/issues/93).

## Goal

Connect your accounts once. Rigging then keeps every certificate and secret current by itself, on any host that runs
Docker, so nobody chases expiry dates or keeps renewal scripts alive. No particular NAS or operating system is required.

## 1. One secure store

- Every certificate, private key, API key and password Rigging uses is kept encrypted in Rigging's own store, not in
  scripts or Compose files.
- A one-time recovery key rebuilds the store on a new machine.
- **Built (stage 1a):** each agent keeps its secrets in one AES-256-GCM store in its state folder, moves the secret
  files of older agents into it, and reports each secret's name, kind, dates, expiry and what uses it, never its value.
  An admin is shown the recovery key once on the host's page, can replace it there, and unlocks a restored store there
  with it (or with `rigging-agent store restore`). Each of those first asks for a fresh second factor: an
  authenticator code, or signing in again at the provider. Details in
  [security-model.md](security-model.md#the-agents-secret-store).
- Optional copies go to Vaultwarden (or Bitwarden) or Azure Key Vault. Rigging's store stays the source of truth.

## 2. Certificates

- Issued by Let's Encrypt (through lego), renewed early.
- **Wildcard** with DNS-01 through a supported DNS provider (Azure, Cloudflare, DuckDNS and others), or **one per app**
  with HTTP-01 for people without DNS API access. Per-app names appear in public certificate logs, and the setup says so.
- A new certificate is checked before it replaces the old one. Alerts only when something needs a person.
- Deploy targets: HomePort, Rigging's built-in proxy, and other proxies through adapters.
- The DNS credential can be narrowed by delegating `_acme-challenge` to a separate zone, so renewals don't need write
  access to the main zone.

## 3. Serving HTTPS without a NAS in the path

- HomePort serves HTTPS with Rigging's certificates when it's installed; otherwise Rigging installs its own proxy.
- Where the router adapter allows it (UniFi first), Rigging moves the port 443 forward to that proxy.
- Existing NAS or vendor proxies keep working as optional deploy targets, but nothing depends on them.

## 4. Secret rotation

One pattern for every secret: create the new one, save it, apply it, test it, then delete the old one. If the test
fails, the old one stays in use and an alert is raised.

| Rotates by itself | Reminds, with steps |
| --- | --- |
| Azure app secrets and certificates | UniFi API keys |
| Arcane API keys | DuckDNS tokens |
| HomePort service tokens (needs a HomePort change) | Services with no API to rotate |
| App secrets Rigging can write and restart safely | |

For HomePort, an alternative to rotating is to let an admin issue service tokens that never expire. If HomePort adds
that, it should only allow it for tokens locked to one network address, and revoking must stay one click.

## 5. Replacing hand-written automation

Certificate renewal and import jobs, cloud secret rotation scripts and dynamic DNS updates move into Rigging. Each old
job is turned off only after Rigging's version has proven itself.

## Stages

Each stage is useful on its own.

| Stage | What you get |
| --- | --- |
| 1 | Secure store, inventory of everything that expires, warnings |
| 2 | Certificates issued, renewed and handed to HomePort |
| 3 | Built-in proxy, so no NAS proxy is needed |
| 4 | Automatic secret rotation |
| 5 | Old scripts retired |

### Stage 1 progress

- **Inventory and warnings: built.** **Settings > Expiring** lists the certificates served on every app's web address
  and on Rigging's own, sign-in providers' secrets and certificates, API tokens, enrollment codes, and every connection
  secret (with a date an admin sets by hand). It warns once at 30 (21 for certificates), 14 and 3 days and when
  expired, on the overview, the app's page and in the audit log. Each source is a small adapter (`IExpirySource`); the
  secret store's source lists each host's stored secrets from the metadata its agent reports. How it works for users:
  [configuration.md](configuration.md#certificates-and-secrets-that-expire).
- **Secure store: built** ([#98](https://github.com/joshlove007/Rigging/pull/98)), and its secrets are in the expiry list.
- **Events:** the warnings become Logbook events (`io.rigging.expiry.warning.v1`, proposed in
  [design-events.md](design-events.md)) once Rigging sends events at all.

## Safety

Rigging would hold the keys to everything, so: encryption at rest, two-factor to reveal or export anything, the narrowest
permissions each service offers, and an audit entry and alert for every change.

## To agree before stage 2

- **HomePort:** how it receives certificates ([joshlove007/HomePort#261](https://github.com/joshlove007/HomePort/issues/261)).
  Proposed: a read-only shared folder of PEM files that Rigging writes atomically. The contract goes through OwnWaters.
