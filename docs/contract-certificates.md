# Contract C26: certificates for HomePort, through HomePort's API

Status: **Agreed.** Registered as C26 in OwnWaters `docs/contracts.md`. Version 1. HomePort's final text is
[HomePort `docs/admin-api.md` at b63dac57](https://github.com/joshlove007/HomePort/blob/b63dac57/docs/admin-api.md#certificates), from [HomePort #305](https://github.com/joshlove007/HomePort/pull/305); where this page and that file
differ, that file wins. Rigging's side (the HomePort certificate adapter and the agent's `cert.issue`) and HomePort's
API are both built. HomePort answering on HTTPS with them comes with
[HomePort #323](https://github.com/joshlove007/HomePort/pull/323), which isn't live yet; what it changes here (the
`last-one` rules, `inUse` and errors' `detail`) is included below and is in Rigging already. Josh chose an API over a shared folder (2026-12-30): people set up
their hosts in many ways, and Rigging needs an adapter per reverse proxy anyway, so HomePort is one more adapter that
works on any host.

Related: [Rigging #93](https://github.com/joshlove007/Rigging/issues/93) stage 2,
[HomePort #261](https://github.com/joshlove007/HomePort/issues/261).

## Summary

**HomePort's private key never leaves HomePort.** HomePort creates the key and sends Rigging a certificate signing
request (CSR). Rigging gets the certificate from Let's Encrypt and sends back the chain, which is public. HomePort checks
it and keeps it; once HomePort has its own HTTPS, it switches to it without a restart.

- **Issuer:** Rigging, using DNS-01. The first version is one wildcard set, for example `*.example.com` and
  `example.com`. HTTP-01 through the gate needs its own design.
- **Holder:** HomePort.

## Scope and token

- New, narrow scopes: `certificates:write` and `certificates:read`. `certificates:write` is held only by a
  Rigging-owned service token (`ownerScope: rigging`), and only when an admin adds it in HomePort. `certificates:read`
  shows status, fingerprints and dates only.
- No endpoint ever returns or exports a private key.
- Rigging keeps the token the same way it keeps its other HomePort token today. No private key passes through Rigging,
  its plans, its audit log or its logs.
- **What `certificates:write` can't do:** turn HTTPS on or off, change the default certificate or TLS settings, upload
  a private key, or read one. Those stay with an admin in HomePort's UI.
- **Ownership:** like tabs and gate apps, every certificate has an `owner`. A Rigging token may change or delete only
  certificates Rigging owns, never one an admin loaded by hand. Someone else's `id` answers `403 owner.not-yours`.

## API (HomePort)

The exact shapes, codes and states are in [HomePort `docs/admin-api.md` at b63dac57](https://github.com/joshlove007/HomePort/blob/b63dac57/docs/admin-api.md#certificates). This is the outline. Paths are written in full.

0. `GET /api/admin/v1/gate/capabilities` (scope `gate:read`, `certificates:read` or `certificates:write`) says whether
   the API is there: `families.certificates` with `"features": ["requests"]` and `"kinds": ["public"]`. `public` is a
   certificate from an authority the system HomePort runs on trusts; other kinds may follow. The family is left out
   when HomePort can't keep certificates, for example because it can't write to its key folder. A `404`, or no
   `certificates` family, means there's no certificate API: Rigging does nothing and shows "Needs setup". A missing
   `gate`, `tabs` or other family isn't an error.

1. `POST /api/admin/v1/certificates/requests` with `{ id, names[], newKey? }` returns `{ requestId, csr }`.
   - `id` is a plain lowercase name, `[a-z0-9][a-z0-9-]{0,62}`.
   - `names`: a name is allowed if it equals, or is under, HomePort's app domain, its cookie domain or the host in its
     public address. For a wildcard, the part after `*.` is tested. The public address's parent domain never counts.
     DNS names only, at most 100, with international names in `xn--` form. `*` is allowed only as the whole
     first label, and IP addresses are refused.
   - HomePort creates a new key (ECDSA P-256 by default) for this request and keeps it pending. The key is stored
     encrypted, outside HomePort's normal backups and exports, and never in a log. The CSR lists exactly `names`.
   - **Retries:** a repeat call for the same `id` and the same `names` while a request is pending returns that same
     request. A call with different `names` while one is pending answers `409`, unless `newKey` is set. `newKey: true`
     always creates a fresh key and deletes the old pending one. HomePort's `Idempotency-Key` header works too.
   - At most 10 pending requests per token (`409 certificates.too-many-requests`). Pending requests expire after 7
     days, and their keys are deleted. HomePort keeps at most 100 certificates: an `id` that would be one more is
     `409 certificates.too-many`.
   - **A request whose key is gone isn't waiting any more**, for example after a restore on a new server, because keys
     aren't in backups. A `POST` for its `id` makes a new one (`201`), also with `newKey: false` and with other `names`.
     The old request's `PUT` answers `404 certificates.request-not-found`. So Rigging never gets a CSR signed that
     HomePort can't use. Rigging always has the CSR from the latest `POST` answer signed, never one it stored.
   - After `409 idempotency.answer-lost`, Rigging sends the request again with `newKey: false` and a new
     `Idempotency-Key`, and gets the pending request with its CSR.
2. `PUT /api/admin/v1/certificates/requests/{requestId}/chain` with the full chain as PEM (leaf first, 64 KiB at most)
   returns the result of the checks.
   - HomePort checks that:
     - the leaf's public key is that open request's key (the `PUT` is bound to the request id);
     - the leaf's names are exactly the requested `names`, compared as a set ignoring order and case. That covers
       everything the certificate is for: an IP or email address beside the names is `certificates.names-mismatch`;
     - the certificate is valid now;
     - no certificate is in the chain twice, and nothing unrelated is in it;
     - it leads to an authority HomePort trusts: `public`, one that the system HomePort runs on trusts. Self-signed and
       Let's Encrypt staging chains are refused.
   - A root at the end of the chain is accepted, but HomePort leaves it out of what it stores and compares.
   - If all checks pass, HomePort stores it and keeps the previous certificate as the fallback. It switches without a
     restart once it has its own HTTPS.
   - If any check fails, nothing changes, and the answer gives a code and a plain sentence.
   - Repeating a `PUT` that already succeeded, with the same chain, returns the same success.
   - The answer carries the certificate's `ETag` header.
   - Sending exactly the stored chain again answers `200` with no change and without running the checks again, so a
     late retry still succeeds after the certificate expires.
   - A request is closed after its first success. While its certificate is the current one, a `PUT` with the same
     leaf (the same DER, so the same `fingerprint`) and a different chain is checked exactly like the first `PUT`:
     leaf first, each certificate issued by the next, no unrelated or duplicate certificates, a trusted root, valid
     now. If it passes, HomePort stores that chain as sent (without a root at the end) and answers `200`. The last valid chain wins, not the
     longest. The key, the leaf and `previous` stay as they are, the certificate's `ETag` changes, and no install or
     renew alert is sent (the change is in the audit log). If it fails, nothing changes, and the answer gives the
     `422` code.
   - Any other certificate, even one for the same CSR or key, answers `409 certificates.request-used`. Rigging then
     starts a new request.
   - Once that certificate has become `previous`, the same chain answers `200` with no change, and anything else
     `409 certificates.request-used`.
   - `404 certificates.request-not-found` means the request never existed, expired or was replaced, or its
     certificate is gone. Rigging then starts a new request.
   - **`409 certificates.last-one`** (HomePort #323): while HomePort's HTTPS is on, the chain would push out a
     `previous` certificate that's the last valid one covering HomePort's own public name, and neither the current one
     nor the new one covers it. Nothing changes and **the request stays open**, so this isn't a refused chain.
     Rigging keeps the chain, shows HomePort's `detail` (the `title` when there's none) and alerts, and the row stays a
     problem until a certificate goes in, whatever later tries run into. It asks Let's Encrypt for nothing while it
     waits.
     - The `409` also carries `name`: "the address the rule protects, as a plain DNS name" (punycode). While HomePort
       is being moved to another name it can be the old or the new one; if both would lose their last certificate, it's
       the old one, and the next answer names the other. Rigging then holds the same chain for the new name. A
       certificate covering both settles it in one step.
     - Rigging sends the chain again once a certificate for that name that wasn't there before is in HomePort under any
       id (an exact DNS name or a one-label wildcard, never the common name), or when an admin presses Renew now.
     - Without `name` (an older HomePort), Rigging takes the address it reaches HomePort at, if the kept certificate
       covers that and the new one doesn't. That's enough to send the chain again, not to order another: if the request
       expired meanwhile, Renew now does that. Otherwise Rigging can't know the name, says so, and waits for Renew now.
       `detail` is never parsed.
     - An expired request is replaced by itself only once a certificate for the `name` HomePort gave is there. Renew now
       also replaces it when no certificate is in use, so HomePort's HTTPS may be off.
3. `GET /api/admin/v1/certificates` returns per `id`:
   - `owner`, `names`, `issuer`, `notBefore`, `notAfter`, `fingerprint` (SHA-256 of the leaf's DER, 64 lowercase hex
     digits) and `inUse`;
   - `state`: for an `id` that has had a certificate, the first of `needs-certificate`, `expired` and `ok`; for one
     that never had one, the first of `needs-certificate`, `refused` and `pending`;
   - `previous`, with the same certificate fields (`previous.fingerprint` always), and any pending request;
   - for an `id` that never had a certificate, `names`, `fingerprint` and the other certificate fields are `null`, and
     the names asked for are in `pending`. `pending` is `null` when the request lost its key. Rigging reads the names
     from `pending` when `names` is `null`, and treats a lost key like `needs-certificate`: it starts with a new `POST`;
   - `inUse` is `true` once HomePort's HTTPS is listening and serves that certificate. While it's `false` (HTTPS off,
     or no address uses the certificate) that isn't a failed handover, and Rigging bases no renewal or cleanup on it;
   - `lastRefusal`, about the request still waiting only: why its latest chain was refused, as a code and a plain
     sentence, never what was sent. It's `null` again once that request is answered, replaced or gone.
4. `DELETE /api/admin/v1/certificates/{id}/previous` drops the fallback certificate and destroys its key. When there's
   none left (an Admin deleted it first, say), it answers `404 certificates.no-previous`, which Rigging treats as done.
5. `DELETE /api/admin/v1/certificates/{id}` destroys the certificate and all its keys. Rigging doesn't send this one,
   only the one for `previous`.

Both `DELETE`s answer `409 certificates.last-one` **only while HomePort's HTTPS is on** (HomePort #323), and only for
the last valid certificate covering HomePort's own public name (exact SAN or one-label wildcard); if none is valid, the
last one with a usable key stays. While HTTPS is off or only being tested, any certificate can be deleted.

Errors may carry an optional `detail` (HomePort #323, first on `certificates.last-one`). Rigging acts on `code` only:
`detail` is text for people, which may change or be missing, and is shown as it is.

Both `DELETE`s need `If-Match` with the certificate's `ETag`. Without it, or with `If-Match: *`, the answer is
`428 precondition-required`. A stale one is `412 precondition-failed` with the current `ETag`. The `ETag` covers the
certificate, its chain, `previous` and `pending`, not `state`, `inUse`, `usedFor` or the last refusal.

The codes Rigging acts on are exactly HomePort's: `owner.not-yours`, `certificates.not-found`,
`certificates.no-previous`, `certificates.request-not-found`, `certificates.request-pending`, `certificates.request-used`,
`certificates.too-many-requests`, `certificates.too-many`, `certificates.last-one`, `request.too-large`,
`certificates.invalid-id`, `certificates.invalid-names`, `certificates.name-not-allowed`, `certificates.invalid-chain`,
`certificates.key-mismatch`, `certificates.names-mismatch`, `certificates.not-valid-now`, `certificates.not-trusted` and
`precondition-required`, plus the common `auth.*`, `idempotency.*`, `precondition-failed` and `rate-limited`. A chain
from a private authority is `422 certificates.not-trusted`.

HomePort audits every change. Each install raises a security alert of the same kind as C23's `trusted-change`. A
normal renewal of the same `id` and names is marked routine, so admins can quiet it; a new `id` or new names never is.

## Which certificate wins

As in HomePort's [`docs/certificates.md`](https://github.com/joshlove007/HomePort/blob/b63dac57/docs/certificates.md#which-certificate-a-name-uses).
When several cover a name, the first rule that tells them apart decides:

1. **One that's valid now goes before one that isn't**, even before one an Admin chose. An expired certificate is only
   used when nothing valid covers the name. The choice is kept, so it wins again by itself once its certificate is valid.
2. The one an Admin **chose for that name**.
3. The one an Admin set to **use first**.
4. One an Admin **added by hand**.
5. One with the **exact name** before a wildcard.
6. The one that **lasts longest**.

A wildcard covers one label: `*.example.com` covers `app.example.com`, but not `example.com` or `a.b.example.com`.
Rigging never chooses which certificate an address uses.

## After a restore or a move to a new host

Keys aren't in backups, so HomePort comes back without the key. `GET` reports `needs-certificate` for that `id`, and
Rigging starts a new request by itself, as its first step, within its Let's Encrypt count. Until then HomePort
serves a self-signed certificate. HomePort sends HSTS, so browsers won't accept that certificate on the public name.
The way in for an admin is HomePort's local address: an admin sets it up as part of HomePort's HTTPS work, HomePort
asks for it before HTTPS can be turned on, and sign-in there is with a local password, because single sign-on and
passkeys are tied to the public name. HomePort doesn't answer on other addresses today; it builds this with its HTTPS
work.

## Rules carried over from the folder draft

- **Check before publishing:** Rigging runs the same checks on the chain before it sends it.
- **Last good:** HomePort keeps serving the certificate it has whenever a new one fails. After a restart, a certificate
  whose only problem is that it has expired is served with a warning when nothing better exists.
- **Compromised key:** Rigging posts a request with `newKey: true` and installs the result, then calls
  `DELETE /api/admin/v1/certificates/{id}/previous`, so nothing can fall back to the compromised key. It sends the
  `DELETE` with the `ETag` from the `PUT`. On `412` it reads the certificate again and deletes only if `previous` is
  still the compromised fingerprint.
- **Alerts:** Rigging sends expiry alerts, in Settings > Expiring and in the Logbook once C6 events exist. HomePort
  warns only when it can't use a certificate, and keeps its own expiry warning for certificates Rigging doesn't
  supply.
- **No keys in logs, plans, backups or exports** on either side.

## Other proxies: one adapter shape

Rigging's certificate adapters come in two kinds, behind one interface:

- **CSR adapters** (the target keeps its key): HomePort, and any proxy with a CSR API.
- **Key-upload adapters** (the target can't make a CSR): the agent on that host creates the key, keeps it in its
  encrypted secret store, and sends key and chain to the target only over the agent's own authenticated channel to the
  target's API. The key never reaches the control plane and is never logged, and old keys are deleted after rotation.

CSR is the default wherever a target supports it. Known to need key-upload today: Synology DSM and Nginx Proxy Manager
(both take a certificate and key upload, not a CSR). Caddy and Traefik usually get their own certificates; for those
Rigging may help with DNS-01 instead of issuing (to confirm per adapter).

Both report the same status fields, so Settings > Expiring shows them alike.

## Let's Encrypt limits

Each holder gets its own certificate, because each has its own key. Let's Encrypt limits new certificates for the exact
same set of names, to 5 per 7 days at the time of writing (check before building). Rigging therefore:

- counts its own issues per exact name set, including reissues after a restore, and refuses before the limit, with a
  clear message;
- renews when ACME Renewal Info suggests (those renewals are exempt from the rate limits), or at about two thirds of the
  lifetime where it isn't offered, never on every retry, and backs off after Let's Encrypt's failed-validation limit;
- lets an admin point a second key-upload target at an existing certificate instead of issuing a new one, only when
  both targets sit behind the same agent, because the key never leaves that agent. Targets behind different agents
  each get their own certificate;
- checks a pending request's time left before it finalizes an order, and starts a fresh request when fewer than 24
  hours remain;
- never lets `newKey` shrink a certificate's names: a request with `newKey` for an existing `id` must list at least the
  names that certificate covers today, unless an admin removes names in Rigging.

## Open

- HomePort's own HTTPS (HomePort #323). Rigging's adapter is tested against a fake HomePort that follows HomePort's
  text; it hasn't run against a live one yet.
- HTTP-01 per app through the gate: its own design.
