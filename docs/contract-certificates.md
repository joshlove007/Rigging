# Contract C26: certificates for HomePort, through HomePort's API

Status: **Plan.** Registered as C26 in OwnWaters `docs/contracts.md`. Version 1, draft. Nothing here is built until the
text is agreed by HomePort, signed off by Suite, and Josh OKs the details. His API choice sets the direction; it is not a
sign-off on this text. Josh chose an API over a shared folder (2026-12-30): people set up
their hosts in many ways, and Rigging needs an adapter per reverse proxy anyway, so HomePort is one more adapter that
works on any host.

Related: [Rigging #93](https://github.com/joshlove007/Rigging/issues/93) stage 2,
[HomePort #261](https://github.com/joshlove007/HomePort/issues/261).

## Summary

**HomePort's private key never leaves HomePort.** HomePort creates the key and sends Rigging a certificate signing
request (CSR). Rigging gets the certificate from Let's Encrypt and sends back the chain, which is public. HomePort checks
it and switches to it without a restart.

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

HomePort `docs/admin-api.md` will hold the exact shapes. This is the agreed outline. Paths are written in full.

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
   - At most 10 pending requests per token. Pending requests expire after 7 days, and their keys are deleted.
2. `PUT /api/admin/v1/certificates/requests/{requestId}/chain` with the full chain as PEM (leaf first, 64 KiB at most)
   returns the result of the checks.
   - HomePort checks that:
     - the leaf's public key is that open request's key (the `PUT` is bound to the request id);
     - the leaf's names are exactly the requested `names`, compared as a set ignoring order and case;
     - the certificate is valid now;
     - the chain leads to a publicly trusted root, or to a CA an admin added in HomePort. Self-signed and Let's Encrypt
       staging chains are refused.
   - If all checks pass, HomePort switches to it without a restart and keeps the previous certificate as the fallback.
   - If any check fails, nothing changes, and the answer gives a code and a plain sentence.
   - Repeating a `PUT` that already succeeded, with the same chain, returns the same success.
   - The answer carries the certificate's `ETag` header.
   - Sending exactly the stored chain again answers `200` with no change and without running the checks again, so a
     late retry still succeeds after the certificate expires.
   - A request is closed after its first success. While its certificate is the current one, a `PUT` with the same
     leaf (the same DER, so the same `fingerprint`) and a different chain is checked exactly like the first `PUT`:
     leaf first, each certificate issued by the next, no unrelated or duplicate certificates, a trusted root, valid
     now. If it passes, HomePort stores that chain as sent and answers `200`. The last valid chain wins, not the
     longest. The key, the leaf and `previous` stay as they are, the certificate's `ETag` changes, and no install or
     renew alert is sent (the change is in the audit log). If it fails, nothing changes, and the answer gives the
     `422` code.
   - Any other certificate, even one for the same CSR or key, answers `409 certificates.request-used`. Rigging then
     starts a new request.
   - Once that certificate has become `previous`, the same chain answers `200` with no change, and anything else
     `409 certificates.request-used`.
   - `404 certificates.request-not-found` means the request never existed, expired or was replaced, or its
     certificate is gone. Rigging then starts a new request.
3. `GET /api/admin/v1/certificates` returns per `id`:
   - `owner`, `names`, `issuer`, `notBefore`, `notAfter`, `fingerprint` (SHA-256 of the leaf's DER, 64 lowercase hex
     digits) and `inUse`;
   - `state`: `ok`, `pending`, `needs-certificate`, `refused` or `expired`;
   - `previous`, with the same certificate fields, and any pending request;
   - the last refusal, as a code and a plain sentence, never what was sent.
4. `DELETE /api/admin/v1/certificates/{id}/previous` drops the fallback certificate and destroys its key.
5. `DELETE /api/admin/v1/certificates/{id}` stops using a certificate and destroys its key. It refuses for the last one
   while HTTPS is on.

Both `DELETE`s need `If-Match` with the certificate's `ETag`. Without it, or with `If-Match: *`, the answer is
`428 precondition-required`. A stale one is `412 precondition-failed` with the current `ETag`. The `ETag` covers the
certificate, its chain, `previous` and `pending`, not `state`, `inUse`, `usedFor` or the last refusal.

HomePort audits every change. Each install raises a security alert of the same kind as C23's `trusted-change`. A
normal renewal of the same `id` and names is marked routine, so admins can quiet it; a new `id` or new names never is.

## Which certificate wins

When two certificates cover the same name, HomePort uses, in order:

1. the certificate an admin chose for that name;
2. one an admin loaded by hand, while it's valid;
3. an exact name over a wildcard;
4. the one that expires last.

A new certificate from Rigging never silently takes a name away from one an admin loaded by hand.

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

## Open before building

- HomePort agrees this text and Suite signs off on it.
- The exact request and response shapes in HomePort `docs/admin-api.md`.
- HTTP-01 per app through the gate: its own design.
