# Contract C26: certificates for HomePort, through HomePort's API

Status: **Plan.** Registered as C26 in OwnWaters `docs/contracts.md`. Version 1, draft. Nothing here is built until the
text is agreed by HomePort and signed off by Suite. Josh chose an API over a shared folder (2026-12-30): people set up
their hosts in many ways, and Rigging needs an adapter per reverse proxy anyway, so HomePort is one more adapter that
works on any host.

Related: [Rigging #93](https://github.com/joshlove007/Rigging/issues/93) stage 2,
[HomePort #261](https://github.com/joshlove007/HomePort/issues/261).

## Summary

**HomePort's private key never leaves HomePort.** HomePort creates the key and sends Rigging a certificate signing
request (CSR). Rigging gets the certificate from Let's Encrypt and sends back the chain, which is public. HomePort checks
it and switches to it without a restart.

- **Issuer:** Rigging, using DNS-01. The first version is one wildcard set, for example `*.josh-nas.com` and
  `josh-nas.com`. HTTP-01 through the gate needs its own design.
- **Holder:** HomePort.

## Scope and token

- A new, narrow scope `certificates:write`, plus `certificates:read` for status. Rigging's wiring token doesn't get them
  unless an admin adds them in HomePort.
- Rigging keeps the token the same way it keeps its other HomePort token today. No private key passes through Rigging,
  its plans, its audit log or its logs.

## API (HomePort)

All under `/api/admin/v1/certificates`. HomePort `docs/admin-api.md` will hold the exact shapes. This is the agreed
outline.

1. `POST /certificates/requests` with `{ id, names[] }` returns `{ requestId, csr }`.
   - `id` is a plain lowercase name, `[a-z0-9][a-z0-9-]{0,62}`.
   - HomePort creates a new key (ECDSA P-256 by default) for this request and keeps it pending. The key is stored
     encrypted, outside HomePort's normal backups and exports, and never in a log.
   - The CSR lists exactly `names`. A repeat call for the same `id` and the same `names` while a request is pending
     returns that same request, so retries don't pile up keys.
   - Pending requests expire after 7 days, and their keys are deleted.
2. `PUT /certificates/requests/{requestId}/chain` with the full chain as PEM (leaf first) returns the result of the
   checks.
   - HomePort checks that the leaf matches the pending key, the names match `names` as a set (ignoring order and case),
     the certificate is valid now, and the chain is well formed. It also enforces a 64 KiB limit.
   - If all checks pass, HomePort switches to it without a restart and keeps the previous certificate as the fallback.
   - If any check fails, nothing changes, and the answer says which check failed.
3. `GET /certificates` returns the status per `id`: `names`, `notAfter`, `fingerprint` (SHA-256 of the leaf's DER, 64
   lowercase hex digits), `inUse`, `previous` (the same fields), any pending request, and the last refusal with its
   reason.
4. `DELETE /certificates/{id}` stops using a certificate, and refuses for the last one while HTTPS is on.

## Rules carried over from the folder draft

- **Check before publishing:** Rigging runs the same checks on the chain before it sends it.
- **Last good:** HomePort keeps serving the certificate it has whenever a new one fails. After a restart, a certificate
  whose only problem is that it has expired is served with a warning when nothing better exists.
- **Compromised key:** Rigging starts a new request (so a new key), installs the result, then asks HomePort to drop the
  old certificate as a fallback, so nothing falls back to the compromised key.
- **Alerts:** Rigging sends expiry alerts, in Settings > Expiring and in the Logbook once C6 events exist. HomePort
  warns only when it can't use a certificate, and keeps its own expiry warning for certificates Rigging doesn't
  supply.
- **No keys in logs, plans, backups or exports** on either side.

## Other proxies: one adapter shape

Rigging's certificate adapters come in two kinds, behind one interface:

- **CSR adapters** (the target keeps its key): HomePort, and any proxy with a CSR API.
- **Key-upload adapters** (the target can't make a CSR, for example DSM or Nginx Proxy Manager): the agent on that host
  creates the key, keeps it in its encrypted secret store, and uploads key and chain through the target's own API. The
  key never reaches the control plane.

Both report the same status fields, so Settings > Expiring shows them alike.

## Let's Encrypt limits

Each holder gets its own certificate, because each has its own key. Let's Encrypt limits new certificates for the exact
same set of names, to 5 per 7 days at the time of writing (check before building). Rigging therefore:

- counts its own issues per exact name set and refuses before the limit, with a clear message;
- renews at about two thirds of the lifetime, or as ACME Renewal Info suggests, not on every retry;
- lets an admin point a second key-upload target at an existing certificate instead of issuing a new one.

## Open before building

- HomePort agrees this text and Suite signs off on it.
- The exact request and response shapes in HomePort `docs/admin-api.md`.
- HTTP-01 per app through the gate: its own design.
