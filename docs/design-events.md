# Rigging as a Logbook source

Status: proposal (PR #39). HomePort's Logbook takes signed events from every docked app (Rigging first, SHIP and
others later). HomePort owns that contract, C5: `docs/logbook-events.md` in the HomePort repo (TODO: link HomePort's
PR once it's up), with test vectors at HomePort's `docs/vectors/events-v1.json`. HomePort also owns monitoring,
alerts and delivery (email); what it stores, shows or sends is its call.

This doc is Rigging's side: its `io.rigging.*.v1` types and data shapes, the redaction of untrusted text, the outbox
(retries, eviction and losses), the per-event fallback and the direct + Logbook types, key storage and the settings
UI. Section 1 sums up the C5 rules Rigging relies on, so this doc reads on its own. C5 is the reference and wins on
any conflict.

## 1. The contract in brief (C5)

**Event.** One CloudEvents 1.0 JSON object (structured mode) is the whole request body. The body is UTF-8 without a
byte order mark, at most 16,384 bytes, with no `Content-Encoding`. Rigging reaches the intake at
`http://homeport:8080/api/admin/v1/logbook/...` on the same private Docker network as the read API (section 5).

```http
POST /api/admin/v1/logbook/events HTTP/1.1
Host: homeport:8080
Authorization: Bearer hp_...
Content-Type: application/cloudevents+json
Logbook-Signature: keyid="k7Vq2xN4pL8sR1tY6wZ0aA", sig="<86 base64url characters>"

{"specversion":"1.0","id":"8f3c2a1e5b7d4c09a6e1f2b3c4d5e6f7","source":"rigging://3f9e2c7a41b84d0c9e5f1a2b3c4d5e6f",
"type":"io.rigging.exposure.changed.v1","subject":"host/9a1c3e5f7b2d4a6c8e0f/container/<64 lowercase hex>",
"time":"2026-12-22T14:30:05.123Z","datacontenttype":"application/json","severity":"alert","data":{"...":"section 4"}}
```

| Attribute | What Rigging sends |
| --- | --- |
| `specversion` | `"1.0"` |
| `id` | 32 lowercase hex (128 random bits). **The `id` is the idempotency key:** Rigging keeps the same `id` on every retry and re-sign, and HomePort keeps one record per `(source, id)` and answers a repeat `duplicate` |
| `source` | `rigging://` and Rigging's install id (32 lowercase hex, made on first start, never changes). The scheme is the sender kind, and it must be the kind that owns the token |
| `type` | `io.rigging.<area>.<what>.v<n>` (section 4) or a shared `io.logbook.*` type: the namespace must be the `source` kind or `logbook`, anything else is `invalid-envelope`, so no other source can send Rigging's types; `area` and `what` are each `[a-z]+`, `n` an integer from 1; a new `data` shape gets a new `v` |
| `subject` | optional; one of the formats in section 4, built only from Rigging's own ids |
| `time` | when it happened, `yyyy-MM-ddTHH:mm:ss.fffZ` (UTC, milliseconds), by Rigging's clock |
| `datacontenttype` | `"application/json"` |
| `severity` | `"info"`, `"warning"` or `"alert"` (Rigging's suggestion) |
| `delivered` | optional, exactly `"source"`: Rigging has delivered this event itself as well. Not sent yet; section 3 says when it will be. To confirm against C5 |
| `data` | a JSON object with exactly the members its type lists (section 4) |

**Strict form.** Receivers parse strictly, on the verified bytes: one JSON object; member names are plain ASCII
letters and digits with no escapes, and none is repeated anywhere; no unlisted or missing member (an unlisted
attribute is `invalid-envelope`); every value of its exact type and form; no lone surrogate; every number an integer
written with no sign, fraction, exponent or leading zero, within 0 to 2,147,483,647. A type the receiver doesn't
know, or a newer version of a known one, skips only the per-type member check: its `data` may have any such names,
nests at most 8 levels, and still has only integers. Rigging runs the same strict parser over every
body it builds before signing it.

**Signature.** ECDSA P-256 with SHA-256, IEEE P1363 (64 bytes), over `logbook/event/v1\n` followed by the body bytes
exactly as sent; nothing is re-serialised. The header is exactly
`Logbook-Signature: keyid="<22 base64url>", sig="<86 base64url>"`: both parameters, once each, in that order, one
header. Keys are DER SubjectPublicKeyInfo for P-256 with an uncompressed point (91 bytes), and `keyid` is the first
128 bits of SHA-256 over those bytes, base64url. HomePort verifies the raw bytes before parsing and stores the raw
body and signature with the entry.

**Pairing.** Events use a second HomePort token, separate from Rigging's read token: a service token owned by the
sender kind `rigging`, with the single scope `logbook:write`, valid only on the logbook routes. Rigging registers a
fresh key:

```text
POST /api/admin/v1/logbook/sources        (Bearer logbook:write token)
SourceRegistration { source, name (1-64 printable), publicKey (DER SPKI, standard base64), sourceUrl }
201 SourceRegistered { source, state: "pending", homeportId (32 lowercase hex), keyId, generation: 0 }

GET /api/admin/v1/logbook/sources/{installId}   (Bearer: the source's token)
200 SourceStatus { source, state: "pending", "approved" or "revoked", homeportId, keyId, generation,
                   drainingKeyId?, oldKeyRetiresAt? }     (a valid token of a revoked source reads `revoked`)
```

- `sourceUrl` is canonical: `https://`, lowercase host, a port only if not 443, no path, no trailing slash. The
  approved `sourceUrl` can't be changed by any token request.
- Both sides show six words: SHA-256 over `homeportId`, `source` and `sourceUrl` (UTF-8) and the DER key bytes, each
  with a 32-bit big-endian length, one word per byte from the agent-pairing word list. Only a signed-in HomePort
  Admin approves, on a top-level-only page (`frame-ancestors 'none'`); no token can. Revoking is one click there.
- An exact repeat of a registration (same token, key and URL) is idempotent and is checked first, so a retry after a
  lost answer gets the same registration back rather than `key-reused`. One token has one registration
  (`409 already-registered`), a `source` has at most one live registration (`409 source-taken`), and a key is never
  registered twice for a source (`409 key-reused`); a `source` whose kind isn't the token's owner is
  `400 source-mismatch`.
- A registration ends when HomePort revokes the source, or when its token is revoked or expires. After that only a
  new token, a fresh key and a new ceremony work; old keys never verify again, and the ended registration never
  blocks the new one.

**Rotation.** The current key is replaced through
`POST /api/admin/v1/logbook/sources/{installId}/rotations` (`Content-Type: application/json`, strict form) with
`RotationRequest { homeportId, source, oldKeyId, newPublicKey, generation, expires }`, answered
`200 RotationAccepted { keyId, generation, oldKeyRetiresAt }`. `homeportId` is HomePort's install id (32 lowercase
hex), `oldKeyId` the current key's id (22 base64url), `newPublicKey` DER SPKI as at registration (standard base64),
and `expires` uses the event `time` format; `{installId}` is the install id after `rigging://`.

- It needs both the token and a `Logbook-Signature` by the current key, under its own domain
  `logbook/key-rotation/v1\n` over the exact body, so a rotation never passes as an event or the other way round.
- `generation` is the current one plus 1; `expires` is Rigging's clock plus 5 minutes, and HomePort refuses one whose
  `expires` has passed or is more than 10 minutes ahead (`400 rotation-expired`). A new key is never one the source has
  had (`409 key-reused`).
- A byte-identical retry of the last accepted rotation gets its stored `200`, at any time.
- The old key then drains for 15 minutes (`oldKeyRetiresAt`, never moved by retries), verifying only events whose
  `time` is at most the acceptance time plus 5 minutes. No rotation starts while a key drains
  (`409 rotation-in-progress`, with `Retry-After`); a stale `generation` is `409 rotation-conflict`.

**Intake.** HomePort checks, in this order, and errors are `application/problem+json` with a `code`:

1. size (`413 too-large`), then media type and encoding (`415 unsupported-media-type`);
2. the token: any failure is a plain `401`; then a per-token limit of about 300 requests a minute (`429`);
3. the registration: `403 source-pending` or `403 source-revoked`;
4. the signature (`400 bad-signature`), then strict parsing (`400 invalid-envelope`), then `source` against the
   registration (`400 source-mismatch`);
5. per-source limits (`429 rate-limited`), then a draining key's cutoff (`400 bad-signature`);
6. the time window, inclusive: `received - 7 days <= time <= received + 5 minutes` (`400 too-old` or
   `409 time-ahead`);
7. the `(source, id)` record (`202 {"status": "duplicate"}`), then the record cap (`503 store-full`).

- `202 {"status": "accepted"}` comes only after the acceptance record, the Logbook entry and any notification work
  commit together.
- Records live until at least `time + 7 days` and are never evicted for space: at the cap (100,000 per source) new
  events get `store-full`, and recorded ones still get `duplicate`.
- Limits per source: 60 events a minute and 600 an hour. Heartbeats have their own bucket of 2 a minute.

**Heartbeat.** `io.logbook.source.heartbeat.v1` is accepted only within 5 minutes of its `time` and kept out of the
Logbook. It doesn't use acceptance records or their cap, so `store-full` never blocks it; HomePort deduplicates
heartbeat ids durably for their whole window. Only a newly accepted heartbeat moves the source's "last heard", and
HomePort warns after an hour of silence.

**Display.** HomePort decides; what it has said so far:

- `alert` becomes a Security alert, emailed, behind the switch "Alerts from Rigging" (on by default); `warning` goes
  to the Logbook with a badge; `info` to the Logbook only.
- Email is deduplicated per `(source, type, subject)` per hour, at most 10 alert emails an hour per source. An event
  with `delivered: "source"` would be recorded and shown but not emailed again (to confirm against C5; Rigging
  doesn't send it yet, section 3).
- All of `data` is untrusted: shown as text in the UI and in email. Unknown types are shown generically.
- **Links:** HomePort links to the registration's `sourceUrl` plus `data.link`, and only when `data.link` starts with
  a single `/`, has no `\`, no `//`, no scheme and no control characters, and is at most 256 characters. A value that
  fails shows the entry without a link (the event is kept). Links open in a new window with
  `rel="noopener noreferrer"`.
- Nothing in an event makes HomePort act.

**Vectors.** HomePort's `docs/vectors/events-v1.json` holds the keys, valid requests (exact bytes, header, expected
parse) and negative cases with their status and `code`. Rigging copies the file into its tests, its CI fails if the
copy drifts, and it runs every case: the valid ones through its signer and strict parser, every negative one through
its strict parser. If HomePort's file doesn't have Rigging's `io.rigging.*` types, Rigging adds them in a follow-up PR
to HomePort.

## 2. Pairing, keys and the settings UI

**Settings, HomePort, "Send events"** is where the admin pastes the `logbook:write` token. Rigging stores it
encrypted, like the read token, and registers. The page shows:

- the six words, to compare with HomePort's approval page;
- the registration's state (pending, approved or revoked);
- any problem: a token problem (any `401`), a source or key disagreement, the clock-health warning, and
  "HomePort unreachable" (section 3);
- "Disconnect", which deletes the keys, the token and the outbox.

**Keys.** Rigging makes a fresh event key for every registration and every rotation: one file per key,
`<data>/keys/events/<keyid>.key`, PKCS#8, owner-only (`0600` on Unix), separate from the agent channel key, and never
reused.

**While pending,** events stay in the outbox. Rigging reads the status every minute and resumes once it says
`approved` and its current `keyId` is a key Rigging holds, which it signs with from then on.

**Rotation, Rigging's side.**

- It starts a rotation only when no key of its source is draining (it knows `oldKeyRetiresAt` from the last `200` or
  the status). It saves the new private key and the pending rotation (exact body and header) before sending, and
  starts no other sends while the rotation is unsettled.
- No answer, `5xx` or `429`: it retries the same bytes until `expires`. `200`: it signs with the new key.
- Any other answer, or a doubt after a restart: it reads the status and signs with whichever of its keys the status
  says is current. "The old key is still current" counts as final only once `expires` plus 5 minutes has passed,
  because until then an earlier copy of the request may still commit.
- `400 rotation-expired` also shows the clock-health warning (Rigging's clock is likely off: slow, or more than 5
  minutes fast), and Rigging doesn't start another rotation by itself until the clock is right.
  `409 rotation-in-progress` is a final "not rotated": Rigging goes on with the old key and builds a fresh rotation (new
  `expires`) only after `expires` plus 5 minutes and once no key drains.
- Answers never make Rigging delete a private key: it keeps every key of the current registration (they're small)
  until "Disconnect", or until a new registration is approved (not merely started). A forged or stale answer can
  stall Rigging or make it sign with the wrong one of its keys (which an honest status read corrects), but can't cost
  it the key HomePort holds.
- Once settled, Rigging re-signs each queued event's same body bytes with the key the status names (a new header
  only) and resumes.

**Revoked or expired.** Rigging keeps its outbox and asks the admin to pair again with a new token, which means a
fresh key and a new ceremony. It keeps the earlier registration's keys until the new one is approved, so a forged
`revoked` costs nothing. After the new pairing it re-signs the queued events with the new key.

## 3. Delivery from Rigging

**Outbox.** Events go into a SQLite outbox in the same transaction as the change that caused them. Each entry keeps
the exact body bytes, the current signature header and a local `enqueuedAt`. Retries resend the same bytes and the
same `id`; a new key changes only the header. The one body change is adding `delivered` (fallback, below), which
keeps the `id`. The age limit uses `enqueuedAt`, never the event's `time`. One sender drains the outbox with backoff
from 2 s to 5 minutes (jitter, `Retry-After` honoured).

- Capacity: 2,000 entries; age limit: 7 days by `enqueuedAt`, removed oldest first.
- Admission when full: remove the oldest entry of the lowest severity present that is no higher than the new event's
  (`info` before `warning` before `alert`), then add the new one. If every entry is more severe than the new event,
  the new event is dropped. So with 2,000 alerts queued, a new alert replaces the oldest alert and a new warning is
  dropped.
- Every loss (evicted, aged out, dropped on admission, refused for good by HomePort) adds to durable counters per
  severity, in a settings row outside the outbox. When the outbox has room and no loss report is queued, Rigging
  queues one `io.logbook.events.dropped.v1` with the counts so far and resets them in the same transaction; if that
  report is itself lost, its counts go back into the counters. Reports are coalesced, never one per loss.
- Delivery is **at least once, for retained events only**, with no ordering; HomePort sorts by `time`.

| Answer | Rigging does |
| --- | --- |
| `202` (`accepted` or `duplicate`) | removes the entry |
| `400 invalid-envelope` or `too-old`, `413 too-large` | drops it, counts the loss, logs the code (the event itself can never succeed) |
| `401` (any) | keeps it, pauses all sending and shows a token problem in Settings: the events token is unknown, expired or revoked; sending resumes only with a new token, which means pairing again |
| `400 bad-signature` or `source-mismatch`, `403`, `415` | keeps it, pauses sending, shows the problem in Settings, and reads the status every minute; it resumes once the status shows `approved` and its current `keyId` is a key Rigging holds, re-signs the queued events with that key (a new header only) and signs new ones with it (these mean Rigging and HomePort disagree about the source or key, not that the event is bad) |
| `409 time-ahead` | keeps it but sets that entry aside (the others keep going) and shows the clock-health warning. All set-aside entries share one retry budget: one probe every 5 minutes, the set-aside entry with the earliest `time`, so at most 12 requests an hour however many wait, and ready events keep the rest of the per-source limit. When a probe comes back `202`, the set-aside entries go back to the normal queue in `time` order, earliest first; the first one that gets `time-ahead` again stops the release and becomes the next probe |
| `429` / `503` (with `Retry-After`) | keeps it and retries later |
| no answer, `500`, `502`, `504` | keeps it and retries the same bytes with backoff |
| anything else | keeps it, retries with backoff, logs the status |

A lost answer after HomePort committed is a retry that comes back `duplicate`, even for a source at its record cap,
because the `id` is the idempotency key.

**Clock limits.** A queued event keeps the `time` it was signed with: fixing Rigging's clock doesn't change it, so it
doesn't promise delivery. An event stamped ahead (Rigging's clock was fast) gets `time-ahead` until HomePort's clock
reaches its `time` minus 5 minutes, and ages out of the outbox (7 days by `enqueuedAt`) if that's further away. An
event stamped more than 7 days behind (Rigging's clock was slow), or one that waits until it falls out of the window,
gets `too-old` and is dropped as a loss. A fixed clock lets new events through at once. While any of this happens,
Rigging's clock-health warning shows how far its clock is from HomePort's (from the `Date` header of HomePort's
answers, for display only), how many events are waiting on `time-ahead`, and how many were lost as `too-old`; lost
events are also delivered directly (fallback, below).

**Heartbeat.** Every 15 minutes Rigging sends `io.logbook.source.heartbeat.v1`, signed like any event but sent
directly, never through the outbox and never counted as a loss; while sending is paused, the status reads take its
place. When a heartbeat gets no answer, Rigging sends a fresh one (a new `id` and `time`) every minute until one is
answered. A heartbeat answered `too-old` or `time-ahead` shows the clock-health warning.

**Fallback** (a Suite-wide rule). Rigging also delivers events itself ("directly"). Until Rigging has email or webhook
delivery, "directly" means its alert banner plus its audit log.

- **Per event:** any event (heartbeats aside) without a `202` within 10 minutes of its `enqueuedAt`, or lost for any
  reason (dropped, evicted, aged out, refused), is delivered directly, labelled "Logbook didn't confirm", whatever
  the heartbeats say. A later `202` doesn't recall it.
- **Direct + Logbook:** the types marked so in section 4 (the integration's own trust, and Tier-0 changes) are always
  delivered directly when they happen and also queued for the Logbook, whatever HomePort answers. The per-event rule
  adds no second direct copy for them.
- **`delivered: "source"`** (to confirm against C5, open question 5) tells HomePort to record an event without emailing
  it again. Rigging sends it only once **both** hold: C5 and its vectors list the attribute (until then it's an unlisted
  attribute, `invalid-envelope`, a permanent loss), and Rigging's direct delivery reaches people outside Rigging (email
  or webhook; a banner inside Rigging is no substitute for HomePort's email). Until then no event carries it, and
  HomePort emails as usual, so an event may be noticed twice. Once both hold, every event Rigging also delivered
  directly carries it: direct + Logbook events are built with it, and for a per-event fallback Rigging rebuilds the
  still-queued body once with it added (same `id`, `time` and `data`), checks it with its strict parser, signs it and
  retries those bytes from then on. It always fits: Rigging builds every body at most 16,352 bytes (section 4's limits,
  with each exposure `kind` at most once per event, keep them far smaller; a body that would still be larger leaves out
  its untrusted text, keeping ids and kinds), leaving room for the 21 bytes of `,"delivered":"source"`. If HomePort
  commits the original bytes anyway (an earlier send whose answer was lost or that Rigging timed out on), the rebuilt
  ones come back `duplicate` by `id`, and that copy may have been emailed: the only double notice.
- **"HomePort unreachable"** is a separate status, not a delivery: shown once HomePort has given **no answer**
  (connection failure, timeout, `500`, `502`, `504`) to every request for 10 minutes, counted from the first such
  failure after the last answer; cleared by the next answer of any kind. `429`, `503` and refusals are answers, so they
  never show it.

## 4. Event types

Every `data` has `link`: a path on Rigging that follows the link rule in section 1 and, like `subject`, is built only
from Rigging's own ids (host, container, plan, wiring record), never from its internal app ids or any name. Limits:
Rigging's own names (`hostName`, `by`, `knownUser`, `admin`, `provider`) are 1-64 printable characters; text from
containers (the `{"untrusted": ...}` values below) is 1-128 characters under its own rule; ids lowercase hex (host 20,
container 64 as in the inventory, plan 32); counts as in section 1. Subject formats, by their short names in the table:
host `host/<hostId>`, container `host/<hostId>/container/<containerId>`, plan `plan/<planId>`, and `rigging` for Rigging
itself.

Types marked **direct + Logbook** are always delivered directly too (section 3, fallback): (A) changes to the
integration's own trust, and (B) Tier-0 changes. Rows for features Rigging doesn't have yet are proposals; each shape
is settled when its feature lands, and a later change gets a new `v`.

| Type | Severity | Subject | `data` (all required unless marked) |
| --- | --- | --- | --- |
| `io.rigging.exposure.changed.v1` | `alert` if any change is, else `warning` | container | `hostId`, `hostName`, `container: {id, name?: untrusted, image?: untrusted}`, `changes`: 1-16 of `{kind, detail}`, each `kind` at most once |
| `io.rigging.agent.connected.v1` | `info` | host | `hostId`, `hostName`, `agentVersion` (1-64 `[0-9A-Za-z.+_-]`) |
| `io.rigging.agent.offline.v1` | `warning` | host | `hostId`, `hostName`, `lastSeen` (time, same format) |
| `io.rigging.host.paired.v1` (A, **direct + Logbook**) | `warning` | host | `hostId`, `hostName`, `rePaired` (bool), `fingerprint` (six lowercase words) |
| `io.rigging.host.removed.v1` (A, **direct + Logbook**) | `warning` | host | `hostId`, `hostName`, `by` (admin name) |
| `io.rigging.homeport.changed.v1` (A, **direct + Logbook**) | `alert` | `rigging` | `what` (`read-token`, `events-token`, `url`), `change` (`added`, `changed`, `removed`), `by` |
| `io.rigging.logbook.changed.v1` (A, **direct + Logbook**) | `alert` | `rigging` | `change` (`registered`, `approved`, `rotated`, `revoked`, `disconnected`), `keyId?` (22 base64url), `by?` (absent when HomePort did it) |
| `io.rigging.dock.changed.v1` (A, **direct + Logbook**, later) | `alert` | `rigging` | set when Dock pairing lands |
| `io.rigging.dns.changed.v1` (A, **direct + Logbook**) | `alert` | `rigging` | `provider`, `change` (`added`, `changed`, `removed`), `by`; never the credential |
| `io.rigging.docker.changed.v1` (A, **direct + Logbook**) | `alert` | host | `hostId`, `hostName`, `writePath` (`enabled`, `disabled`, `changed`), `by` |
| `io.rigging.policy.changed.v1` (B, **direct + Logbook**) | `alert` | host | `hostId`, `hostName`, `settings` (1-32 names from Rigging's fixed list), `by` |
| `io.rigging.admin.changed.v1` (B, **direct + Logbook**) | `alert` for `created`, `jit-approved`, `re-enabled`, `link-replaced`; else `warning` | `rigging` | `admin`, `change` (those four, `disabled`, `deprovisioned`), `by?` (absent when Rigging did it) |
| `io.rigging.breakglass.used.v1` (B, **direct + Logbook**) | `alert` | `rigging` | `kind` (`break-glass`, `local-admin`), `admin`, `client` (as in sign-in failures) |
| `io.rigging.breakglass.widened.v1` (B, **direct + Logbook**) | `alert` | `rigging` | `added`: 1-16 networks (IPv4 or IPv6 CIDR), `by` |
| `io.rigging.provider.changed.v1` (B, **direct + Logbook**) | `alert` | `rigging` | `provider`, `change` (`added`, `removed`, `changed`, `denied-means-deprovision`, `trust-provider`, `sso-off`, `sso-on`), `by` |
| `io.rigging.firewall.unverified.v1` (B, **direct + Logbook**) | `alert` | host | `hostId`, `hostName`, `state` (`missing`, `stale`, `not-covering`) |
| `io.rigging.signin.failures.v1` | `warning`; `alert` from 20 | `rigging` | `kind` (`password`, `totp`, `token`), `count` (5-10000), `windowMinutes` (10), `client` (IPv4 or `x:x:x:x::/64`), `knownUser?` |
| `io.rigging.plan.proposed.v1`, `io.rigging.plan.approved.v1`, `io.rigging.plan.applied.v1`, `io.rigging.plan.failed.v1` (Rigging v1) | `info`; `applied` `warning`; `failed` `alert` | plan | `planId`, `app: {id, name?: untrusted}` (`id` is Rigging's own wiring record id, 32 lowercase hex), `riskClass` (the plan's highest class from design.md §5.2: `read`, `wire`, `change` or `exception`), `by`, `steps` (1-100) |
| `io.logbook.events.dropped.v1` (shared; C5 sets the shape) | `warning` | `rigging` | `dropped: {info, warning, alert}`, `since` (time) |
| `io.logbook.source.heartbeat.v1` (shared; C5 sets the shape) | `info` | `rigging` | `queued` (outbox entries waiting) |

Exposure `kind`s and their `detail`:

| `kind` | Severity | `detail` |
| --- | --- | --- |
| `docker-socket-mounted`, `root-mounted-rw` | `alert` | `{destination?: untrusted}` (the mount's path in the container) |
| `privileged`, `host-network`, `host-pid` | `alert` | `{}` |
| `port-published-all-interfaces` | `warning` | `{hostIp: "0.0.0.0" or "::", hostPort, containerPort (1-65535), protocol: tcp, udp or sctp}` |
| `new-capabilities` | `warning` | `{added}`: 1-40 names, each `[A-Z_]{1,32}` |

A host's first inventory is the baseline and raises nothing; exposure that gets better raises nothing in v1. A
sign-in burst never carries the user name that was typed (people type passwords there): `knownUser` appears only when
it equals an existing admin's name.

**Untrusted text.** Four fields come from containers: container names, image references, mount destinations and
app names (an app is a compose project or a standalone container, named after it). Nothing in Rigging filters
container names, images or mounts today (`ContainerInfo.Name`, `ImageInfo.Reference` and `MountInfo.Destination`
skip `LabelPolicy`), and Rigging's own app ids (`compose:<project>`, `container:<name>`) embed that text, so events
never carry them: an app is named by its wiring record id, with its name as optional untrusted text. At the event
boundary each of the four goes through the same explicit check: 1-128 characters, printable (the label rule: no
controls, separators, private use or lone surrogates), no `://` with user info, and not
`LabelPolicy.LooksLikeCredential`. One that passes is sent as `{"untrusted": "..."}`; one that fails is left out (the
`kind` and ids stay, so a `plan.failed` alert still says which app by id). HomePort shows these as text only, marked
as coming from a container, in the UI **and** in email (plain text, or HTML-escaped in an HTML template).

## 5. Threat model (Rigging's view)

- **Rigging compromised** (or its token and current key stolen): it can make up events, raise false alarms, flood
  the Logbook within its limits, rotate the key, mark its events `delivered: "source"` so they aren't emailed, or go
  quiet. It can't act through this path; events only produce records and notifications. HomePort's limits bound the
  noise, its hour-of-silence warning catches quiet, and revoking the source cuts it off at once.
- **Token alone or key alone**: no accepted events and no rotation; both are needed. **Another source's
  credentials** can't speak for Rigging: keys are looked up through the token's registration, the body's `source`
  must match it, and the kind must be the token owner's.
- **On the private Docker network**, intake is plain HTTP, so anything that can watch that network can read events
  (they hold no secrets) and the token, and can drop requests or answer them itself. With a captured token it is
  then down to "key alone" (no forged events), but fake answers can make Rigging drop events (a fake `202`), stall
  it (a fake `401`) or keep events out of the per-event fallback (a fake `202` within 10 minutes); fake rotation or
  status answers can stall it but never cost it a key (section 2). HomePort's hour-of-silence warning is the
  backstop. Where the network isn't private to the two containers, put TLS on intake. Signed receipts are an open
  question.
- **Replay**: the signature covers the exact bytes, the window bounds age, acceptance records and heartbeat ids catch
  repeats, and only a new heartbeat moves "last heard". A draining key works for 15 minutes and only for older
  events.
- **Untrusted content**: Rigging checks container text at the event boundary (section 4), and HomePort treats all of
  `data` as untrusted, renders it as text in the UI and in email, and links only by the rule in section 1.
- **Privacy**: sign-in bursts carry a client address and, only for real admins, the name.

## 6. Test plan

- **Shared vectors** (HomePort's `docs/vectors/events-v1.json`): Rigging's CI checks its copy is current and runs
  every case: the valid ones through its signer (same bytes, header and signature) and its strict parser, every
  negative one through its strict parser. Rigging's own types are in that file, or added in a follow-up PR to
  HomePort. Cases include a `source` kind that isn't its token's owner, a `type` in another kind's namespace (an
  `io.rigging.*` type from a `ship://` source), and an unknown type with a fraction or escaped name in `data`.
- **Rigging:**
  - the outbox survives restarts and a HomePort outage; admission and eviction follow section 3 exactly, including a
    full queue of alerts; loss counters survive a restart; one coalesced loss report; the age limit uses `enqueuedAt`;
  - retries send byte-identical bodies with the same `id`; a rotation changes only the header of queued events; a crash
    mid-rotation keeps the new key; a lost `200` retried after the 15-minute drain gets the stored `200`; a refusal is
    settled by the status read, and "old key current" only after `expires` plus 5 minutes; no answer ever deletes a key,
    and a forged status (old key current, nothing draining) through a later rotation still leaves every key in place; a
    rotation isn't started while a key drains, and `rotation-in-progress` leads to a fresh request only after `expires`
    plus 5 minutes; `rotation-expired` shows the clock warning and stops automatic rotation;
  - re-pairing after a revocation or an expired token uses a new token and a fresh key, and the queued events are
    re-signed and delivered;
  - each answer in the table leads to its action; any `401` pauses and shows a token problem; `bad-signature`,
    `source-mismatch`, `403` and `415` pause and keep everything (nothing is dropped) until a status read shows
    `approved` with a current key Rigging holds; a forged status, then `bad-signature`, then an honest status names
    the new key: Rigging resumes with it; no answer, a timeout, `500`, `502`, `503` and `504` keep the event;
  - a `time-ahead` entry waits on its own without holding up the others; a backlog of 500 set-aside entries sends one
    probe every 5 minutes (earliest `time` first) while ready events keep flowing with no `429`, and once a probe is
    accepted the entries drain through the normal queue in `time` order until one gets `time-ahead` again; after a
    clock fix, queued events keep their signed `time` (they wait, age out or become `too-old` losses), and the clock
    warning shows the offset and the waiting and lost counts;
  - a new pairing waits on `source-pending`, reads the status every minute and resumes once approved;
  - HomePort commits but the answer is lost: the retry comes back `duplicate` and HomePort holds one record;
  - heartbeats every 15 minutes and every minute after a failure; on a quiet, healthy system "HomePort unreachable"
    never shows, and one failed heartbeat doesn't show it; it shows 10 minutes after the first unanswered request and
    goes on the next answer; `429` and `503` never show it; a heartbeat answered `too-old` shows the clock warning;
  - any event without a `202` for 10 minutes, or dropped, evicted, aged out or refused, is delivered directly as
    "Logbook didn't confirm", and a later `202` doesn't recall it; each **direct + Logbook** type is delivered
    directly at once and also reaches HomePort, with no second direct copy;
  - `delivered: "source"`: no event carries it while either condition in section 3 is unmet; once both hold, direct +
    Logbook events carry it from the start, and a per-event fallback rebuilds the queued body with it, keeps the `id`,
    `time` and `data`, passes the strict parser and is re-signed, and a body of exactly 16,352 bytes still fits once
    rebuilt; if the original bytes were committed, the new ones get `duplicate`; events not delivered directly never
    carry it;
  - every `data.link` Rigging sends passes the link rule;
  - the untrusted check drops credential-shaped names and image references (`postgres://user:pass@db`, a GitHub
    token, an AWS key id), a credential-shaped mount destination (`/run/AKIAIOSFODNN7EXAMPLE`) and a standalone
    container named `postgres://user:pass@db` reaching `plan.failed` as its `app` (the event and its email keep
    `app.id` and carry no name, and `data.link` doesn't contain it either), keeping the ids and the exposure
    `kind`; env values never appear; the exposure diff per `kind`; typed user names never appear.
- **HomePort:** its intake tests are in C5.
- **End to end:** pair Rigging with a HomePort in Docker, compare the words, mount the Docker socket into a test
  container, and see one `alert` arrive and one email (to a test mailbox); stop HomePort and see the fallback, then
  start it and see the late copy arrive.

## 7. Open questions

1. Signed receipts: should HomePort sign its `202`s (for example a MAC under a secret set at pairing over `id`,
   status and the body hash), so a forged answer can't make Rigging drop events?
2. Batches (`application/cloudevents-batch+json`) later, if volume ever needs them?
3. Should each agent sign its own events later (end to end from the host), with Rigging forwarding?
4. Severity overrides per `type` in HomePort; Logbook retention; whether exports strip client addresses.
5. Confirm against C5: the name, place (a top-level attribute here) and effect (recorded and shown, not emailed) of
   `delivered: "source"`, that adding it to a queued event by re-signing a new body with the same `id` is right, and
   that HomePort should keep emailing until Rigging has email or webhook delivery of its own.
