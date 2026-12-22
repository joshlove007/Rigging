# Rigging as a Logbook source (proposal)

Status: proposal, reviewed from HomePort's intake side (PR #39). HomePort's Logbook takes signed events from every
docked app (Rigging first, SHIP and others later), and HomePort owns that contract: `docs/logbook-events.md` in the
HomePort repo (PR pending), with test vectors at HomePort's `docs/vectors/events-v1.json`. HomePort also owns
monitoring, alerts and delivery (email); what it stores, shows or sends is its call.

This doc is Rigging's side: its `io.rigging.*.v1` types and data shapes, the redaction of untrusted text, the
outbox (retries, eviction and losses), the standalone fallback, key storage and the settings UI. Sections marked
**Generic** describe the shared contract as agreed so far. They're kept here until HomePort's doc merges, then
trimmed to a pointer. **Moving to HomePort `docs/logbook-events.md` (PR pending); that doc wins on conflict.**

## 1. Envelope and signature

**Generic.** Moving to HomePort `docs/logbook-events.md` (PR pending); that doc wins on conflict.

One event is a CloudEvents 1.0 JSON object (structured mode), sent as the whole request body:

```http
POST /api/admin/v1/logbook/events HTTP/1.1
Host: homeport:8080
Authorization: Bearer hp_...
Content-Type: application/cloudevents+json
Logbook-Signature: keyid="k7Vq2xN4pL8sR1tY6wZ0aA", sig="<86 base64url characters>"

{"specversion":"1.0","id":"8f3c2a1e5b7d4c09a6e1f2b3c4d5e6f7","source":"rigging://3f9e2c7a41b84d0c9e5f1a2b3c4d5e6f",
"type":"io.rigging.exposure.changed.v1","subject":"host/9a1c3e5f7b2d4a6c8e0f/container/<64 lowercase hex>",
"time":"2026-12-22T14:30:05.123Z","datacontenttype":"application/json","severity":"alert","data":{"...":"section 5"}}
```

| Attribute | Exact form |
| --- | --- |
| `specversion` | `"1.0"` |
| `id` | 32 lowercase hex (128 random bits); the same on every retry |
| `source` | `<kind>://<install id>`: `kind` is 1-16 `[a-z]`, the kind of sender, and intake treats it as such; it must equal the kind that owns the token (section 2). The install id is 32 lowercase hex for every source, made on first start, never changes. Rigging's kind is `rigging` |
| `type` | `io.<namespace>.<area>.<what>.v<n>`: `namespace` is the `source` kind or `logbook` and nothing else (another is `invalid-envelope`), `area` and `what` are each `[a-z]+`, and `n` an integer from 1; a new `data` shape gets a new `v`. Rigging sends its own `io.rigging.*` types and the shared `io.logbook.*` ones (section 5) |
| `subject` | optional; one of the sender's formats (Rigging's are in section 5), built only from the sender's own ids |
| `time` | when it happened, `yyyy-MM-ddTHH:mm:ss.fffZ` (UTC, milliseconds), by Rigging's clock |
| `datacontenttype` | `"application/json"` |
| `severity` | `"info"`, `"warning"` or `"alert"` (Rigging's suggestion) |
| `data` | a JSON object, exactly the members its type lists (section 5); for a type the receiver doesn't know, see strict parsing |

**What's signed: the exact body bytes.** ECDSA P-256 with SHA-256, IEEE P1363 (64 bytes), over the bytes
`logbook/event/v1\n` followed by the request body exactly as sent. Nothing is re-serialised, so neither side depends
on a JSON library's escaping. The body is UTF-8 (invalid sequences are refused) without a byte order mark, at most
16,384 bytes, with no `Content-Encoding`.

**`Logbook-Signature` header**, exactly `keyid="<22 base64url>", sig="<86 base64url>"`: both parameters, once each,
in that order, nothing else, one header. Keys are SubjectPublicKeyInfo in DER for the P-256 named curve with an
uncompressed point (91 bytes); any other form is refused at registration. `keyid` is the first 128 bits of SHA-256
over those DER bytes, base64url.

**Strict parsing** (both sides, on the verified bytes): one JSON object; member names are plain ASCII letters and digits
with no escapes, and a name repeated anywhere, at the top level or inside `data`, is refused; any attribute or `data`
member not listed, a missing required one, a value of the wrong JSON type or not in its exact form, or a string with a
lone surrogate is refused. For a `type` the receiver doesn't know (a new type, or a newer version of a known one),
`data` skips only the per-type member check: every other rule here still applies, with any member names (still plain
ASCII letters and digits, no escapes) and at most 8 levels of nesting, and a number that isn't an integer in the form
below is refused. Integers are written with no sign, fraction, exponent or leading zero, and stay within 0 to
2,147,483,647. HomePort keeps its own small parser; it doesn't reference `Rigging.Contracts`.

**Order of checks at HomePort**, with each failure's answer (errors are `application/problem+json` with a `code`):

| Step | Failure | Answer |
| --- | --- | --- |
| 0. Body at most 16,384 bytes (checked first) | longer | `413 too-large` |
| 1. `Content-Type` exactly `application/cloudevents+json`, no `Content-Encoding` (decompression is off on these routes) | otherwise | `415 unsupported-media-type` |
| 2. Bearer token valid, with `logbook:write` | unknown, expired, revoked or another scope (HomePort's bearer layer answers all alike) | `401` |
| 2a. Per-token limit, cheap and before any verification (about 300 requests a minute) | over it | `429 rate-limited` |
| 3. The token's registration is approved | pending / revoked (a valid token whose source was revoked) | `403 source-pending` / `403 source-revoked` |
| 4. Header well formed, `keyid` is the registration's current or draining key, signature verifies on the raw bytes | otherwise | `400 bad-signature` |
| 5. Strict parse (the per-type `data` check only for known types) | fails | `400 invalid-envelope` |
| 6. Body `source` equals the registration's `source` | differs | `400 source-mismatch` |
| 7. Per-source rate limit (counts only verified, parsed requests; heartbeats have their own bucket of 2 a minute) | over it | `429 rate-limited` |
| 8. A draining key only for events with `time` up to its cutoff (section 3) | later | `400 bad-signature` |
| 9. Time window (section 4) | too old / too far ahead | `400 too-old` / `409 time-ahead` |
| 10. An acceptance record `(source, id)` exists (heartbeats: a recent heartbeat id, section 4) | yes | `202 {"status": "duplicate"}` |
| 11. Acceptance record cap for the source (never for heartbeats) | at cap | `503 store-full` |

The per-token limit of step 2a bounds the work of steps 3 to 5 for junk; the per-source buckets of step 7 count
only verified, parsed requests. Everything
downstream (storage, display, email) uses the parsed, validated object. HomePort also stores the raw body, `keyid`
and `sig` with the entry, so it can check the signature again later.

**Test vectors:** a plain JSON file in the HomePort repo, `docs/vectors/events-v1.json`, which HomePort owns. It holds
the keys (DER), their `keyid`s, the word list with its SHA-256, the six words for a sample registration, valid requests
(body as a string, the exact bytes as base64, the header and the expected parse) and negative cases with their expected
status and `code`: a tampered byte; another key; another source's key and token; a rotation-domain signature sent as an
event; a channel message; header shapes (missing, extra or reordered parameter, two headers); a repeated name at each
level, and one hidden by an escape (`"\u0069d"`); an unknown attribute; an extra `data` member; an uppercase `id`; a
`time` with an offset; integers as `1.0`, `1e2`, `-0`, `01` and 2,147,483,648; invalid UTF-8; a lone surrogate; a byte
order mark; bodies of exactly 16,384 and 16,385 bytes; a `source` kind that isn't the token's owner; a `type` in
another kind's namespace; an unknown type and a newer version of a known one with extra `data` members (accepted), and
one with a repeated name, an escaped name or a fraction inside `data` (refused); and rotation requests (section 3).
Rigging copies the file into its tests, and its CI fails if the copy drifts. HomePort may include Rigging's
`io.rigging.*` types in it; if it doesn't, Rigging adds them in a follow-up PR to HomePort.

## 2. Pairing Rigging with HomePort

**Generic,** except the Settings UI text and Rigging's key file layout in items 1 and 2, which stay here. Moving to
HomePort `docs/logbook-events.md` (PR pending); that doc wins on conflict.

Rigging keeps its read-only HomePort token for reading. Events use a second token, so each can be revoked alone.

1. In HomePort, the admin creates a service token owned by the sender kind (`rigging` here) with the single scope
   `logbook:write`. It works only on the logbook routes (`/logbook/sources...` and `/logbook/events`). The admin pastes
   it into Rigging (Settings, HomePort, "Send events"), which stores it encrypted, like the read token.
2. Rigging makes a fresh event key for every registration (one file per key, `<data>/keys/events/<keyid>.key`, PKCS#8,
   owner-only, separate from the channel key) and registers it. HomePort first treats an exact repeat (same token, key
   and URL) as idempotent (item 4 below), then refuses a key this `source` has ever registered (`409 key-reused`), and
   refuses a `source` whose kind isn't the token's owner (`400 source-mismatch`). HomePort answers with its own install
   id, so Rigging learns it here:

```text
POST /api/admin/v1/logbook/sources        (Bearer logbook:write token)
SourceRegistration { source, name (1-64 printable), publicKey (DER SPKI, standard base64), sourceUrl }
201 SourceRegistered { source, state: "pending", homeportId (32 lowercase hex), keyId, generation: 0 }

GET /api/admin/v1/logbook/sources/{installId}   (Bearer: the source's token)
200 SourceStatus { source, state: "pending", "approved" or "revoked", homeportId, keyId, generation,
                   drainingKeyId?, oldKeyRetiresAt? }     (a valid token of a revoked source reads `revoked`)
```

3. `sourceUrl` is canonical: `https://`, lowercase host, a port only if not 443, no path, no trailing slash. Both
   sides show six words: SHA-256 over `homeportId`, `source` and `sourceUrl` (as UTF-8 text) and the DER key bytes,
   each with a 32-bit big-endian length, one word per byte from the agent-pairing word list. Rigging shows them in
   its settings; HomePort shows them on a top-level-only Admin page (`frame-ancestors 'none'`, like its plan
   approval page) with a plain confirmation. Only a signed-in HomePort Admin can approve; no token can. Approving is
   audited in HomePort, and revoking is one click on the same page.
4. One token, one registration: the first registration binds the token. Repeating the same request is idempotent (`200`
   with the registration's current state); the same token with another key or URL gets `409 already-registered`. There
   is at most one live registration per `source` (pending or approved with a valid token; a revoked one, or one whose
   token expired or was revoked, is never live, section 3): another token claiming a live `source` gets
   `409 source-taken`. The approved `sourceUrl` can't be changed by any token request.
5. HomePort then accepts events for that source only with its token and a signature by that registration's keys.
   While pending, intake answers `source-pending`; the events stay in Rigging's outbox and Rigging reads the status
   every minute, resuming once it says `approved` and its current `keyId` is a key Rigging holds, which it signs
   with from then on.

## 3. Rotation and revocation

**Generic,** except **Rigging's side** and its key handling, which stay here. Moving to HomePort
`docs/logbook-events.md` (PR pending); that doc wins on conflict.

A registration has one **current** key, plus at most one **draining** key that only verifies events sent before the
rotation.

```text
POST /api/admin/v1/logbook/sources/{installId}/rotations   (Bearer: the source's token; Logbook-Signature: old key)
RotationRequest { homeportId, source, oldKeyId, newPublicKey, generation, expires }
200 RotationAccepted { keyId, generation, oldKeyRetiresAt }
```

| Member | Exact form |
| --- | --- |
| `homeportId` | HomePort's install id, 32 lowercase hex |
| `source` | as in events; `{installId}` in the path is the install id after `://`, looked up within the token's kind, so two kinds with the same install id never collide |
| `oldKeyId` | the current key's id, 22 base64url |
| `newPublicKey` | DER SPKI as at registration, standard base64; never a key this source has registered before |
| `generation` | integer, the current generation plus 1 |
| `expires` | the event time format; Rigging sets its own clock plus 5 minutes; HomePort refuses more than 10 minutes ahead of its clock |

- Signed like an event with its own domain, `logbook/key-rotation/v1\n` followed by the exact body, so a
  rotation can never pass as an event or the other way round. It needs both the token and the current key.
- HomePort keeps, for the last accepted rotation, the SHA-256 of its body, its old public key and its answer, until
  the next rotation. Checks, in order:

| Step | Failure | Answer |
| --- | --- | --- |
| 0-3. As for events, with 2a (`Content-Type: application/json`) | as for events | `413`, `415`, `401`, `429`, `403` as for events |
| 4. A byte-identical retry of the last accepted rotation whose signature verifies with that rotation's old key | (a match) | that rotation's stored `200`, at any time |
| 5. Header well formed, `keyid` is the current key, signature verifies | otherwise (a draining key can't start one) | `400 bad-signature` |
| 6. Strict parse; `homeportId` is HomePort's | fails | `400 invalid-envelope` |
| 7. `source` and the path match the registration; `oldKeyId` is the current key | differs | `400 source-mismatch` |
| 8. `expires` hasn't passed and is at most 10 minutes ahead | otherwise | `400 rotation-expired` |
| 9. `newPublicKey` never registered for this source | reused | `409 key-reused` |
| 10. No key is draining | one is | `409 rotation-in-progress` (`Retry-After`: `oldKeyRetiresAt`) |
| 11. `generation` is the current generation plus 1 | otherwise | `409 rotation-conflict` |

- On acceptance the new key becomes current, and the old one drains for 15 minutes from then (`oldKeyRetiresAt`,
  never moved by retries), verifying only events whose `time` is at most the acceptance time plus the 5 minutes of
  future skew intake allows.
- **Rigging's side.** It starts a rotation only when no key of its source is draining (it knows `oldKeyRetiresAt`
  from the last `200` or the status). It saves the new private key and the pending rotation (exact body and header)
  before sending, and stops starting other sends while the rotation is unsettled. No answer, `5xx` or `429`: it
  retries the same bytes until `expires`. `200`: it signs with the new key. Any other answer, or a doubt after a
  restart: it reads the source's status and signs with whichever of its keys the status says is current; "the old
  key is still current" counts as final only once `expires` plus 5 minutes has passed, because until then an earlier
  copy of the request may still commit. `400 rotation-expired` also shows the clock-health warning (Rigging's clock
  is likely slow), and Rigging doesn't start another rotation by itself until the clock is right.
  `409 rotation-in-progress` is treated as a final "not rotated": Rigging goes on with the old key and builds a fresh
  rotation (new `expires`) only after `expires` plus 5 minutes and once no key drains.
- Answers never make Rigging delete a private key: it keeps every key of the current registration (they're small)
  until "Disconnect", or until a new registration is approved (not merely started). A forged or stale answer can
  stall Rigging or make it sign with the wrong one of its keys (which an honest status read corrects), but can't
  cost it the key HomePort holds. Once settled, Rigging re-signs each queued event's same body bytes with the key the
  status names (a new header only) and resumes.
  HomePort logs each rotation as a `warning` of its own.
- **Revocation** in HomePort: revoking the source disables its registration and every key it ever had at once, with no
  drain; while its token is still valid, intake answers `403 source-revoked` and the status says `revoked`. A
  registration lives only as long as its token: revoking the token (alone or as well), or its expiry, does the same to
  the registration, and then every request gets `401`. So pairing again with a new token never gets `source-taken`.
  Either way Rigging keeps its outbox, asks the admin to pair again, and needs a new token, a fresh key and a new
  ceremony (keys of an earlier registration never verify again). It keeps the earlier registration's keys until the new
  one is approved, so a forged `revoked` costs nothing. After the new pairing it re-signs the queued events with the new
  key. In Rigging, "Disconnect" deletes the keys, the token and the outbox.

## 4. Delivery

**Generic:** HomePort's intake, its window and records, the heartbeat rules at HomePort and the meaning of each
answer. **Rigging's:** the outbox, what Rigging does with each answer, clock limits, its heartbeat sending and the
fallback. Moving to HomePort `docs/logbook-events.md` (PR pending); that doc wins on conflict.

HomePort's intake is `http://homeport:8080/api/admin/v1/logbook/...` from Rigging's container, on the same private
Docker network as the read API (see section 7 about plain HTTP there).

**Rigging's outbox.** Events go into a SQLite outbox in the same transaction as the change that caused them. Each
entry keeps the exact body bytes, the current signature header and a local `enqueuedAt`; retries resend the same
bytes. The age limit uses `enqueuedAt`, never the event's `time`. One sender drains it with backoff from 2 s to
5 minutes (jitter, `Retry-After` honoured).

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

**HomePort's intake.** Item 1 is the window of step 9 in section 1; items 2 and 3 come after step 11 and apply to
every event except heartbeats (below).

1. Time window, inclusive at both ends: `received - 7 days <= time <= received + 5 minutes`.
2. In one transaction: insert the acceptance record `(source, id)` under a unique index, the Logbook entry (with the
   raw body and signature) and any notification work. Only then answer `202 {"status": "accepted"}`. A unique
   conflict means a duplicate: `202 {"status": "duplicate"}` with nothing new.
3. Acceptance records live until at least `time + 7 days` (the same bound as the window). Records still in that
   period are never removed for space: a source at its cap (100,000 to start) gets `503 store-full` for new events
   until records expire; a resend of an event already recorded is still `duplicate` (the check comes first).

| Answer | Rigging does |
| --- | --- |
| `202` | removes the entry |
| `400 invalid-envelope` or `too-old`, `413 too-large` | drops it, counts the loss, logs the code (the event itself can never succeed) |
| `401` (any) | keeps it, pauses all sending and shows a token problem in Settings: the events token is unknown, expired or revoked; sending resumes only with a new token, which means pairing again |
| `400 bad-signature` or `source-mismatch`, `403`, `415` | keeps it, pauses sending, shows the problem in Settings, and reads the status every minute; it resumes once the status shows `approved` and its current `keyId` is a key Rigging holds, re-signs the queued events with that key (a new header only) and signs new ones with it (these mean Rigging and HomePort disagree about the source or key, not that the event is bad) |
| `409 time-ahead` | keeps it but sets that entry aside (the others keep going) and shows the clock-health warning. All set-aside entries share one retry budget: one probe every 5 minutes, the set-aside entry with the earliest `time`, so at most 12 requests an hour however many wait, and ready events keep the rest of the per-source limit. When a probe comes back `202`, the set-aside entries go back to the normal queue in `time` order, earliest first; the first one that gets `time-ahead` again stops the release and becomes the next probe |
| `429` / `503` (with `Retry-After`) | keeps it and retries later |
| no answer, `500`, `502`, `504` | keeps it and retries the same bytes with backoff |
| anything else | keeps it, retries with backoff, logs the status |

A lost answer after HomePort committed is a retry that comes back `duplicate`, even for a source at its record cap.

**Clock limits.** A queued event keeps the `time` it was signed with: fixing Rigging's clock doesn't change it, so it
doesn't promise delivery. An event stamped ahead (Rigging's clock was fast) gets `time-ahead` until HomePort's clock
reaches its `time` minus 5 minutes, and ages out of the outbox (7 days by `enqueuedAt`) if that's further away. An
event stamped more than 7 days behind (Rigging's clock was slow), or one that waits until it falls out of the window,
gets `too-old` and is dropped as a loss. A fixed clock lets new events through at once. While any of this happens,
Rigging's clock-health warning shows how far its clock is from HomePort's (from the `Date` header of HomePort's
answers, for display only), how many events are waiting on `time-ahead`, and how many were lost as `too-old`; lost
events are also delivered directly (fallback, below).

**Heartbeat.** Every 15 minutes Rigging sends `io.logbook.source.heartbeat.v1`, signed like any event but sent directly,
never through the outbox and never counted as a loss; while sending is paused, the status reads take its place. When a
heartbeat gets no answer, Rigging sends a fresh one (a new `id` and `time`) every minute until one is answered.
Heartbeats have their own small rate-limit bucket at HomePort, so draining a backlog never starves them. HomePort
refuses a heartbeat whose `time` is more than 5 minutes from its receipt (`too-old` or `time-ahead`; Rigging shows the
clock-health warning for either) and keeps it out of the Logbook. Heartbeats don't use acceptance records or their cap,
so `store-full` never blocks them: HomePort keeps each accepted heartbeat's id, per source and durably (it survives a
restart), until the clock its window check uses passes that heartbeat's `time` plus 5 minutes, so for its whole window
(a few dozen per source at most, given their bucket), and answers a repeat `duplicate`. It moves the source's "last
heard" only for a **newly** accepted heartbeat (not a duplicate, and not other events), to the later of its current
value and the receipt time. HomePort warns when a paired source has been silent for an hour (configurable).

**Fallback** (a Suite-wide rule). Rigging also delivers events itself ("directly"). Until Rigging has email or webhook
delivery, "directly" means its alert banner plus its audit log.

- **Per event:** any event (heartbeats aside) without a `202` (`accepted` or `duplicate`) within 10 minutes of its
  `enqueuedAt`, or lost for any reason (dropped, evicted, aged out, refused), is delivered directly, labelled
  "Logbook didn't confirm", whatever the heartbeats say. A later `202` doesn't recall it, and the event still goes to
  HomePort while it's retained.
- **Direct + Logbook:** the types marked so in section 5 (the integration's own trust, and Tier-0 changes) are always
  delivered directly when they happen and also queued for the Logbook, whatever HomePort answers. The per-event rule
  adds no second direct copy for them.
- **"HomePort unreachable"** is a separate status, not a delivery: shown once HomePort has given **no answer**
  (connection failure, timeout, `500`, `502`, `504`) to every request for 10 minutes, counted from the first such
  failure after the last answer; cleared by the next answer of any kind. `429`, `503` and refusals are answers, so they
  never show it.

## 5. First event types

Every `data` has `link`: a path on Rigging that follows the link rule in section 6 and, like `subject`, is built only
from Rigging's own ids (host, container, plan, wiring record), never from its internal app ids or any name. Limits:
Rigging's own names (`hostName`, `by`, `knownUser`, `admin`, `provider`) are 1-64 printable characters; text from
containers (the `{"untrusted": ...}` values below) is 1-128 characters under its own rule; ids lowercase hex (host 20,
container 64 as in the inventory, plan 32); counts as in section 1. Subject formats, by their short names in the table:
host `host/<hostId>`, container `host/<hostId>/container/<containerId>`, plan `plan/<planId>`, and `rigging` for Rigging
itself.

Types marked **direct + Logbook** are always delivered directly too (section 4, fallback): (A) changes to the
integration's own trust, and (B) Tier-0 changes. Rows for features Rigging doesn't have yet are proposals; each shape
is settled when its feature lands, and a later change gets a new `v`.

| Type | Severity | Subject | `data` (all required unless marked) |
| --- | --- | --- | --- |
| `io.rigging.exposure.changed.v1` | `alert` if any change is, else `warning` | container | `hostId`, `hostName`, `container: {id, name?: untrusted, image?: untrusted}`, `changes`: 1-16 of `{kind, detail}` |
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
| `io.logbook.events.dropped.v1` (shared; HomePort's doc sets the shape) | `warning` | `rigging` | `dropped: {info, warning, alert}`, `since` (time) |
| `io.logbook.source.heartbeat.v1` (shared; HomePort's doc sets the shape) | `info` | `rigging` | `queued` (outbox entries waiting) |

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

## 6. What HomePort shows and does (its decisions, from its review)

**Generic.** Moving to HomePort `docs/logbook-events.md` (PR pending); that doc wins on conflict.

- **Severities:** `alert` becomes a HomePort Security alert, emailed, behind a switch per sender kind named after the
  app ("Alerts from Rigging" here, on by default); `warning` goes to the Logbook with a badge; `info` to the Logbook
  only. Email is deduplicated per `source`, `type` and `subject` per hour (later ones are
  counted), so one source can never silence another's alerts.
- **Limits per source:** 60 events a minute, 600 an hour, 10 alert emails an hour, and 100,000 acceptance records.
- **Unknown types** (a new type, or a newer version of a known one) pass every envelope and strict JSON check but
  skip the per-type `data` check (section 1), so they're never refused for their members: they're stored and shown
  generically, `data` as escaped text, capped for display. A `data.link` on one is used only if it passes the rule
  below. A known `type` whose `data` breaks its schema is refused (`invalid-envelope`).
- **Links:** every known type's `data` has a required `link`, built only from the sender's own ids. HomePort links only
  to the registration's `sourceUrl` plus `data.link`, and only when `data.link` starts with a single `/`, has no `\`, no
  `//`, no scheme, no control characters, and is at most 256 characters. A value that fails shows the entry without a
  link; the event isn't refused for it. Links open in a new window with `rel="noopener noreferrer"`. Rigging only ever
  sends paths that pass; both sides test the rule.
- Nothing in an event triggers an action in HomePort.

## 7. Threat model

**Generic,** except the points about Rigging's own content (untrusted text, privacy). Moving to HomePort
`docs/logbook-events.md` (PR pending); that doc wins on conflict.

- **Rigging compromised** (or its token and current key stolen): it can make up events, raise false alarms, flood the
  Logbook, rotate the key, or go quiet. It can't act through this path; events only produce records and
  notifications. The limits in section 6 bound the noise, and revoking the source cuts it off at once.
- **Token alone or key alone**: no accepted events and no rotation; both are needed. **Another source's credentials**
  can't speak for this source: keys are looked up through the token's registration, and the body's `source` must
  match it.
- **On the private Docker network**, intake is plain HTTP, so anything that can watch that network can read events
  (they hold no secrets) and the token, and can drop requests or answer them itself. With a captured token it is
  then down to "key alone" (no forged events), but fake answers can make Rigging drop events (a fake `202`),
  stall it (a fake `401`) or stay out of fallback; fake rotation or status answers can stall it but never cost it
  a key, since Rigging keeps every key of the registration (section 3).
  HomePort's hour-of-silence warning is the backstop. Where the network isn't private to the two containers, put TLS
  on intake. Signed receipts from HomePort are an open question.
- **Replay**: the signature covers the exact bytes, the window bounds age, acceptance records (and recent heartbeat ids)
  catch repeats, and only a fresh, new heartbeat moves "last heard". A draining key works for 15 minutes and only for
  older events.
- **Untrusted content**: HomePort treats all of `data` as untrusted, uses only the parsed object, renders text as text
  in the UI and email, and links only by the rule in section 6.
- **Privacy**: sign-in bursts carry a client address and, only for real admins, the name.

## 8. Test plan

- **Shared vectors** (HomePort's `docs/vectors/events-v1.json`): HomePort's intake runs every case; Rigging's CI
  checks its copy is current and runs every case too: the valid ones through its signer (same bytes, header and
  signature) and its strict parser, and every negative case through its strict parser. Rigging's own types are in
  that file, or added in a follow-up PR to HomePort if they aren't. Cases include a source whose kind isn't its
  token's owner and a `type` in another kind's namespace.
- **Rigging:**
  - the outbox survives restarts and a HomePort outage; admission and eviction follow section 4 exactly, including a
    full queue of alerts; loss counters survive a restart; one coalesced loss report; the age limit uses `enqueuedAt`;
  - retries send byte-identical bodies; a rotation changes only the header of queued events; a crash mid-rotation
    keeps the new key; a lost `200` retried after the 15-minute drain gets the stored `200`; a refusal is settled by
    the status read, and "old key current" only after `expires` plus 5 minutes; no answer ever deletes a key, and
    a forged status (old key current, nothing draining) through a later rotation still leaves every key in place; a
    rotation isn't started while a key drains, and `rotation-in-progress` leads to a fresh request only after
    `expires` plus 5 minutes;
  - re-pairing after a revocation uses a fresh key, and the queued events are re-signed and delivered;
  - each answer in the table leads to its action; any `401` pauses and shows a token problem; `bad-signature`,
    `source-mismatch`, `403` and `415` pause and keep everything (nothing is dropped) until a status read shows
    `approved` with a current key Rigging holds; a forged status, then `bad-signature`, then an honest status names
    the new key: Rigging resumes with it; no answer, a timeout, `500`, `502`, `503` and `504` keep the event;
  - a `time-ahead` entry waits on its own without holding up the others; a backlog of 500 set-aside entries sends one
    probe every 5 minutes (earliest `time` first) while ready events keep flowing with no `429`, and once a probe is
    accepted the entries drain through the normal queue in `time` order until one gets `time-ahead` again; after a clock
    fix, queued events keep their signed `time` (they wait, age out or become `too-old` losses), and the clock warning
    shows the offset and the waiting and lost counts;
  - a new pairing waits on `source-pending`, reads the status every minute and resumes once approved;
  - HomePort commits but the answer is lost: the retry comes back `duplicate` and HomePort holds one record;
  - heartbeats every 15 minutes and every minute after a failure; on a quiet, healthy system "HomePort unreachable"
    never shows, and one failed heartbeat doesn't show it; it shows 10 minutes after the first unanswered request and
    goes on the next answer; `429` and `503` never show it; a heartbeat answered `too-old` shows the clock warning;
  - any event without a `202` for 10 minutes, or dropped, evicted, aged out or refused, is delivered directly as
    "Logbook didn't confirm", and a later `202` doesn't recall it; each **direct + Logbook** type is delivered
    directly at once and also reaches HomePort, with no second direct copy;
  - every `data.link` Rigging sends passes the link rule;
  - the untrusted check drops credential-shaped names and image references (`postgres://user:pass@db`, a GitHub
    token, an AWS key id), a credential-shaped mount destination (`/run/AKIAIOSFODNN7EXAMPLE`) and a standalone
    container named `postgres://user:pass@db` reaching `plan.failed` as its `app` (the event and its email keep
    `app.id` and carry no name, and `data.link` doesn't contain it either), keeping the ids and the exposure
    `kind`; env values never appear; the exposure diff per `kind`; typed user names never appear.
- **HomePort:**
  - every vector gives its expected status and `code`, in the order of section 1; verification runs on the raw bytes
    before parsing; the raw body and signature are stored;
  - the same `id` twice is one record; a resend just before `time + 7 days` is `duplicate`, one after is `too-old`;
  - acceptance and notification work commit together; a source at its cap answers `store-full` for new events,
    `duplicate` for recorded ones, and evicts nothing; a wrong `Content-Type` or any `Content-Encoding` is `415`;
  - the per-token limit (about 300 a minute) answers `429` before any verification, the 16 KB cap comes before
    everything, the per-source buckets count only verified, parsed requests, and a backlog at the limit
    leaves heartbeats their own bucket;
  - registration: an exact repeat is idempotent (with the current state) before `key-reused` applies;
    `already-registered`, `source-taken`, `key-reused` for any key the source ever had; the status read, also with
    the still-valid token of a revoked source; approval only from the top-level Admin page, never with a token;
    revoking the source stops intake with `source-revoked` while its token is valid, revoking the token or letting it
    expire gives `401` for every request and ends the registration, so the same `source` pairs again with a new
    token (no `source-taken`), and old keys never verify again;
  - rotation: each step of its table in order, a byte-identical retry after `expires` and after the drain gets the
    stored `200`, the 15-minute drain, and a sender clock 4 minutes fast with an event in flight across a rotation
    still verifies;
  - heartbeats stay out of the Logbook; only a fresh, new one moves "last heard" (a duplicate doesn't, including a
    replay at the very end of its window and one after a HomePort restart); a source at its record cap still gets
    heartbeats accepted (never `store-full`), so no false silence warning; an hour of silence raises the warning;
  - an unknown type, and a newer version of a known one with extra members, are accepted and shown generically; one
    with a repeated name, an escaped name or a fraction inside `data` is refused;
  - the link rule (each failing shape shows no link and the event is kept); the email throttle and escaping, and
    two sources' sign-in alerts with the same `type` and `subject` in one hour both send an email.
- **End to end:** pair Rigging with a HomePort in Docker, compare the words, mount the Docker socket into a test
  container, and see one `alert` arrive and one email (to a test mailbox); stop HomePort and see the fallback.

## 9. Open questions

1. Signed receipts: should HomePort sign its `202`s (for example a MAC under a secret set at pairing over `id`,
   status and the body hash), so a forged answer can't make Rigging drop events?
2. Batches (`application/cloudevents-batch+json`) later, if volume ever needs them?
3. Should each agent sign its own events later (end to end from the host), with Rigging forwarding?
4. Severity overrides per `type` in HomePort; Logbook retention; whether exports strip client addresses.
5. When Rigging has delivered an event directly, should HomePort's later copy be marked as already seen?
