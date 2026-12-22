# Rigging to HomePort: signed events (proposal)

Status: proposal for the HomePort chat. HomePort owns monitoring, alerts, the Logbook and delivery (email); Rigging
is one source. Everything about what HomePort stores, shows or sends is a suggestion; HomePort decides.

## 1. Envelope

One event is a CloudEvents 1.0 JSON object (structured mode, `application/cloudevents+json`, at most 16 KB):

```json
{ "specversion": "1.0", "id": "8f3c2a1e5b7d4c09a6e1f2b3c4d5e6f7",
  "source": "rigging://3f9e2c7a41b84d0c9e5f1a2b3c4d5e6f",
  "type": "io.rigging.exposure.changed.v1", "subject": "host/9a1c3e5f7b2d4a6c8e0f/container/<64 lowercase hex>",
  "time": "2026-12-22T14:30:05.123Z", "datacontenttype": "application/json", "severity": "alert",
  "riggingkey": "k7Vq2xN4pL8sR1tY6wZ0aA", "riggingsig": "<86 base64url characters>",
  "data": { "hostId": "9a1c3e5f7b2d4a6c8e0f", "...": "see section 5" } }
```

| Attribute | Exact form |
| --- | --- |
| `specversion` | `"1.0"` |
| `id` | 32 lowercase hex (128 random bits); the same on every retry |
| `source` | `rigging://` and Rigging's install id (32 lowercase hex, made on first start, never changes) |
| `type` | `io.rigging.<area>.<what>.v<n>`, lowercase, `[a-z-]` words; a new `data` shape gets a new `v` |
| `subject` | optional; one of the formats in section 5, built only from Rigging's own ids |
| `time` | when it happened, `yyyy-MM-ddTHH:mm:ss.fffZ` (UTC, milliseconds), by Rigging's clock |
| `datacontenttype` | `"application/json"` |
| `severity` | `"info"`, `"warning"` or `"alert"` (Rigging's suggestion) |
| `riggingkey` | key id: first 128 bits of SHA-256 over the key's SubjectPublicKeyInfo, base64url (22 characters) |
| `riggingsig` | ECDSA P-256 / SHA-256, IEEE P1363 (64 bytes), base64url (86 characters) |
| `data` | a JSON object, per type (section 5) |

**Canonical form** (what's signed), built like the agent channel's (`ChannelMessages.CanonicalBytes`) with its own
domain tag, so a channel message never verifies as an event:

1. the bytes `rigging/event/v1\n`;
2. `specversion`, `id`, `source`, `type`, `subject`, `time`, `datacontenttype`, `severity`, `riggingkey`, each as a
   32-bit big-endian length and its UTF-8 bytes (-1 for an absent `subject`), compared as the exact strings sent;
3. `data` re-written compactly from its parsed value by System.Text.Json's `Utf8JsonWriter` with default options
   (members in the order received, numbers as sent, strings re-escaped by the default encoder), length-prefixed.

**Strict parsing.** Rigging publishes, in `Rigging.Contracts`, `EventMessages.TryParse` with the canonicalisation,
and HomePort uses it (or a port held to the same vectors). It refuses: a name repeated anywhere, at the top level or
inside `data` (the channel parser's duplicate check, applied at every depth); any attribute not in the table; a
missing required one; a value of the wrong JSON type or not in its exact form; a `data` that can't be re-written (a
lone surrogate). Everything downstream (storage, display, email) uses the parsed, validated object, never the raw
JSON. Test vectors: valid events with their canonical bytes in hex and signatures, and negative ones (each of the
refusals above, a channel message, a tampered attribute, an uppercase `id`, a `time` with an offset).

## 2. Pairing Rigging with HomePort

Rigging keeps its read-only HomePort token for reading. Events use a second token, so each can be revoked alone.

1. The admin creates a HomePort token with the single scope `logbook:write` (name to be agreed) and pastes it into
   Rigging (Settings, HomePort, "Send events"). Rigging stores it encrypted, like the read token.
2. Rigging makes its event key (`<data>/keys/events.key`, PKCS#8, owner-only, separate from the channel key) and sends
   a `SourceRegistration`. HomePort answers with its own install id, so Rigging learns it here:

```text
POST /api/admin/v1/logbook/sources        (Bearer logbook:write token)
SourceRegistration { source, name (1-64 printable), publicKey (SPKI base64), riggingUrl (https origin, no path) }
201 SourceRegistered { source, state: "pending", homeportId (32 lowercase hex), keyId, generation: 0 }
```

3. Both sides show six words: SHA-256 over `homeportId`, `source`, `riggingUrl` and the public key, length-prefixed,
   one word per byte from the agent-pairing word list (published with its hash). The admin compares them in Rigging
   and in HomePort, and approves in HomePort.
4. The approved `riggingUrl` belongs to the registration: no request made with a write token can change it. A new URL
   means a new registration and a new ceremony. HomePort builds links only as `riggingUrl` plus a `data.rigging` path.
5. HomePort then accepts events for that source only with **its** token and a signature by a key HomePort holds for
   it. While pending, intake answers `source-pending` and the events stay in Rigging's outbox.

## 3. Rotation and revocation

A source has one **current** key, plus at most one **draining** key that only verifies older events.

```text
POST /api/admin/v1/logbook/sources/{source}/rotations      (Bearer: the source's token)
RotationRequest { homeportId, source, oldKeyId, newPublicKey (SPKI base64), generation, expires, signature }
200 RotationAccepted { keyId, generation, oldKeyRetiresAt }
```

- `signature` is by the current key over its own domain: `rigging/event-key-rotation/v1\n`, then `homeportId`,
  `source`, `oldKeyId`, the new SPKI bytes, `generation` (64-bit big-endian) and `expires` (UTC, as sent), each
  length-prefixed as in section 1. It needs both the token and the current key.
- HomePort accepts only when `oldKeyId` is the current key (a draining key can't rotate), `generation` is the current
  generation plus 1, and `expires` is no more than 10 minutes ahead and hasn't passed.
- One rotation at a time: while a key is still draining, a new rotation gets `409 rotation-in-progress` with
  `Retry-After` set to `oldKeyRetiresAt`, and Rigging tries again then. (Revocation needs no rotation; see below.)
- The new key becomes current and the old key drains until `oldKeyRetiresAt`, fixed at first acceptance as acceptance
  time plus 24 hours. While draining it verifies only events whose `time` is at most the acceptance time plus the
  5 minutes of future skew intake allows, so an event signed just before the rotation by a sender whose clock runs
  fast still verifies.
- A retry with the same `generation` and key gets the same answer and never moves `oldKeyRetiresAt`; the same
  `generation` with another key gets `409 rotation-conflict`.
- Rigging also stops starting sends while its rotation request is out, and re-signs its queued events with the new
  key once the rotation is accepted (same `id` and `time`), so the drain only covers requests already in flight.
  HomePort logs each rotation as a `warning` of its own.
- **Revocation** in HomePort: revoking the source disables all its keys (current and draining) and its token at once,
  with no drain. Revoking only the token stops intake too. Re-enabling needs a new registration and ceremony.
  In Rigging, "Disconnect" deletes the key, the token and the outbox.

## 4. Delivery

**Rigging's outbox.** Events go into a SQLite outbox in the same transaction as the change that caused them. Each
entry keeps its signed event and a local `enqueuedAt`; the queue's age limit uses `enqueuedAt`, never the event's
`time`. One sender drains it with backoff from 2 s to 5 minutes (jitter, `Retry-After` honoured).

- Capacity: 2,000 entries; age limit: 7 days by `enqueuedAt`, removed oldest first.
- Admission when full: remove the oldest entry of the lowest severity present that is no higher than the new event's
  (`info` before `warning` before `alert`), then add the new one. If every entry is more severe than the new event,
  the new event is dropped. So with 2,000 alerts queued, a new alert replaces the oldest alert and a new warning is
  dropped.
- Every loss (evicted, aged out, dropped on admission, refused for good by HomePort) adds to durable counters per
  severity, kept in a settings row outside the outbox. When the outbox has room and no loss report is queued, Rigging
  queues one `io.rigging.events.dropped.v1` with the counts so far and resets them in the same transaction; if that
  report is itself lost, its counts go back into the counters. Reports are coalesced, never one per loss.
- Delivery is **at least once, for retained events only**, with no ordering; HomePort sorts by `time`.

**HomePort's intake** (suggested): `POST /api/admin/v1/logbook/events`, one event, the source's Bearer token.

1. Parse strictly (section 1), find the source by `source` and check the token belongs to it, then the signature with
   the current key (or the draining key, for events from before the rotation).
2. Time window, inclusive at both ends: `received - 7 days <= time <= received + 5 minutes`.
3. In one transaction: insert the acceptance record `(source, id)` under a unique index, the Logbook entry and any
   notification work. Only then answer `202`. A unique conflict means a duplicate: `202` with nothing new.
4. Acceptance records live until at least `time + 7 days` (the same bound as the window, so an event can be refused
   by age only once its record may go). Records still in that period are never removed for space: if the store for
   a source is full, intake answers `503 store-full` and accepts nothing new for it until records expire.

| Answer | Body `error` | Rigging does |
| --- | --- | --- |
| `202` | `{"status": "accepted" or "duplicate"}` | removes the entry |
| `400` | `invalid-envelope`, `bad-signature`, `too-old` | drops it, counts the loss, logs the code |
| `409` | `time-ahead` (more than 5 minutes ahead) | keeps it, pauses sending for a minute, shows a clock-health warning |
| `401` / `403` | `token-revoked`, `source-revoked`, `source-pending` | keeps it, pauses all sending, shows the problem in Settings |
| `413` | `too-large` | drops it, counts the loss |
| `429` / `503` | `rate-limited`, `store-full` (with `Retry-After`) | keeps it and retries later |
| no answer, `500`, `502`, `504` | (connection failed, timed out, or a server error) | keeps it and retries with the same `id` and backoff |
| anything else | | keeps it, retries with backoff, logs the status |

`time-ahead` is the only refusal about the clock and is never permanent: once Rigging's clock is right, the event goes.
Only the three "drops it" rows remove an event without delivery; a lost answer after HomePort committed is a retry
that comes back `duplicate`.

## 5. First event types

Every `data` has `rigging` (a path on Rigging, `/...`, at most 256 characters). Limits: names 1-64 printable
characters; ids lowercase hex (host 20, container 64 as in the inventory, plan 32); counts non-negative integers.
Subject formats, by their short names in the table: host `host/<hostId>`, container
`host/<hostId>/container/<containerId>`, plan `plan/<planId>`, and `rigging` for Rigging itself.

| Type | Severity | Subject | `data` (all required unless marked) |
| --- | --- | --- | --- |
| `io.rigging.exposure.changed.v1` | `alert` if any change is, else `warning` | container | `hostId`, `hostName`, `container: {id, name?: untrusted, image?: untrusted}`, `changes`: 1-16 of `{kind, detail}` |
| `io.rigging.agent.connected.v1` | `info` | host | `hostId`, `hostName`, `agentVersion` (1-64 `[0-9A-Za-z.+_-]`) |
| `io.rigging.agent.offline.v1` | `warning` | host | `hostId`, `hostName`, `lastSeen` (time, same format) |
| `io.rigging.host.paired.v1` | `warning` | host | `hostId`, `hostName`, `rePaired` (bool), `fingerprint` (six lowercase words) |
| `io.rigging.host.removed.v1` | `warning` | host | `hostId`, `hostName`, `by` (admin name) |
| `io.rigging.signin.failures.v1` | `warning`; `alert` from 20 | `rigging` | `kind` (`password`, `totp`, `token`), `count` (5-10000), `windowMinutes` (10), `client` (IPv4 or `x:x:x:x::/64`), `knownUser?` |
| `io.rigging.plan.proposed.v1`, `io.rigging.plan.approved.v1`, `io.rigging.plan.applied.v1`, `io.rigging.plan.failed.v1` (Rigging v1) | `info`; `applied` `warning`; `failed` `alert` | plan | `planId`, `app` (name), `riskClass` (the plan's highest class from design.md §5.2: `read`, `wire`, `change` or `exception`), `by`, `steps` (1-100) |
| `io.rigging.events.dropped.v1` | `warning` | `rigging` | `dropped: {info, warning, alert}`, `since` (time) |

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

**Untrusted text.** Three fields come from containers: names, image references and mount destinations. Nothing in
Rigging filters them today (`ContainerInfo.Name`, `ImageInfo.Reference` and `MountInfo.Destination` skip
`LabelPolicy`). At the event boundary each goes through the same explicit check: 1-128 characters, printable (the
label rule: no controls, separators, private use or lone surrogates), no `://` with user info, and not
`LabelPolicy.LooksLikeCredential`. One that passes is sent as `{"untrusted": "..."}`; one that fails is left out (the
`kind` and ids stay). HomePort shows these as text only, marked as coming from a container, in the UI **and** in
email (plain text, or HTML-escaped in an HTML template).

## 6. What HomePort might show and do (its call)

- The Logbook lists accepted events by source, severity and type, `data` as text, with a link built from the
  registration's `riggingUrl` plus `data.rigging`.
- `alert`: a Security alert, emailed, at most one email per `type` and `subject` an hour (later ones are counted).
  `warning`: the Logbook with a badge, maybe a daily digest. `info`: the Logbook only.
- An unknown `type` with a valid envelope is stored and shown generically; a known `type` whose `data` breaks its
  schema is refused (`invalid-envelope`). Nothing in an event triggers an action in HomePort.

## 7. Threat model

- **Rigging compromised** (or its token and current key stolen): it can make up events, raise false alarms, flood the
  Logbook, rotate the key, or go quiet. It can't act through this path; events only produce records and
  notifications. HomePort limits it per source (suggested 60 events a minute, 600 an hour, 10 alert emails an hour),
  and revoking the source cuts it off at once, every key included.
- **Token alone or key alone**: no accepted events and no rotation; rotation needs both.
- **Network or a TLS-ending proxy**: can read events (no secrets in them) but not change, forge or usefully replay
  them (signature, time window, acceptance records).
- **Untrusted content**: HomePort treats all of `data` as untrusted, uses only the parsed object, renders text as text
  in the UI and email, and builds links only from the registered URL.
- **Silence** can't be told apart from "nothing happened" (see the heartbeat question). **Privacy**: sign-in bursts
  carry a client address and, only for real admins, the name.

## 8. Test plan

- **Shared vectors** (both repos): the valid and negative vectors of section 1; rotation signatures; the six words.
- **Rigging:**
  - the outbox survives restarts and a HomePort outage; admission and eviction follow section 4 exactly, including a
    full queue of alerts; loss counters survive a restart; one coalesced loss report; the age limit uses `enqueuedAt`;
  - each answer in the table leads to its action; `time-ahead` pauses and shows the clock warning; no answer, a
    timeout, `500`, `502`, `503` and `504` keep the event and retry it with the same `id`;
  - HomePort commits but the answer is lost (the test drops the connection after the commit): the retry comes back
    `duplicate` and HomePort holds one record;
  - queued events are re-signed after a rotation with the same `id` and `time`;
  - the untrusted check drops credential-shaped names and image references (`postgres://user:pass@db`, a GitHub
    token, an AWS key id) and a credential-shaped mount destination (`/run/AKIAIOSFODNN7EXAMPLE`), while the event
    keeps the container id and the exposure `kind`;
  - the redaction canary: env values never appear, and labels only the allow-listed ones;
  - the exposure diff per `kind`, with the baseline raising nothing; typed user names never appear.
- **HomePort:**
  - the same `id` twice is one record; a resend just before `time + 7 days` is answered `duplicate`, and one after
    is refused `too-old`;
  - acceptance and notification work commit together;
  - a full store answers `store-full` and evicts nothing;
  - another source's token, a pending source or a draining key with a new event are each refused;
  - rotation: wrong generation, expired request, draining key rotating, retry idempotent, `409 rotation-conflict`,
    and a second rotation while a key drains gets `409 rotation-in-progress` with `Retry-After`;
  - a sender whose clock runs 4 minutes fast signs an event just before a rotation that arrives after it: the
    draining key still verifies it; one stamped more than 5 minutes after the rotation doesn't;
  - revoking the source disables every key; the rate limit; the email throttle and escaping.
- **End to end:** pair Rigging with a HomePort in Docker, compare the words, mount the Docker socket into a test
  container, and see one `alert` arrive and one email (to a test mailbox).

## 9. Open questions

1. The final paths and scope name, and whether HomePort wants batches (`application/cloudevents-batch+json`) later.
2. Registration by API with the token (proposed), or the admin pastes Rigging's public key into HomePort?
3. The word list: one copy shared as a published file with a hash, or a package?
4. Window and record retention: 7 days both, matching the outbox?
5. A heartbeat (`io.rigging.heartbeat.v1` hourly) so HomePort can warn when a source goes quiet?
6. Later, should each agent sign its own events (end to end from the host), with Rigging forwarding?
7. Severity overrides per `type` in HomePort; Logbook retention; whether exports strip client addresses.
