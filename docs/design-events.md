# Rigging to HomePort: signed events (proposal)

Status: proposal for the HomePort chat. HomePort owns monitoring, alerts, the Logbook and delivery (email); Rigging
is one source. Everything about what HomePort shows or does is a suggestion; HomePort decides.

## 1. Envelope

One event is a CloudEvents 1.0 JSON object (structured mode, `application/cloudevents+json`):

```json
{
  "specversion": "1.0",
  "id": "8f3c2a1e5b7d4c09a6e1f2b3c4d5e6f7",
  "source": "rigging://3f9e2c7a41b84d0c9e5f1a2b3c4d5e6f",
  "type": "io.rigging.exposure.changed.v1",
  "subject": "host/9a1c3e5f7b2d4a6c8e0f/container/4f2a9c1b7e3d",
  "time": "2026-12-22T14:30:05.123Z",
  "datacontenttype": "application/json",
  "severity": "alert",
  "riggingkey": "k7Vq2xN4pL8sR1tY6wZ0aA",
  "riggingsig": "<86 characters of base64url>",
  "data": { "...": "see section 4" }
}
```

- `id`: 128 random bits, hex. Unique per event, kept across retries so HomePort can dedupe.
- `source`: `rigging://<install-id>`. The install id is 128 random bits Rigging makes on first start and keeps in its
  settings; it never changes, even if Rigging's URL does.
- `type`: `io.rigging.<area>.<what>.v<n>`. A new `data` shape gets a new version; HomePort can keep reading old ones.
- `subject`: built only from Rigging's own ids (host id, container id), never from container names or labels.
- `time`: when it happened, RFC 3339 UTC with milliseconds, by Rigging's clock.
- `severity` (extension): `info`, `warning` or `alert`, Rigging's suggestion.
- `riggingkey` (extension): the key id, the first 128 bits of SHA-256 over the public key's SubjectPublicKeyInfo,
  base64url.
- `riggingsig` (extension): the detached signature, ECDSA P-256 with SHA-256, IEEE P1363 (64 bytes), base64url.

**What's signed.** The same construction as the agent channel (`ChannelMessages.CanonicalBytes`), with its own domain
tag so a channel message can never verify as an event or the other way round:

1. the bytes `rigging/event/v1\n`;
2. then, each as a 32-bit big-endian length followed by its UTF-8 bytes (length -1 for an absent attribute):
   `specversion`, `id`, `source`, `type`, `subject`, `time`, `datacontenttype`, `severity`, `riggingkey`;
3. then `data` as compact JSON, re-written from the parsed value by System.Text.Json's `Utf8JsonWriter` with default
   options (no whitespace, members in the order received, numbers as sent, strings re-escaped by its default
   encoder), length-prefixed the same way. A `data` that can't be re-written (a lone surrogate) fails verification.

Attributes are compared as the exact strings sent (`time` isn't re-parsed for signing). Unknown extension attributes
are refused rather than ignored, so nothing unsigned rides along. Rigging puts the code in `Rigging.Contracts`
(`EventMessages`, next to `ChannelMessages`) and publishes test vectors (a fixed key, events, their canonical bytes
in hex and valid signatures) that HomePort's tests use, so both sides agree byte for byte.

## 2. Pairing Rigging with HomePort

Rigging already holds a read-only HomePort token (`gate:read`, `read`). Events use a **second token**, so reading
and writing stay separate and each can be revoked alone:

1. In HomePort, the admin creates a token with the single scope `logbook:write` (suggested name) and pastes it into
   Rigging's HomePort settings, under "Send events to HomePort". Rigging stores it encrypted, like the read token.
2. Rigging makes its event key (`<data>/keys/events.key`, PKCS#8, owner-only; separate from the channel key so either
   can be rotated alone) and registers it: `POST /api/admin/v1/logbook/sources` with the token, sending `source`,
   a display name and the public key (SPKI, base64).
3. HomePort records the source as **pending** and both UIs show the same six words: SHA-256 over HomePort's own
   install id, the `source` and the public key, length-prefixed, one word per byte from the word list the agent
   pairing uses (Rigging publishes the list with a hash). The admin compares them and approves in HomePort.
4. From then on HomePort accepts events from that source only with that token **and** a signature by that pinned key.
   Events sent while pending are refused with 403 and stay in Rigging's outbox.

**Rotation.** Rigging makes a new key and sends `POST .../logbook/sources/{source}/keys` signed by the current key.
HomePort accepts both keys for an overlap (suggested 24 hours), then retires the old one, and logs the rotation as a
`warning` in its own Logbook. A rotation can't be used to hide a stolen key: revocation below needs no old key.

**Revocation.** In HomePort: revoke the token (no more submissions) or the source's key (no more valid signatures);
either is enough. Re-enabling needs the ceremony again. In Rigging: "Disconnect" deletes the event key and token and
empties the outbox.

## 3. Delivery

- `POST /api/admin/v1/logbook/events` (HomePort picks the final path), one event per request, `Authorization: Bearer
  hp_...`, `Content-Type: application/cloudevents+json`, body at most 16 KB.
- HomePort answers `202` for a new event **and** for an `id` it has already stored (idempotent), so Rigging can retry
  freely. `400` (malformed or bad signature) and `413`: Rigging logs it and drops that event. `401`/`403`: Rigging
  pauses sending and shows the problem in its HomePort settings. `429` (with `Retry-After`) and `5xx`: retry later.
- **At least once.** Events go into a local outbox (a SQLite table) in the same transaction as the change that caused
  them, and leave it only after a `202`, a `400` or a `413`.
- **Retries:** exponential backoff from 2 s to 5 minutes with jitter, honouring `Retry-After`.
- **Bounded:** at most 2,000 events and 7 days. When full, the oldest `info` events go first, then `warning`; an
  `alert` is only dropped by age. Rigging then sends one `io.rigging.events.dropped.v1` (`warning`) with the counts.
- **No ordering.** Several sends may be in flight and retries reorder things; HomePort sorts by `time`.

**HomePort's checks** (suggested): the signature verifies with a key pinned for `source`; `time` is within the last
7 days and no more than 5 minutes ahead (the outbox can hold events that long while HomePort is down); `id` isn't in
the seen-id cache for that source, kept at least as long as the time window (bounded: 7 days at the rate limit
below). An old event outside the window is refused with `400` and dropped by Rigging.

## 4. First event types

`data` always has `rigging` (Rigging's link to the item, a path under its own public URL) plus the fields below.
Names Rigging controls (host names the admin chose, admin user names) are plain strings. Text from containers
(names, image references) only ever appears as `{"untrusted": "..."}`: at most 128 characters, already through
Rigging's label checks (printable, no separators or lone surrogates). There are no secret values, environment
variables, commands or label values beyond the allow-listed ones, as in the inventory (design §6.1).

| Type | Severity | When | `data` |
| --- | --- | --- | --- |
| `io.rigging.exposure.changed.v1` | `alert` or `warning` (per change) | A container's exposure got worse between two inventories | `hostId`, `hostName`, `container: {id, name: untrusted}`, `changes: [{kind, detail}]` |
| `io.rigging.agent.connected.v1` | `info` | An agent connected after being offline | `hostId`, `hostName`, `agentVersion` |
| `io.rigging.agent.offline.v1` | `warning` | An agent has been gone 10 minutes | `hostId`, `hostName`, `lastSeen` |
| `io.rigging.host.paired.v1` | `warning` | A host was paired or re-paired (its key replaced) | `hostId`, `hostName`, `rePaired`, `fingerprint` |
| `io.rigging.host.removed.v1` | `warning` | A host was removed | `hostId`, `hostName`, `by` |
| `io.rigging.signin.failures.v1` | `warning`, `alert` from 20 | 5 or more failed sign-ins or token uses from one client in 10 minutes (one event per burst) | `kind` (`password`, `totp`, `token`), `count`, `windowMinutes`, `client` (IPv4 or IPv6 /64), `knownUser` (only when it matches an admin) |
| `io.rigging.plan.proposed.v1`, `.approved.v1`, `.applied.v1`, `.failed.v1` (v1) | `info`; `applied` `warning`; `failed` `alert` | A plan's lifecycle | `planId`, `app`, `riskClass`, `by`, `steps` (count) |
| `io.rigging.events.dropped.v1` | `warning` | The outbox overflowed | `dropped: {info, warning, alert}`, `since` |

Exposure `kind`s and severities: `docker-socket-mounted` (alert), `root-mounted-rw` (a bind of `/` that isn't read-only,
alert), `privileged` (alert), `host-network` or `host-pid` (alert), `port-published-all-interfaces` (warning: a port
bound to `0.0.0.0` or `::`; `detail` gives `hostPort`, `containerPort`, `protocol`), `new-capabilities` (warning;
`detail` lists them). The first inventory of a host is the baseline and raises nothing; exposure that gets better
raises nothing in v1.

A sign-in burst never includes the user name that was typed (people type passwords there); `knownUser` is set only
when it equals an existing admin's name.

## 5. What HomePort might show and do (its call)

- The Logbook lists every accepted event, filterable by source, severity and type, showing `data` as text with a link
  to `data.rigging` only when it's under the source's registered Rigging URL.
- `alert`: a Security alert, emailed, at most one email per `type` and `subject` an hour (later ones are counted).
- `warning`: in the Logbook with a badge; maybe a daily digest.
- `info`: the Logbook only.
- An unknown `type` from a pinned source is stored and shown generically, so Rigging can add types first.
- Nothing in an event triggers an action in HomePort.

## 6. Threat model

- **Rigging compromised** (or its event key and token stolen): it can make up events, raise false alarms, flood
  the Logbook, or go quiet. It can't act through this path: events only produce records and notifications. HomePort
  limits the damage with a per-source rate limit (suggested 60 events a minute, 600 an hour, at most 10 alert emails
  an hour) and by never acting on events.
- **Token without the key**, or **key without the token**: neither can submit an event that's accepted.
- **Network or proxy in between**: TLS, plus the signature, so a proxy that ends TLS can read events (they hold no
  secrets) but can't change them. Replays are caught by the seen-id cache and the time window.
- **Untrusted content**: HomePort treats all of `data` as untrusted. It renders text as text (never HTML or
  Markdown), checks sizes and the schema for known types, and builds links only from the registered Rigging URL.
  `{"untrusted": ...}` fields came from containers and say so on screen.
- **Going quiet** can't be told apart from "nothing happened". An hourly heartbeat would help (open question).
- **Privacy**: sign-in bursts carry a client address (IPv4, or an IPv6 /64) and, only for real admins, the name.

## 7. Test plan

- **Shared vectors** (both repos): canonical bytes and signatures for fixed events; every attribute and `data`
  tampered fails; an unknown extension attribute is refused; a channel message never verifies as an event.
- **Rigging:**
  - the outbox survives a restart and a HomePort outage, then delivers once HomePort is back;
  - backoff honours `Retry-After`;
  - the bound drops `info` before `warning` before `alert` and sends `events.dropped`;
  - `401`/`403` pause sending;
  - a redaction canary: container names, labels and env values seeded with markers never appear outside
    `{"untrusted"}` and env values never at all;
  - the exposure diff per `kind`, with the baseline raising nothing;
  - the sign-in burst threshold and that typed user names never appear.
- **HomePort:**
  - the same `id` twice is stored once;
  - `time` outside the window is refused;
  - a valid token with a bad signature is refused, and a good signature with another source's token too;
  - a pending source is refused;
  - rotation overlap and retirement;
  - revocation of the token or the key each stops intake;
  - the rate limit and the email throttle.
- **End to end:** pair Rigging with a HomePort in Docker, compare the words, mount the Docker socket into a test
  container, and see one `alert` arrive and one email (to a test mailbox).

## 8. Open questions

1. The final path, and whether HomePort wants batches (`application/cloudevents-batch+json`) from the start.
2. Scope name and token model: a dedicated `logbook:write` token per source, as proposed, or a scope on one token?
3. Key registration: Rigging calls HomePort with the token (proposed), or the admin pastes Rigging's public key into
   HomePort?
4. The fingerprint word list: one copy shared through a small published file with a hash, or a package?
5. Time window and seen-id retention: 7 days both, matching the outbox?
6. Heartbeat: should Rigging send `io.rigging.heartbeat.v1` hourly so HomePort can warn when a source goes quiet?
7. Should a later version let each agent sign its own events (end to end from the host), with Rigging forwarding?
8. Severity overrides: does HomePort let the admin remap a `type` to another severity?
9. Retention of events in the Logbook, and whether exports should strip client addresses.
