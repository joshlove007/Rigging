# Rigging as a Logbook source

Status: Proposed. HomePort's Logbook takes signed events from every docked app (Rigging first, SHIP and others later).
HomePort owns that contract, C5 1.1:
[`docs/logbook-events.md`](https://github.com/joshlove007/HomePort/blob/main/docs/logbook-events.md) in the HomePort
repo (merged in HomePort #184 as 850ead7; 1.1 in #399 as ecebd39a), with the pairing word list at HomePort's `docs/vectors/pairing-words.txt` and
the test vectors at `docs/vectors/events-v1.json` (added with intake). HomePort also owns monitoring, alerts and
delivery (email); what it stores, shows or sends is its call.

**Built so far:** the sender, in `src/Rigging.Web/Logbook/` (the strict parser, event keys, the outbox, delivery with C5
§4's answers, heartbeats, loss reports, pairing and Disconnect), the "Send events to HomePort" card in Settings, Portals,
and the A and B events for what Rigging does today (section 4, "What raises each A and B event"). Nothing is sent until
an admin pairs. Still to come: key rotation, `delivered` with its hold-back and fallback, "Deliver routine alerts myself
as well", the routine events, and the types for features Rigging doesn't have yet (`group.changed`,
`firewall.unverified`). Until then no event carries `delivered`, so HomePort sends every `critical` one.

This doc is Rigging's side: its `io.rigging.*.v1` types and data shapes, the redaction of untrusted text, the outbox
(retries, eviction and losses), the per-event fallback and the direct + Logbook types, key storage and the settings
UI. Section 1 sums up the C5 rules Rigging relies on, with C5's section numbers, so this doc reads on its own. C5 is
the reference and wins on any conflict.

## 1. The contract in brief (C5)

**Event** (C5 §2.1). One CloudEvents 1.0 JSON object (structured mode) is the whole request body: UTF-8 without a
byte order mark, at most 16,384 bytes, `Content-Type: application/cloudevents+json` (optionally `; charset=utf-8`),
and no `Content-Encoding`. Rigging reaches the intake at `http://homeport:8080/api/admin/v1/logbook/...` on the same
private Docker network as the read API (section 5); anywhere else it must be HTTPS.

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

| Attribute (C5 §2.2) | What Rigging sends |
| --- | --- |
| `specversion` | `"1.0"` |
| `id` | 32 lowercase hex (128 random bits). **The `id` is the idempotency key:** Rigging keeps the same `id` on every retry, re-sign and `delivered` mark, and HomePort keeps at most one event per `(source, id)`. Dedupe is on `(source, id)` only, never on a hash of the body: when two bodies share an `id`, the first one accepted wins and a later one is `duplicate` |
| `source` | `rigging://` and Rigging's install id (32 lowercase hex, made on first start, never changes). HomePort takes the kind from the owner of the token, so a `rigging`-owned token can only speak for `rigging://` sources |
| `type` | `io.<kind or logbook>.<area>.<what>.v<n>`: the namespace is the token owner's kind (`rigging`) or `logbook`, and anything else is `invalid-envelope` at parsing, before the `source` comparison; `area` and `what` are each 1-32 letters `a-z`; `n` is an integer from 1 without a leading zero. Every type in section 4 fits |
| `subject` | optional; 1-256 characters from `a-z`, `0-9`, `/`, `.`, `_` and `-`, built only from Rigging's own ids (formats in section 4). The shared `io.logbook.*` types have none |
| `time` | when it happened, `yyyy-MM-ddTHH:mm:ss.fffZ` (UTC, exactly three digits of fraction, a real calendar time), by Rigging's clock |
| `datacontenttype` | `"application/json"` |
| `severity` | `"info"`, `"warning"` or `"alert"` (Rigging's suggestion; the shared types have fixed ones) |
| `delivered` | optional, exactly `"source"` (C5 §2.2, §9): Rigging has already notified its own people about this event itself. Section 3 says when Rigging sets it |
| `critical` | required on the A/B exceptions and only on them (C5 §2.2, §9): `"integration"` for A (the integration's own trust) and `"tier0"` for B (Tier-0 changes). Such events are always `alert`; `critical` with another severity, another value, or on a known type whose definition doesn't have it (or missing from one that does) is `invalid-envelope`. Section 4 gives each A/B type its value |
| `data` | a JSON object with exactly the members its type lists (section 4) |

**Strict form** (C5 §2.4). Receivers parse strictly, on the verified bytes: one JSON object with nothing but whitespace
after it; member names of 1-64 ASCII letters and digits, with no escapes, and no name twice in the same object (the same
name in different objects, such as the envelope's `id` and `data.container.id`, is fine); no unlisted or missing member;
no `null` anywhere (an optional member is left out); every value in its exact form; every number an integer written with
no sign, fraction, exponent or leading zero, at most 2,147,483,647; no lone surrogate; `data` at most 8 levels deep;
`critical` only with `"severity": "alert"` (for any type); and for a known type, `severity`, `subject`, `critical` (its
value, or absent) and `delivered` (a channel-change type never allows it) as the type defines. A type's `severity`,
`subject`, `critical` and `delivered` rules are part of its version, so moving a type into the A/B lists, or marking or
unmarking it as a channel-change type, means a new `v<n>`. A type the receiver doesn't know, or a newer version of a
known one, skips only the per-type member check. Rigging runs the same strict parser over every body it builds before
signing it.

**Signature** (C5 §2.3). ECDSA P-256 with SHA-256, IEEE P1363 (64 bytes), over `logbook/event/v1\n` followed by the
body bytes exactly as sent; nothing is re-serialised. The header is exactly
`Logbook-Signature: keyid="<22 base64url>", sig="<86 base64url>"`: one header, both parameters, once each, in that
order, with one space after the comma, in canonical base64url. Keys are DER SubjectPublicKeyInfo for P-256 with an
uncompressed point (91 bytes), and `keyid` is the first 16 bytes of SHA-256 over those bytes, base64url. ECDSA is
randomised, so two signatures of the same bytes differ and both verify. HomePort verifies the raw bytes before
parsing and stores the raw body and signature with the entry.

**Pairing** (C5 §5). Events use a second HomePort token, separate from Rigging's read token: a service token owned by
`rigging`, with the single scope `logbook:write`, valid only on the five Logbook routes (registration, status, rotation,
events, and revoking itself). Rigging registers a fresh key, saving the key and the exact registration body before
sending:

```text
POST /api/admin/v1/logbook/sources        (Bearer logbook:write token; Content-Type: application/json)
SourceRegistration { source, name (1-64 code points), publicKey (DER SPKI, standard base64), sourceUrl }
201 SourceRegistered { source, state: "pending", homeportId (32 lowercase hex), keyId, generation: 0 }

GET /api/admin/v1/logbook/sources/{installId}   (Bearer: the source's token)
200 SourceStatus { source, state: "pending", "approved" or "revoked", homeportId, keyId, generation,
                   drainingKeyId?, oldKeyRetiresAt?, lastHeard? }
```

- `sourceUrl` is canonical by C5 §5.2's grammar: `https://`, a lowercase DNS name or dotted IPv4, `:<port>` only when
  it isn't 443, and nothing after. HomePort never normalises it, and the approved `sourceUrl` can't be changed by any
  token request.
- Both sides show six words (C5 §5.3): SHA-256 over `logbook/pairing/v1\n`, then `homeportId`, `source`, `sourceUrl`
  (ASCII) and the 91 DER key bytes, each preceded by its length as a 32-bit big-endian integer; each of the first six
  bytes picks a line of HomePort's `pairing-words.txt`, the same 256 words, in the same order, as Rigging's agent
  pairing. Only a signed-in HomePort Admin approves, on a top-level-only page (`frame-ancestors 'none'`); no token can,
  and HomePort allows it only while at least one of its security alert channels (email, webhook or ntfy) is set up and
  on. Revoking is one click there.
- An exact repeat of a registration (same token, `source`, URL and generation-0 key) is idempotent and is checked
  before `key-reused`, so a retry after a lost answer gets the same registration back. One token has one
  registration (`409 already-registered`), a `source` has at most one live registration (`409 source-taken`), and a
  key is never registered twice, for any source (`409 key-reused`). A `source` whose kind isn't the token's owner is
  `400 source-mismatch`.
- A registration ends when HomePort revokes the source, or when its token is revoked or expires. A `logbook:write`
  token's end date defaults to 365 days ahead, which is also the most it can be from whenever it's set, and the Admin
  can Extend it before it ends (each time to at most 365 days ahead), so a healthy source never pairs again just because
  of time; HomePort's sources page shows each token's end and reminds the Admin 14 days before. A sender can revoke its
  own token with `DELETE /api/admin/v1/logbook/sources/me` (C5 §5.8): `204` confirms it and ends the registration, a
  repeat gets `401`, and only a `204` confirms. After a registration ends, only a new token, a fresh key and a new
  ceremony work; old keys never verify again, and the ended registration never blocks the new one. Acceptance records
  belong to the source, so an event accepted before is still `duplicate` after pairing again.
- The status read shows a token only its own source (another install id is `404`); a valid token of a revoked source
  reads `revoked`, and a token with no registration gets `403 source-unregistered`.

**Rotation** (C5 §6.1). The current key is replaced through
`POST /api/admin/v1/logbook/sources/{installId}/rotations` (`Content-Type: application/json`, strict form) with
`RotationRequest { homeportId, source, oldKeyId, newPublicKey, generation, expires }`, answered
`200 RotationAccepted { keyId, generation, oldKeyRetiresAt }`. `homeportId` is HomePort's install id (32 lowercase
hex), `oldKeyId` the current key's id (22 base64url), `newPublicKey` DER SPKI as at registration (standard base64),
and `expires` uses the event `time` format; `{installId}` is the install id after `rigging://`.

- It needs an approved registration, the token and a `Logbook-Signature` by the current key, under its own tag
  `logbook/key-rotation/v1\n` over the exact body, so a rotation never passes as an event or the other way round.
- `generation` is the current one plus 1; `expires` is Rigging's clock plus 5 minutes, and HomePort refuses one whose
  `expires` has passed or is more than 10 minutes ahead (`400 rotation-expired`). A new key is never one any source
  has had (`409 key-reused`).
- A byte-identical retry of the last accepted rotation gets its stored `200`, at any time.
- The old key then drains for 15 minutes (`oldKeyRetiresAt`, never moved by retries), verifying only events whose
  `time` is at most the acceptance time plus 5 minutes (its cutoff). No rotation starts while a key drains
  (`409 rotation-in-progress`, with `Retry-After`); a stale `generation` is `409 rotation-conflict`.

**Intake** (C5 §3). HomePort checks, in this order; errors are `application/problem+json` with a `code`:

1. size (`413 request.too-large`), then media type and encoding (`415 request.media-type`);
2. the token: any failure is a `401`, whatever its code; then the per-token limit of about 300 requests a minute
   (`429 rate-limited`); then the `logbook:write` scope with a sender-kind owner (`403 auth.scope`);
3. the registration: `403 source-unregistered`, `403 source-pending` or `403 source-revoked`;
4. the signature (`400 bad-signature`), then strict parsing including the `type` namespace (`400 invalid-envelope`),
   then `source` against the registration (`400 source-mismatch`);
5. per-source limits (`429 rate-limited`), then a draining key's cutoff (`400 bad-signature`);
6. the `(source, id)` record (`202 {"status": "duplicate"}`), checked before the window, so a retry of an event HomePort
   recorded is never `too-old`; then the time window, inclusive: `received - 7 days <= time <= received + 5 minutes`
   (`400 too-old` or `409 time-ahead`);
7. the record caps within the 7-day window: 100,000 for events without `critical` (`503 store-full`), and a separate
   reserve of 1,000 for events with it (`503 critical-store-full`), both with `Retry-After: 600`.

- `202 {"status": "accepted"}` comes only after the acceptance record, the Logbook entry and any notification work
  commit together.
- Records are kept until at least `time + 8 days` (a day past the window, for the duplicate check) and are never evicted
  for space. At a cap, new events get `store-full` or `critical-store-full`, and recorded ones still get `duplicate`.
  When the critical reserve fills, HomePort sends one "critical backlog full" summary through every security alert
  channel.
- Limits per source: 60 events a minute and 600 an hour. `429` and `503` carry `Retry-After` in whole seconds.

**Shared types** (C5 §8). Both have no `subject`, no `link` and a fixed severity, and HomePort checks their `data`
exactly:

- `io.logbook.source.heartbeat.v1`, `info`, `data: {queued}` (events waiting in the outbox). Its window is 5 minutes
  either side of `received`; it has its own bucket of 2 a minute, doesn't use acceptance records or their cap (so
  `store-full` never blocks it), and HomePort deduplicates heartbeat ids durably for their whole window. Only a newly
  accepted heartbeat moves the registration's `lastHeard`, and HomePort warns after an hour of silence.
- `io.logbook.events.dropped.v1`, `warning`, `data: {dropped: {info, warning, alert}, since}`, with at least one
  count above 0.

**Display** (C5 §9, §2.5, §2.6). HomePort decides; what it has said so far:

- `alert` becomes a Security alert, sent wherever security alerts go, behind the switch "Alerts from Rigging" (on by
  default); `warning` goes to the Logbook with a badge; `info` to the Logbook only. Turning the switch off is itself
  audited and emailed, and it never silences a `critical` event.
- Notifications are deduplicated per `(source, type, subject)` per hour (a left-out `subject` counts as a value of its
  own), at most 10 an hour per source, and carry only HomePort's own words and fields it has checked: nothing from
  `data`, `subject`, the source's `name` or its link.
- A `critical` event without `delivered` is always sent, through every security alert channel and as an urgent alert: it
  skips the switch, the hourly deduplication and the ordinary 10-an-hour limit, and has its own cap of 30 an hour per
  source, with an hourly summary of any above it. With `delivered`, it's shown but not sent.
- An event with `delivered: "source"` is stored and shown, marked "Also delivered by Rigging", but not sent through
  HomePort's email, webhook or ntfy, and not counted towards the deduplication or the limit.
- All of `data` is untrusted. Names and untrusted text are shown as text only; HomePort hides text that fails its
  character rules or looks like a credential, and never refuses an event for that. Unknown types are shown generically.
- **Links:** HomePort links to the registration's `sourceUrl` followed by `data.link`, and only when `data.link` is
  1-256 characters, starts with `/`, has no `//`, `\` or `:`, and holds only printable ASCII (0x21 to 0x7E). A value
  that fails shows the entry without a link (the event is kept). Links open in a new window with
  `rel="noopener noreferrer"`.
- Nothing in an event makes HomePort act.

**Vectors** (C5 §11). Rigging copies HomePort's `docs/vectors/events-v1.json` unchanged into its tests, noting the
HomePort commit it came from, and its CI fails if the copy differs from that commit's file. It runs every case marked
`parserCase` whose `schemaNamespace` is `null`, `logbook` or `rigging` through its strict parser, taking the kind from
the owner of the request's token. It gives its signer the body of each valid case with the named test key, and checks
the `keyid`, the header's form and that the signature verifies (not that it equals the vector's). It also runs the
`links` and `untrusted` lists. Vector headers are name/value pairs, so repeated or reordered headers can be expressed.
If HomePort's file doesn't have Rigging's `io.rigging.*` types, Rigging adds them in a follow-up PR to HomePort.
The copy is `tests/vectors/homeport-logbook-events-v1.json`, from HomePort commit
94f19034dbda23ce06edda5055738982ab72c3dc; the test pins its SHA-256.


## 2. Pairing, keys and the settings UI

**Settings, HomePort, "Send events"** is where the admin pastes the `logbook:write` token. Rigging stores it
encrypted, like the read token, and registers. The intake address is saved with the token, and the token is only ever
sent there: `https`, or plain `http` only to a one-word name or a loopback address (a private Docker network or the same
machine). The page shows:

- the six words, to compare with HomePort's approval page;
- the registration's state (pending, approved or revoked);
- any problem: a token problem (any `401`, `403 auth.scope`, or a `403` with an unlisted code), a pairing problem
  (`source-unregistered`, `already-registered`, `key-reused` or `source-taken`), a source or key disagreement, a
  request-format problem (`415`), the clock-health warning, and "HomePort unreachable" (section 3);
- "Disconnect" (C5 §6.3), which deletes the keys, the token and the outbox, but only after the critical events are dealt
  with. First Rigging releases any held A/B events without `delivered`, sends every queued `critical` event, and then a
  heartbeat, which only settles whether to ask the admin first. Then the disconnect is decided and final: Rigging saves
  that it's under way together with the built `io.rigging.logbook.changed.v1` (`change: "disconnected"`, exception A),
  sends those bytes directly (never through the outbox) with backoff for about a minute, and finishes whatever happens,
  after a restart too. So HomePort never hears of a disconnect that doesn't happen.
  This is C5 1.1's final event (§6.3): if HomePort doesn't take it within that minute (it went away just after answering
  the heartbeat, or the disconnect was already confirmed), Rigging counts and audits it as lost and still disconnects,
  without asking again. HomePort raises no alert of its own for a token revoking itself, so its admins then don't hear
  of that disconnect from HomePort. One difference from §6.3 is left: inside a `Retry-After` longer than a minute,
  Rigging doesn't wait the minute out before giving the event up, as it couldn't send it anyway.
  Rigging deletes once HomePort has accepted or refused each queued event for good. If HomePort doesn't take them within about a minute (no answer, or a pause), Rigging tells the admin how many critical events would never reach HomePort and disconnects only
  after the admin confirms; those count as losses and the confirmation is audited. This is the only way Rigging gives up
  a `critical` event other than a refusal for good. Last, before deleting its token, Rigging revokes it with
  `DELETE /api/admin/v1/logbook/sources/me` (C5 §5.8), which ends the registration and frees the `source` for a new
  pairing. Only a `204` confirms it; after any other answer, or none, Settings tells the admin to check the token in
  HomePort and revoke it there if it's still live (a live registration would answer `source-taken` to a new pairing).
- "Deliver routine alerts myself as well" (C5 §9, rule 1), off by default. HomePort delivers Rigging's routine alerts
  once paired, but Rigging can't see whether HomePort has a working alert channel; HomePort warns its Admins to turn
  this on when it hasn't. With it on, Rigging treats routine alerts as it treats A/B ones: it delivers them itself,
  holds each back for up to about a minute, and marks it `delivered` only when its own delivery counts (section 3); the
  per-event fallback then covers only a routine alert whose own delivery reached nobody.

**Keys.** Rigging makes a fresh event key for every registration and every rotation: one file per key,
`<data>/keys/events/<keyid>.key`, PKCS#8, owner-only (`0600` on Unix), separate from the agent channel key, and never
reused.

**While pending,** events stay in the outbox. Rigging reads the status every minute and resumes once it says
`approved` and its current `keyId` is a key Rigging holds, which it signs with from then on.

**Rotation, Rigging's side.**

- It starts a rotation only when no key of its source is draining (it knows `oldKeyRetiresAt` from the last `200` or
  the status). It saves the new private key and the pending rotation (exact body and header) before sending, and
  starts no other sends while the rotation is unsettled.
- No answer, `5xx` or `429`: it retries the same bytes until `expires`. If `expires` passes without a conclusive answer,
  it settles the rotation by reading the status (every minute until it gets an answer), as for any other answer below.
  `200`: it signs with the new key.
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

**Revoked or expired.** Rigging keeps its outbox and asks the admin to pair again with a new token, which means a fresh
key and a new ceremony. Meanwhile it reads the status every 15 minutes and resumes if it answers `approved` with a
current `keyId` Rigging holds, so a forged `401` or `source-revoked` can't stop it for good. It keeps the earlier
registration's keys until the new one is approved, so a forged `revoked` costs nothing. After the new pairing it
re-signs the queued events with the new key.

## 3. Delivery from Rigging

**Outbox** (C5 §7.3). Events go into a SQLite outbox. The A and B events are made from Rigging's audit log, which is
written in the same save as the change itself: the sender reads it in batches and moves its position in the same
transaction that queues them, so each is queued once, a restart loses none, and no change can be slowed or failed by the
Logbook. Each entry
keeps the exact body bytes, the current signature header and a local `enqueuedAt` on Rigging's outbox clock: a count of
elapsed seconds that only moves forward, driven by the monotonic clock and saved every minute. After a restart it
resumes from the saved value plus the wall-clock gap since, counted as 0 if the wall clock went backwards and at most 1
hour, and it never resumes below the largest `enqueuedAt` already stored. So a wall-clock jump can age an entry out at
most 1 hour early, or hold a fallback back by at most 10 minutes after a restart, instead of by the size of the jump.
Retries resend the same bytes and the same `id`; a new key changes only the header. The only change ever made to a
queued body is adding `delivered` (fallback, below), which keeps the `id`; an A/B event's body is fixed only when it's
released after its hold-back (fallback, below). The age limit and the 10-minute fallback use `enqueuedAt` on that clock,
never the wall clock or the event's `time`. One sender drains the outbox, one request at a time, with C5 §4's backoff:
from 2 s, doubling up to 5 minutes, each wait a random time between half and all of the step, and a longer `Retry-After`
honoured, up to 1 hour (HomePort asks for minutes, so a longer one is wrong). "No answer" means a connection failure, or no complete answer within 30 seconds. "Paused" means Rigging sends
no events, heartbeats or rotations, keeps everything queued, and shows the problem in Settings.

- Capacity: 2,000 entries; age limit: 7 days by `enqueuedAt`, removed oldest first. Both apply to ordinary events only:
  an event that carries or will carry `critical` (C5 §7.3) is never dropped, evicted or aged out; it stays until
  HomePort accepts it or refuses it for good (one stamped behind becomes `too-old` within 7 days), or the admin confirms
  a Disconnect.
- Admission when full: a `critical` event is always admitted. If the outbox is full, it evicts an ordinary entry by the
  rule below; if every entry is critical, it's admitted past 2,000. For an ordinary event, Rigging removes the oldest
  ordinary entry of the lowest severity present that is no higher than the new event's (`info` before `warning` before
  `alert`), then adds the new one. If every ordinary entry is more severe than the new event, or there are none, the new
  event is dropped. So with 2,000 ordinary alerts queued, a new alert replaces the oldest alert and a new warning is
  dropped. Ordinary events are never admitted past 2,000.
- **Keeping it bounded.** Critical events can't be evicted, so Rigging limits how many it makes. It raises an A/B event
  once per change (an admin's action, or a change of state such as a host's firewall evidence going missing), never per
  check, request or retry, and each one is also delivered directly when it happens. A/B types driven by a change of
  state (today only `firewall.unverified`) are damped where they're made: one is raised only after the bad state holds
  for 3 checks in a row, and not again for the same `(type, subject)` until the state has been good for an hour, with a
  hard cap of 24 per subject a day. A new state-driven A/B type must state its damping. On top of that, a hard ceiling
  holds through a long outage: while 1,000 or more critical events wait, Rigging raises no new state-driven A/B event.
  Like the damping, this decides whether an event exists at all, so no body is built, signed or queued (the state change
  is still alerted directly and audited, and one is raised again when the backlog falls below 1,000 and the state is
  still bad). With those rules, a few megabytes is the normal worst case. Admin-made A/B changes are the one unbounded
  case: they are always raised and queued, and an admin, or a script with shell access running the
  `admin enable`/`disable` commands in a loop, can add them faster than a long outage drains them. Rigging doesn't
  refuse admin changes to stop this, since each is a Tier-0 event someone should see. Once any critical event has waited
  10 minutes without a `202`, Settings shows a banner with how many are waiting; at 100 waiting it raises a health alarm
  in its own UI and audit, naming the types piling up. The admin's ways out are fixing the path to HomePort, or a
  Disconnect that confirms the loss. HomePort's side has a matching bound: a reserve of 1,000 critical records per
  source in the 7-day window, answered `503 critical-store-full` when full.
- **Order.** Once released (section 3, fallback), ready `critical` events are sent before any ordinary ones, including
  ordinary entries set aside on `time-ahead`, except while they're set aside after `503 critical-store-full`. A critical
  entry that is itself set aside on `time-ahead` waits for its probe like any other and doesn't hold up the rest.
- Every loss (evicted, aged out, dropped on admission, refused for good by HomePort, or given up on a confirmed
  Disconnect) adds to durable counters per severity, in a settings row outside the outbox. A `critical` event can only
  be lost by a refusal for good or a confirmed Disconnect. When the outbox has room and no loss report is queued,
  Rigging queues one `io.logbook.events.dropped.v1` with the counts so far and resets them in the same transaction; if
  that report is itself lost, its counts go back into the counters, whose start time becomes the earlier of their own
  and the lost report's `since`, so the next report covers both. After a report is refused for good the next one waits
  (C5 1.1 §7.5): 1 hour, doubling up to 24. After `too-old` any `202` ends the wait, a heartbeat's included; after
  `invalid-envelope` or a `413` only an accepted loss report or a Rigging update does (a restart alone doesn't). The
  counters keep counting meanwhile. So a report HomePort can't take doesn't become a stream of them. Reports are
  coalesced, never one per loss.
- Delivery is **at least once, for retained events only**, with no ordering; HomePort sorts by `time`.

| Answer | Rigging does |
| --- | --- |
| `202` (`accepted` or `duplicate`) | removes the entry |
| `400 invalid-envelope` or `too-old`, any `413` | drops it, counts the loss, logs the code (the event itself can never succeed; a retry of an event HomePort recorded gets `duplicate`, never `too-old`, since the duplicate check comes first) |
| any `401`, `403 auth.scope`, or a `403` with a code not listed here | keeps it, pauses and shows a token problem in Settings ("HomePort refused the events token"); reads the status every 15 minutes and resumes if it answers `approved` with a current `keyId` Rigging holds (so a locked-out address, a briefly disabled Admin or a forged `401` can't stall it for good); otherwise a new token means pairing again |
| `403 source-unregistered` | pauses; if Rigging holds this token but never registered, it registers (resending its saved registration body); otherwise it shows a pairing problem and, as for `401`, reads the status every 15 minutes |
| `403 source-pending` | pauses, reads the status every minute, and resumes once it says `approved` with a current `keyId` Rigging holds |
| `403 source-revoked` | pauses and asks for pairing again (a new token, a fresh key, new words); meanwhile, as for `401`, it reads the status every 15 minutes, so a forged `source-revoked` can't stop it for good |
| `400 bad-signature` or `source-mismatch` | keeps it, pauses, shows the problem in Settings, and reads the status every minute; it resumes once the status shows `approved` and its current `keyId` is a key Rigging holds, re-signs the queued events with that key (a new header only) and signs new ones with it (these mean Rigging and HomePort disagree about the source or the key, not that the event is bad) |
| any `415` | keeps it, pauses and shows a request-format problem in Settings (a bug in Rigging, or a proxy changing the request; re-signing can't fix it). Every 15 minutes it sends one request again: the first queued event, or a fresh heartbeat when nothing is queued. Any `202` ends the pause; any other answer that isn't `415` is handled as this table says |
| `409 time-ahead` | keeps it but sets that entry aside (the others keep going) and shows the clock-health warning. As C5 §7.4 recommends, all set-aside entries share one retry budget: one probe every 5 minutes, the set-aside entry with the earliest `time`, critical or not, so at most 12 requests an hour however many wait, and ready events keep the rest of the per-source limit. When a probe comes back `202`, the set-aside entries go back to the normal queue in `time` order, earliest first (once ready, critical ones are sent first); the first one that gets `time-ahead` again stops the release and becomes the next probe. A set-aside ordinary entry still ages out; a critical one waits until HomePort's clock reaches it |
| `429 rate-limited` | keeps it and sends no further event before `Retry-After` (heartbeats keep their own schedule) |
| `503 store-full` | keeps it and retries after `Retry-After` (600 seconds) |
| `503 critical-store-full` | keeps its `critical` events (never a loss for this) and sets them aside while ordinary events keep flowing; after each `Retry-After` (600 seconds) it retries one of them, earliest first, and releases the rest once one is accepted |
| no answer, `500`, `502`, `503` (other), `504` | keeps it and retries the same bytes with backoff |
| anything else | keeps it, retries with backoff, logs the status |

A lost answer after HomePort committed is a retry that comes back `duplicate`, even for a source at its record cap,
because the `id` is the idempotency key.

**Clock limits.** A queued event keeps the `time` it was signed with: fixing Rigging's clock doesn't change it, so it
doesn't promise delivery. An event stamped ahead (Rigging's clock was fast) gets `time-ahead` until HomePort's clock
reaches its `time` minus 5 minutes, and an ordinary one ages out of the outbox (7 days by `enqueuedAt`) if that's
further away; a critical one waits until HomePort's clock reaches it. An event stamped more than 7 days behind
(Rigging's clock was slow), or one that waits until it falls out of the window, gets `too-old` and is dropped as a loss.
A fixed clock lets new events through at once. While any of this happens, Rigging's clock-health warning shows how far
its clock is from HomePort's (from the `Date` header of HomePort's answers, for display only), how many events are
waiting on `time-ahead`, and how many were lost as `too-old`; lost events are also delivered directly (fallback, below).

**Heartbeat.** Every 15 minutes Rigging sends `io.logbook.source.heartbeat.v1`, signed like any event but sent directly,
never through the outbox and never counted as a loss; while sending is paused, the status reads take its place. When a
heartbeat gets no answer, or a `500`, `502` or `504`, Rigging sends a fresh one (a new `id` and `time`) every minute
until one is answered. A heartbeat answered `too-old` or `time-ahead` shows the clock-health warning.

**Fallback** (a Suite-wide rule). Rigging also delivers events itself ("directly"). Until Rigging has email or webhook
delivery, "directly" means its alert banner plus its audit log.

- **Per event** (C5 §9, rule 2): any event (heartbeats aside) without a documented `202` (`accepted` or `duplicate`; any
  other 2xx doesn't count) within 10 minutes of its `enqueuedAt`, or lost for any reason (dropped, evicted, aged out,
  refused), is delivered directly, labelled "Logbook didn't confirm", whatever the heartbeats say. A later `202` doesn't
  recall it. C5 asks this for every routine admin alert; Rigging does it for every event. With "Deliver routine alerts
  myself as well" on, a routine alert Rigging already delivered itself isn't delivered again here.
- **Direct + Logbook** (C5 §9, rule 3): the A/B types marked so in section 4 are always severity `alert` and carry
  `critical` (`"integration"` for A, `"tier0"` for B), set when the event is created. Rigging delivers them directly at
  once and also queues them for the Logbook, whatever HomePort answers. Each is written to the outbox in the same
  transaction as the change, admitted and kept as a `critical` event from that moment (section 3, outbox), but held back
  until Rigging's own delivery has resolved, for at most about 1 minute, while the rest of the outbox keeps going. Only
  then does Rigging fix its body, with `delivered: "source"` if its own delivery counts and succeeded (below) or without
  it otherwise (a banner only, a failure, no result within the minute, or a restart before it resolved), sign it and
  start sending it. Without `delivered`, HomePort always sends a `critical` event, whatever its switch, deduplication or
  ordinary limit say, up to 30 an hour per source (an hourly summary covers the rest). The per-event rule adds no second
  direct copy for them.
- **`delivered: "source"`** (C5 §2.2, §9) tells HomePort to store and show an event without sending its own
  notification. It's set only when Rigging's own delivery counts, meaning it really notified people by email, webhook or
  push (an in-app banner alone doesn't count), and succeeded. For 24 hours after any of Rigging's delivery channels is
  added, changed or removed, none of Rigging's own deliveries count, through any channel, old or new: A/B events and
  fallback copies go without `delivered`, and HomePort emails them. The channel change is itself an A event
  (`channel.changed`, C5's channel-change rule) that is always sent without `delivered`, whether or not Rigging's own
  delivery of it succeeded: HomePort refuses `delivered` on a channel-change type it knows (`invalid-envelope`), and for
  one it doesn't know, never sending it is Rigging's duty (C5 §11.3). So a Rigging admin can't point a channel at
  themselves, or remove one, and then make a quiet Tier-0 change. While Rigging's only channel is its banner, no event
  carries it, HomePort notifies as usual, and an event may be noticed twice. Once Rigging has such a channel, A/B events
  get it when they're released after the hold-back (above), and for a per-event fallback Rigging rebuilds the
  still-queued body once with it added (same `id`, `time` and `data`), checks it with its strict parser, signs it and
  retries those bytes from then on. It always fits: C5 keeps any body that might be marked at most 16,363 bytes, and
  Rigging builds every body at most 16,352, counting any `critical` and `delivered` it carries when built. An A/B body,
  with its `critical` (at most 25 bytes, `,"critical":"integration"`) and any `delivered`, is fixed once at release and
  never grows; the only later growth is `delivered` on a per-event fallback, which is never an A/B event, so 16,352 + 21
  stays under 16,384 (section 4's limits, with each exposure `kind` at most once per event, keep them far smaller; a
  body that would still be larger leaves out its untrusted text, keeping ids and kinds), leaving room for the 21 bytes
  of `,"delivered":"source"`. Dedupe is on `(source, id)` only and the first accepted copy wins: if HomePort commits the
  original bytes anyway (an earlier send whose answer was lost or that Rigging timed out on), the rebuilt ones come back
  `duplicate`, HomePort keeps the first copy, and it may have been notified by both sides. The same double notice
  happens when an A/B event's own delivery succeeds only after the hold-back, or Rigging restarts before recording that
  it did; C5 accepts a double notice rather than none.
- **"HomePort unreachable"** is a separate status, not a delivery: shown once HomePort has given **no answer**
  (connection failure, timeout, `500`, `502`, `504`) to every request for 10 minutes, counted from the first such
  failure after the last answer; cleared by the next answer of any kind. `429`, `503` and refusals are answers, so they
  never show it.

## 4. Event types

Every Rigging type's `data` has `link`: a path on Rigging that follows the link rule in section 1 and, like `subject`,
is built only from Rigging's own ids (host, container, plan, wiring record), never from its internal app ids or any
name. The shared `io.logbook.*` types have no `subject` and no `link`. Limits: Rigging's own names (`hostName`, `by`,
`knownUser`, `admin`, `provider`) are 1-64 code points; text from containers (the `{"untrusted": ...}` values below) is
1-128 code points under its own rule; both keep to C5 §2.5's character rules, and events never carry secrets; ids
lowercase hex (host 20, container 64 as in the inventory, plan 32); counts as in section 1. Subject formats, by their
short names in the table: host `host/<hostId>`, container `host/<hostId>/container/<containerId>`, plan `plan/<planId>`,
and `rigging` for Rigging itself; all fit C5's `subject` form.

Types marked **direct + Logbook** are the A/B exceptions of C5 §9, rule 3 (section 3, fallback): (A) changes to the
integration's own trust, and (B) Tier-0 changes. All of them are severity `alert` and carry `critical`: `"integration"`
for A rows and `"tier0"` for B rows, as marked; no other type ever carries it. C5's lists are the minimum, and Rigging's
covers them: Dock pairing (`dock.changed`), Logbook source pairing and key rotation (`logbook.changed`), framing or
embedding (`framing.changed`), HomePort's sign-in client at Rigging (`homeport.changed`, `what: "sign-in-client"`),
protected groups and Rigging's own admin group (`group.changed`, `admin.changed`), break-glass or local admin use
(`breakglass.used`), and adding, changing or removing any of Rigging's delivery channels (`channel.changed`, C5's
channel-change type, which never carries `delivered`). The rest are Rigging's own additions. Rows for features Rigging
doesn't have yet are proposals; each shape is settled when its feature lands, and a later change gets a new `v`.

| Type | Severity | Subject | `data` (all required unless marked) |
| --- | --- | --- | --- |
| `io.rigging.exposure.changed.v1` | `alert` if any change is, else `warning` | container | `hostId`, `hostName`, `container: {id, name?: untrusted, image?: untrusted}`, `changes`: 1-16 of `{kind, detail}`, each `kind` at most once |
| `io.rigging.agent.connected.v1` | `info` | host | `hostId`, `hostName`, `agentVersion` (1-64 `[0-9A-Za-z.+_-]`) |
| `io.rigging.agent.offline.v1` | `warning` | host | `hostId`, `hostName`, `lastSeen` (time, same format) |
| `io.rigging.host.paired.v1` (A, **direct + Logbook**, `critical: "integration"`) | `alert` | host | `hostId`, `hostName`, `rePaired` (bool), `fingerprint` (six lowercase words) |
| `io.rigging.host.removed.v1` (A, **direct + Logbook**, `critical: "integration"`) | `alert` | host | `hostId`, `hostName`, `by` (admin name) |
| `io.rigging.homeport.changed.v1` (A, **direct + Logbook**, `critical: "integration"`) | `alert` | `rigging` | `what` (`read-token`, `events-token`, `url`, `sign-in-client`: HomePort's own sign-in client at Rigging), `change` (`added`, `changed`, `removed`), `by` |
| `io.rigging.logbook.changed.v1` (A, **direct + Logbook**, `critical: "integration"`) | `alert` | `rigging` | `change` (`registered`, `approved`, `rotated`, `revoked`, `disconnected`), `keyId?` (22 base64url), `by?` (absent when HomePort did it) |
| `io.rigging.dock.changed.v1` (A, **direct + Logbook**, `critical: "integration"`) | `alert` | `rigging` | `change` (`paired`, `unpaired`), `by` |
| `io.rigging.dns.changed.v1` (A, **direct + Logbook**, `critical: "integration"`) | `alert` | `rigging` | `provider`, `change` (`added`, `changed`, `removed`), `by`; never the credential |
| `io.rigging.docker.changed.v1` (A, **direct + Logbook**, `critical: "integration"`) | `alert` | host | `hostId`, `hostName`, `writePath` (`enabled`, `disabled`, `changed`), `by` |
| `io.rigging.policy.changed.v1` (B, **direct + Logbook**, `critical: "tier0"`) | `alert` | host | `hostId`, `hostName`, `settings` (1-32 names from Rigging's fixed list), `by` |
| `io.rigging.admin.changed.v1` (B, **direct + Logbook**, `critical: "tier0"`) | `alert` | `rigging` | `admin`, `change` (`created`, `jit-approved`, `re-enabled`, `link-replaced`, `disabled`, `deprovisioned`), `by?` (absent when Rigging did it) |
| `io.rigging.breakglass.used.v1` (B, **direct + Logbook**, `critical: "tier0"`) | `alert` | `rigging` | `kind` (`break-glass`, `local-admin`), `admin`, `client` (as in sign-in failures) |
| `io.rigging.breakglass.widened.v1` (B, **direct + Logbook**, `critical: "tier0"`) | `alert` | `rigging` | `added`: 1-16 networks (IPv4 or IPv6 CIDR), `by` |
| `io.rigging.provider.changed.v1` (B, **direct + Logbook**, `critical: "tier0"`) | `alert` | `rigging` | `provider`, `change` (`added`, `removed`, `changed`, `denied-means-deprovision`, `trust-provider`, `sso-off`, `sso-on`), `by`; every sign-in provider except HomePort's own client, which is `homeport.changed` (A) |
| `io.rigging.framing.changed.v1` (A, **direct + Logbook**, `critical: "integration"`) | `alert` | `rigging` | `what` (`frame-ancestors`), `change` (`added`, `changed`, `removed`), `by?` (absent for a configuration change). `Rigging:FrameAncestors` is set in configuration and read at startup, so Rigging stores the last value it saw and sends this at startup when the value differs |
| `io.rigging.channel.changed.v1` (A, **direct + Logbook**, `critical: "integration"`, channel-change type, later) | `alert` | `rigging` | `channel` (`email`, `webhook`, `push`), `change` (`added`, `changed`, `removed`), `by`; never the address or secret; never carries `delivered` |
| `io.rigging.group.changed.v1` (B, **direct + Logbook**, `critical: "tier0"`, later) | `alert` | `rigging` | `group` (Rigging's own name), `change` (`member-added`, `member-removed`, `protected`, `unprotected`, `mapped`, `unmapped`), `by?` (absent when Rigging did it) |
| `io.rigging.firewall.unverified.v1` (B, **direct + Logbook**, `critical: "tier0"`) | `alert` | host | `hostId`, `hostName`, `state` (`missing`, `stale`, `not-covering`). State-driven, so damped (section 3, outbox): raised only after the bad state holds for 3 checks in a row, and not again for the same host until its evidence has been good for an hour; at most 24 a host a day |
| `io.rigging.expiry.warning.v1` (proposed) | `warning`; `alert` at 3 days and when expired | `rigging` | `kind` (`certificate`, `signin-secret`, `signin-certificate`, `api-token`, `connection-secret`, `store-secret`), `threshold` (30, 14, 3, or 0 for expired or overdue), `expires` (time), `rotateBy` (bool); one per threshold per item, as the audit log has it. Names stay out: they can come from certificates and containers |
| `io.rigging.signin.failures.v1` | `warning`; `alert` from 20 | `rigging` | `kind` (`password`, `totp`, `token`), `count` (5-10000), `windowMinutes` (10), `client` (IPv4 or `x:x:x:x::/64`), `knownUser?` |
| `io.rigging.plan.proposed.v1`, `io.rigging.plan.approved.v1`, `io.rigging.plan.applied.v1`, `io.rigging.plan.failed.v1` (Rigging v1) | `info`; `applied` `warning`; `failed` `alert` | plan | `planId`, `app: {id, name?: untrusted}` (`id` is Rigging's own wiring record id, 32 lowercase hex), `riskClass` (the plan's highest class from design.md §5.2: `read`, `wire`, `change` or `exception`), `by`, `steps` (1-100) |
| `io.logbook.security.weakened.v1` (shared, C5 §8.3; routine, no `critical`) | `alert` | the `setting` | `setting`, `by?` (absent for a configuration change), `before`, `after`; no `link`. The names and words are below |
| `io.logbook.events.dropped.v1` (shared, C5 §8.2) | `warning` | none | `dropped: {info, warning, alert}` (at least one above 0), `since` (time); no `link` |
| `io.logbook.source.heartbeat.v1` (shared, C5 §8.1) | `info` | none | `queued` (outbox entries waiting); no `link` |

**What raises each A and B event.** One audit entry, one event, with these exceptions:

- Some things aren't audited where they change, so the sender compares them with what it saw last: the alert channels
  (by a hash of each, kept protected), and `Rigging:FrameAncestors`, `Rigging:SignIn:LocalNetworks` and
  `Rigging:TrustedProxies` from Compose.
  The first look only notes how they are, and so does the first after connecting again following a Disconnect, so a
  change made while disconnected isn't sent. Replacing the events token keeps what was seen. A channel change names an admin
  only when every save since the last look was theirs; otherwise it says `system`. A network change is a widening
  only when it allows an address that wasn't allowed.
- What can differ later is written into the audit entry when it happens: the key's fingerprint in `host.paired`, and
  whether single sign-on or the directory was on in a password `admin.signin`.
- `docker.changed` and `policy.changed` come from a host's container settings: turning changes on or off and editing the
  folders is `docker.changed`, editing the protected images is `policy.changed`. A change that waits 15 minutes counts
  when it's asked for; a cancelled or refused one raises nothing.
- `logbook.changed` (`disconnected`) is sent by Disconnect itself.
- Not raised yet: changes to a host's own alert targets (`alerts.save`, `alerts.remove`).

**Weakened settings** (`io.logbook.security.weakened.v1`, C5 §8.3). One event per setting that now protects less;
making a setting stricter sends nothing. These are routine alerts, so they can be lost like any other ordinary event.
Rigging also still delivers its own alert for each change made in Settings, and doesn't mark these `delivered` yet, so
an admin may hear of one twice.

| `setting` | Sent when | `before` and `after` |
| --- | --- | --- |
| `confirm-its-you` | "Confirm it's you" is turned off, or asks less often | `on` to `off`, or `on` to `on` (more hours) |
| `confirm-recovery`, `confirm-host-control`, `confirm-adopt`, `confirm-installs`, `confirm-host-alerts`, `confirm-address`, `confirm-dynamic-dns` | that group's own choice asks less | `every-time`, `follow-setting`, `dont-ask` |
| `trusted-proxies` | an address is trusted that wasn't: added in Settings, or found in `Rigging:TrustedProxies` at startup (then no `by`) | `none` or `listed` to `listed` |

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

**Untrusted text** (C5 §2.5). Four fields come from containers: container names, image references, mount destinations
and app names (an app is a compose project or a standalone container, named after it). Nothing in Rigging filters
container names, images or mounts today (`ContainerInfo.Name`, `ImageInfo.Reference` and `MountInfo.Destination` skip
`LabelPolicy`), and Rigging's own app ids (`compose:<project>`, `container:<name>`) embed that text, so events never
carry them: an app is named by its wiring record id, with its name as optional untrusted text. At the event boundary
each of the four goes through the same explicit check: 1-128 code points, C5's character rules and Rigging's label rule
(no controls, separators, private use or lone surrogates; leaving text out is always allowed), no `://` with user info,
and not `LabelPolicy.LooksLikeCredential`. One that passes is sent as `{"untrusted": "..."}`; one that fails is left
out, never sent empty or cut short (the `kind` and ids stay, so a `plan.failed` alert still says which app by id).
HomePort shows these as text only, marked as coming from the source, in its Logbook UI only, and hides any that fail its
own character or credential check. Its notifications, email included, carry nothing from `data` (section 1).

## 5. Threat model (Rigging's view)

- **Rigging compromised** (or its token and current key stolen): it can make up events, raise false alarms, flood the
  Logbook within its limits, rotate the key, mark its events `delivered: "source"` so they aren't emailed, mark events
  `critical` (at most 30 emails an hour, then a summary), or go quiet. A Rigging admin who isn't in control of the
  process can't bury a Tier-0 change either: critical events skip the switch, the deduplication and the ordinary limit,
  turning the switch off is itself emailed, and for 24 hours after any delivery channel is added, changed or removed, no
  delivery by Rigging counts for `delivered` (section 3). It can't act through this path; events only produce records
  and notifications. HomePort's limits bound the noise, its hour-of-silence warning catches quiet, and revoking the
  source cuts it off at once.
- **Token alone or key alone**: no accepted events and no rotation; both are needed. **Another source's
  credentials** can't speak for Rigging: keys are looked up through the token's registration, the body's `source`
  must match it, and the kind must be the token owner's.
- **On the private Docker network**, intake is plain HTTP, so anything that can watch that network can read events (they
  hold no secrets) and the token, and can drop requests or answer them itself. With a captured token it is then down to
  "token alone" (no forged events), but fake answers can make Rigging drop events (a fake `202`), stall it (a fake `401`
  or `source-revoked`, until a status read gets through) or keep events out of the per-event fallback (a fake `202`
  within 10 minutes); fake rotation or status answers can stall it but never cost it a key (section 2). HomePort's
  hour-of-silence warning is the backstop. Where the network isn't private to the two containers, put TLS on intake.
  Signed receipts are an open question.
- **Replay**: the signature covers the exact bytes, the window bounds age, acceptance records and heartbeat ids catch
  repeats, and only a new heartbeat moves "last heard". A draining key works for 15 minutes and only for older
  events.
- **Untrusted content**: Rigging checks container text at the event boundary (section 4), and HomePort treats all of
  `data` as untrusted, renders it as text in its Logbook UI only (notifications, email included, carry nothing from
  `data`), and links only by the rule in section 1.
- **Privacy**: sign-in bursts carry a client address and, only for real admins, the name.

## 6. Test plan

- **Shared vectors** (C5 §11, HomePort's `docs/vectors/events-v1.json`): Rigging's CI checks its copy matches the noted
  HomePort commit; runs each `parserCase` whose `schemaNamespace` is `null`, `logbook` or `rigging` through its strict
  parser, with the kind taken from the request's token owner; signs each valid body with the named test key and checks
  the `keyid`, the header's form and that the signature verifies; and runs the `links` and `untrusted` lists. Rigging's
  own types are in that file, or added in a follow-up PR to HomePort. Cases include a `source` kind that isn't its
  token's owner, a `type` in another kind's namespace, `delivered` with a wrong value, and an unknown type with a
  fraction, `null` or escaped name in `data`.
- **Rigging:**
  - the outbox survives restarts and a HomePort outage; admission and eviction follow section 3 exactly, including a
    full queue of alerts; a `critical` event is admitted to a full outbox by evicting an ordinary entry, and past 2,000
    when every entry is critical, while an ordinary event never is; critical entries are never evicted or aged out (one
    stamped behind ends as `too-old`), are sent before every ordinary entry including set-aside ones, and a far-ahead
    critical entry set aside on `time-ahead` doesn't block earlier set-aside entries (probes go in `time` order); an A/B
    change raises one event, not one per check, and `firewall.unverified` flapping every check for a day stays within 24
    events for that host; the banner shows after 10 minutes and the alarm at 100 waiting; loss counters survive a
    restart; one coalesced loss report; the age limit and the 10-minute fallback use `enqueuedAt` on the outbox clock,
    so a wall-clock jump of 30 days forward or back moves neither, and across a restart an entry ages out at most 1 hour
    early and a fallback is at most 10 minutes late; at 1,000 waiting critical events no new state-driven A/B event is
    raised (the change is still alerted directly), while an admin-made one is; a refused loss report isn't
    followed by another for at least an hour, doubling to 24 hours; after `too-old` any `202` resets that, after
    `invalid-envelope` or `413` only an accepted loss report or another build does; a lost report's `since` is
    kept when its counts merge back;
  - retries send byte-identical bodies with the same `id`; a rotation changes only the header of queued events; a crash
    mid-rotation keeps the new key; a lost `200` retried after the 15-minute drain gets the stored `200`; a refusal is
    settled by the status read, and "old key current" only after `expires` plus 5 minutes; no answer ever deletes a key,
    and a forged status (old key current, nothing draining) through a later rotation still leaves every key in place; a
    rotation isn't started while a key drains, and `rotation-in-progress` leads to a fresh request only after `expires`
    plus 5 minutes; `rotation-expired` shows the clock warning and stops automatic rotation;
  - re-pairing after a revocation or an expired token uses a new token and a fresh key, and the queued events are
    re-signed and delivered;
  - each answer in the table leads to its action; any `401`, `403 auth.scope` or unlisted `403` pauses, shows a token
    problem and reads the status every 15 minutes, resuming when it shows `approved` with a key Rigging holds;
    `source-unregistered` resends the saved registration if Rigging never registered, else polls as for `401`;
    `source-revoked` asks for pairing again and polls every 15 minutes; `bad-signature` and `source-mismatch` pause and
    keep everything (nothing is dropped) until a status read shows `approved` with a current key Rigging holds; `415`
    pauses, keeps everything and sends one request every 15 minutes (the first queued event, or a fresh heartbeat when
    nothing is queued), and any `202` ends the pause; a retry near the 7-day edge of an event HomePort recorded gets
    `duplicate`; `critical-store-full` sets the critical events aside while ordinary ones flow, retries one per
    `Retry-After` and releases the rest once one is accepted, never counting a loss; a rotation whose `expires` passes
    without an answer is settled by a status read; a forged status, then `bad-signature`, then an honest status names
    the new key: Rigging resumes with it; no answer within 30 seconds, `500`, `502`, `503` and `504` keep the event;
    `429` holds every event until `Retry-After`;
  - a `time-ahead` entry waits on its own without holding up the others; a backlog of 500 set-aside entries sends one
    probe every 5 minutes (earliest `time` first) while ready events keep flowing with no `429`, and once a probe is
    accepted the entries drain through the normal queue in `time` order until one gets `time-ahead` again; after a
    clock fix, queued events keep their signed `time` (they wait, age out or become `too-old` losses), and the clock
    warning shows the offset and the waiting and lost counts;
  - a new pairing waits on `source-pending`, reads the status every minute and resumes once approved;
  - HomePort commits but the answer is lost: the retry comes back `duplicate` and HomePort holds one record;
  - heartbeats every 15 minutes and every minute after no answer or a `500`, `502` or `504`; on a quiet, healthy system
    "HomePort unreachable" never shows, and one failed heartbeat doesn't show it; it shows 10 minutes after the first
    unanswered request and goes on the next answer; `429` and `503` never show it; a heartbeat answered `too-old` shows
    the clock warning;
  - any event without a `202` for 10 minutes, or dropped, evicted, aged out or refused, is delivered directly as
    "Logbook didn't confirm", and a later `202` doesn't recall it; each **direct + Logbook** type is severity `alert`
    and carries the `critical` value its row gives (`"integration"` or `"tier0"`), while no other type ever carries it,
    is delivered directly at once, is held back for at most about a minute while the rest of the outbox keeps going, and
    then reaches HomePort, with no second direct copy;
  - `delivered: "source"`: no event carries it while Rigging's only channel is its banner; once it has email, webhook or
    push, an A/B event is released with it only if that delivery succeeded, and without it after a failure, no result
    within the minute, or a restart before it resolved; a per-event fallback rebuilds the queued body with it, keeps the
    `id`, `time` and `data`, passes the strict parser and is re-signed, and a body of exactly 16,352 bytes still fits
    once rebuilt; if the original bytes were committed, the new ones get `duplicate`; when a per-event fallback's email,
    webhook or push fails, the queued body isn't rebuilt and keeps its original bytes and signature; events not
    delivered directly never carry it;
  - channel changes (C5 §11.3): adding, changing or removing any delivery channel sends `channel.changed` as
    `"critical": "integration"`, `alert`, and never with `delivered`, whether or not Rigging's own delivery of it
    succeeded; for 24 hours after, A/B events and fallback copies go without `delivered` even when delivered through a
    channel that didn't change, and after 24 hours they carry it again when delivery succeeds;
  - `critical` appears on every A/B type with its row's value and never elsewhere; an A/B body at 16,352 bytes with
    `critical: "integration"` and `delivered` is accepted; the vectors' wrong `critical` values, a `critical` on a
    `warning`, a known A/B type without it, a non-A/B type with it and a known channel-change type with `delivered` are
    all refused by Rigging's parser;
  - "Disconnect" releases held A/B events and sends every critical event and a heartbeat, then saves that it's under way
    with the built `logbook.changed` (`disconnected`) and only then sends it, the same bytes with backoff for about a
    minute, never queued; interrupted there, it's finished after a restart; one not taken is counted and audited; it
    deletes once each queued event is accepted or refused; with HomePort down it asks the admin, keeps everything until
    confirmed, and counts the confirmed ones as losses; it then revokes its token with `DELETE /logbook/sources/me` and
    a `204` lets a new pairing of the same `source` succeed (no `source-taken`); after any other answer, Settings tells
    the admin to check the token in HomePort; "Deliver routine alerts myself as well" is off by default, and when on,
    routine alerts are delivered by Rigging too and marked `delivered` only when that delivery counts (C5 §11.3);
  - the shared types go out without `subject` or `link`, with their fixed severities; the six words match the vector
    registration's (with the `logbook/pairing/v1\n` tag), and HomePort's `pairing-words.txt` matches Rigging's
    agent-pairing list;
  - every `data.link` Rigging sends passes the link rule;
  - the untrusted check drops credential-shaped names and image references (`postgres://user:pass@db`, a GitHub token,
    an AWS key id), a credential-shaped mount destination (`/run/AKIAIOSFODNN7EXAMPLE`) and a standalone container named
    `postgres://user:pass@db` reaching `plan.failed` as its `app` (the stored event keeps `app.id` and carries no name,
    `data.link` doesn't contain it either, and HomePort's email has neither the app's id nor its name), keeping the ids
    and the exposure `kind`; env values never appear; the exposure diff per `kind`; typed user names never appear.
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
