# Rigging v1 design: "Wire this app"

**Status: Proposed, 2026-12-23 (revision 7, after several critique rounds).** It builds on the
agreed v0 design ([design.md](design.md)) and changes none of its rules. Section numbers like "§5.3" point into
design.md; "v1 §3" points here. Each open question in v1 §10 has a recommended default, so work can start before
every answer is in.

**Isolation:** this design's isolation parts are replaced by [design-isolation.md](design-isolation.md) (2026-12-30).
Both are approved designs.

**Sequencing:** The owner has made **sign-in** the priority before v1: LDAP, plus SSO with Entra ID now and with SHIP once
its OIDC provider ships (after SHIP 1.2, which is framed account pages). It gets its own design,
`docs/design-signin.md`, written separately, and v1's work packages (v1 §11) start after it.

**Wire lite (built first, ahead of this design):** Apps > **Wire** makes one HomePort plan (gate route, tab and, if
needed, category) that an Admin approves in HomePort, and Unwire plans their deletion. It **skips isolation** (the
app's own port stays open) **and DNS writes** (it only warns when the name doesn't resolve), and runs no agent steps.
Its `ownerRef` is the wire plan's `clientRef`, not v1 §3.7's `rg1/<host id>/<app id>`.

**The milestone in one sentence:** The owner picks an Immich that's already running on the NAS, answers up to three
questions, approves once on the host and once in HomePort, and within five minutes `https://photos.example.com`
works through HomePort's gate, has a tab and a health check, its DNS and certificate are checked, Immich's side door
(port 2283) is closed, and no file was edited by hand. **Unwire** puts everything back and leaves nothing behind.

## 1. Decisions at a glance

| # | Decision | Why |
| --- | --- | --- |
| D1 | One "Wire this app" is **one Rigging plan with three phases**: agent phase A (safe, no restart), then a HomePort plan, then agent phase B (the restart). Two approvals: on the host for the agent's steps, in HomePort for HomePort's | Nothing is exposed or broken while waiting, and phase A is safe to leave in place when an outcome is unknown |
| D2 | The host approval covers the whole Rigging plan, HomePort's part included as information. Phase B starts after the agent's own **readiness check** through the edge | It's a readiness check, not evidence: HomePort or the edge path can fake it. That only changes **when** already-approved steps run, never **what** runs |
| D3 | The control plane's word is trusted **only in the safe direction** ("hold", "roll back what this approval did"), and **only a status read from HomePort settles HomePort's part**. Unreachable is never "cancelled" | The saga survives outages without guessing (v1 §3.5) |
| D4 | v1 approval mode is **host CLI only**. TOTP plus check code and SHIP stay designed (§5.3) but ship later | Smallest thing that meets "a compromised UI can't apply"; still well under five minutes |
| D5 | DNS: on `example.com` the agent holds **no DNS write credential**. The zone's `*` record already points at the edge, so the DNS step is a check. Rigging writes records only in an **isolated automation subzone** that is its own Azure zone | Azure can't limit a role to record names, so a zone-wide CNAME right includes `_acme-challenge` delegation. Only a separate zone bounds what a stolen credential can do |
| D6 | Certificates: **check only**. The DSM wildcard is probed through the edge with the app's name as SNI. No ACME in v1 | The wildcard already covers every `*.example.com` name |
| D7 | **v1 always isolates**, and only wires projects whose compose files are on the host. Isolation uses a **compose override kept in the agent's protected state**, applied with a pinned, bundled `docker compose`. It **replaces** the service's networks (`!override`) and keeps only private bridge networks, **pins the image digest** from the approved plan, never builds or pulls, and **creates every container without starting it**, inspects it, then starts that exact container | "No file edited"; what was approved is exactly what runs, and nothing unapproved ever starts. A wiring that keeps the side door open is a different plan shape, so it waits (v1 §4.4) |
| D8 | Recipes in v1 are **only the built-in index**, in the `x-rigging` schema with nine fields | v1 wires existing apps; nothing else is needed |
| D9 | v1 **depends on HomePort** for a `gate.app.delete` plan op (HP-1), a returned, searchable `clientRef` on plans (HP-2), a per-app `identityHeaders` switch (HP-6) and plans shared across `rigging` tokens (HP-7), all **merged (HomePort d1d2395 and bc69860)** and contract-tested against the pinned HomePort release before the NAS pilot | Without HP-1, Unwire leaves a disabled gate app behind; without HP-2, a lost answer can't be recovered; without HP-7, a replaced token strands attempts |
| D10 | Rigging calls HomePort's API at `http://homeport:8080` on the `homeport` network, and uses HomePort's public address only for links. Rigging's UI stays **behind HomePort's gate** (app 23, `identityHeaders` off) and is **docked there through Dock 1.2.0 "gated docking"** (v1 §6.2; decided, Dock 1.2.0 merged in HomePort #187, 04e7342) | The gate is the second sign-in layer §13.3 asked for, and gated docking keeps it while Rigging lives inside HomePort |
| D11 | **Unwire restarts the app once.** The network attach and detach around it are live | One restart to budget and one to fail (v1 §7) |

## 2. The flow, with Immich

### 2.1 What the owner sees

1. **Apps** lists `immich` on the NAS as "not wired: reachable from the LAN on port 2283, bypassing the gate". The owner
   clicks **Wire**.
2. The form asks at most three things, filled in from the built-in index:

   | Question | Default for Immich | Choices |
   | --- | --- | --- |
   | Public name | `photos` . `example.com` | Any free name in a zone the host allows (from the agent's `host.facts`) |
   | Who gets in | **Anyone; Immich asks for its own sign-in** (so the mobile app works) | Anyone (app's own sign-in) → `open`; People signed in to HomePort, from group *X* → `gate`; Only my home network → `lan-only`; Admins only → `gate`, group 0 (the last three need HP-6, v1 §6.1) |
   | Tab | Yes, in **Photos** | No tab; or a category (existing, or a new one Rigging owns) |

   The plan always closes the side door (D7) and says so: "LAN apps using `192.168.1.10:2283` will need the new
   address". **Health check** (on) is the one option under the plan.
3. Rigging renders the plan (v1 §3.6 shows the text). The form checks first, so most mistakes never reach a plan: the
   name isn't protected, isn't already a gate app, and isn't claimed by a DSM rule (v1 §2.3); in a `wildcard` zone it
   resolves to the edge, and in a `records` zone it has no record yet or only one Rigging owns (v1 §4.2); the edge's
   certificate covers the name (`cert.status`, refused otherwise, since v1 issues none); the project's compose files
   are on the host, its image has a registry digest, and every network it keeps is a private bridge (otherwise
   `wire.not-adoptable` or `wire.lan-network`).
4. **Approvals panel** (v1 §6.2), two numbered cards:
   1. *On nas:* `sudo docker exec -it rigging-agent rigging-agent plans approve rp_4F7K` with the plan's short
      code `9C1E-77AB`. The CLI prints the whole plan from the agent's own copy, the owner types `approve`, and phase A runs
      (seconds, no restart).
   2. *In HomePort:* appears when phase A is done. "Open HomePort's approval page" (HomePort's public address, top
      level, new tab). HomePort shows the real before and after, marks the new gate app High, and asks for a fresh TOTP.
5. Rigging watches HomePort's plan. When it reads `applied`, the agent runs its readiness check, then phase B:
   recreate `immich-server` without the published port. About 30 seconds of Immich downtime, said in the plan.
6. **Verify** ticks green (v1 §3.6). The app row says **wired**.

### 2.2 What happens underneath

The control plane offers the canonical plan to the agent, which checks it against the host and keeps its own copy.
After the host approval the agent runs phase A and holds; Rigging records the HomePort attempt, POSTs HomePort's
part to `http://homeport:8080` and polls it (v1 §3.5). When it reads `applied`, the agent runs its readiness check and
phase B, and Rigging reads HomePort's items back (v1 §3.6).

### 2.3 The edge on a Synology NAS

DSM terminates TLS with the `*.example.com` wildcard and a custom catch-all (`http.homeport_edge.conf`) sends every
name without an exact DSM rule to HomePort's gate, which answers 404 for host names it doesn't know. Rigging never
writes DSM. Consequences:

- A name that still has an exact DSM rule (today `immich.example.com` has one) wins over the catch-all, so a gate route
  for it would never be reached. The form's **edge probe** asks the agent to fetch the name through the edge; if the
  answer isn't HomePort's unknown-host 404, the form says "a DSM rule claims this name; remove it in DSM or pick
  another". That's why the default is `photos`.
- `ship.example.com` (and `homepage`, `www`, the apex) are on the zone's **protect** list in `policy.yaml`. The agent
  refuses steps for them and the control plane refuses to plan them. HomePort's approval guards its own part; v1 §9
  asks HomePort for a "never proxy" list too.

### 2.4 Rigging on the NAS today

Rigging v0 runs read-only from `/path/to/docker/rigging`, behind HomePort's gate at `rigging.example.com` (gate app
23). Its agent reads Docker through a **GET-only wollomatic socket proxy**, never `docker.sock`. v1's write operations
need a write path, and that's the owner's call (v1 §10, question 5):

| Option | What it gives | What it doesn't |
| --- | --- | --- |
| **Widen the proxy's allowlist to exactly v1's calls** (container create, start, stop, rename and remove; network create, connect, disconnect and remove; the reads Compose needs, plus `GET /system/df?type=volume` for volume sizes). Still refused: exec, build, image pull and push, volume create, plugins, swarm, secrets | One Docker path; a second layer outside the agent that enforces "no pull, no build, no exec" even if the agent has a bug | A path and method filter can't read request bodies, so it can't refuse a privileged create. The agent's §5.4 checks stay the real guard |
| A separate narrow write path (a second, tiny process holding the socket, reached by the agent over a Unix socket, offering only v1's operations) | The read path stays GET-only | More tier-0 code to write, review and update, which is exactly what the agent already is |
| The real socket for the agent (the §4.1 layout) | Simplest | Drops the outside layer |

The Library design (`docs/design-library.md` §1.1) later adds image pull, by digest only, and volume create to this
path, used only by its install and update plans. That's a Library addition, not v1: Wire, Unwire and every undo still
never pull.

Until the owner picks, the agent reports in `host.facts` which write calls its Docker path allows, and Rigging shows
"writes not available on this host" rather than failing halfway through a plan.

**Direct routing on the NAS (what it means for the Immich milestone).** The NAS runs Docker Engine 24.0.2 with
`bridge-nf-call-iptables` on, which doesn't stop a LAN client from routing straight to a container's address (v1 §4.1,
adoption check 4). Synology's Container Manager stays on Engine 24.0.2 for good, DSM 7.4 included, so this is the
NAS's permanent setup, not a stopgap. **Wiring Immich on the NAS needs a host firewall rule first**, or the agent
refuses with `wire.host-not-isolating`. Rigging **generates, explains and verifies** the rule and never writes it:
`rigging-agent firewall plan` builds it from the live Docker networks and interfaces, so it matches this host rather
than a guess. For the NAS today it comes out like this:

```sh
# Manual root step, after a backup. Rigging prints this; it never changes the host firewall itself.
# The shape only, with lines elided below: apply the script `rigging-agent firewall plan` prints, never this one.
set -eu
NEW="RIGGING-DIRECT-$(date +%s)"     # a fresh chain: the old one keeps protecting until the switch below
iptables -t raw -N "$NEW"
iptables -t raw -A "$NEW" -m addrtype --dst-type LOCAL -j RETURN       # the host's own addresses, bridge gateways too
iptables -t raw -A "$NEW" -d 172.26.0.0/16 -i docker-1a2b3c4d -j RETURN  # immich_default, from its own bridge only
iptables -t raw -A "$NEW" -d 172.26.0.0/16 -j DROP
iptables -t raw -A "$NEW" -d 172.17.0.0/16 -i docker0 -j RETURN         # bridge
iptables -t raw -A "$NEW" -d 172.17.0.0/16 -j DROP
#   ...the same pair for every other network, each with its real bridge name as generated: ship_ship
#   (172.16.5.0/24), homeport (10.20.80.0/24), arcane-internal (10.20.81.0/24), runner_bridge (172.72.0.0/16)
#   and vpn_bridge (172.10.0.0/16), both in public address space (#42), vpn_bridge2 (172.12.0.0/24), and each
#   192.168.x.0/20 compose default
n=0; while [ $n -le 15 ]; do                                            # subnetPool: one exact line per /24, all 16
  iptables -t raw -A "$NEW" -d "10.20.$((96 + n)).0/24" -i "rg-s$n" -j RETURN; n=$((n + 1))
done
iptables -t raw -A "$NEW" -d 10.20.96.0/20 -j DROP
iptables -t raw -I PREROUTING 1 -j "$NEW"                                # switch the new chain on first...
for OLD in $(iptables -t raw -S PREROUTING | sed -n 's/^-A PREROUTING -j \(RIGGING-DIRECT[^ ]*\)$/\1/p'); do
  [ "$OLD" = "$NEW" ] || { iptables -t raw -D PREROUTING -j "$OLD"; iptables -t raw -F "$OLD"; iptables -t raw -X "$OLD"; }
done                                                                     # ...then remove the old one
```

- **No gap when it's re-run.** The script builds a new chain while the old one stays in force, switches the new one
  on, and only then removes the old. With `set -eu`, a failure part way leaves the old protection (and at worst an
  unused half-built chain) in place, never a flushed one, and the evidence shows which chain is live.

- **Why raw `PREROUTING`.** It runs before NAT and before every filter chain. A packet to a published port is still
  addressed to the NAS (`192.168.1.10`) there, so published ports keep working, and a reply to a container's own
  outgoing connection is still addressed to the NAS too, so it isn't caught. Only packets addressed **directly** to a
  container subnet that arrive from outside Docker's bridges are dropped. The `DOCKER-USER` alternative was rejected:
  on Synology, FORWARD passes through `DEFAULT_FORWARD` first, so an earlier accept there could skip it, and a
  `! --ctstate DNAT` drop also catches replies to the containers' own outgoing connections unless it's limited to new
  connections.
- **Why "only from its own bridge" rather than "from the LAN interface" or "from any Docker bridge".** Traffic between
  containers on a network (gate to app, app to database) arrives on that network's bridge, so it returns untouched, and
  traffic to one of the host's own addresses (a bridge gateway, say, for `host.docker.internal`) returns on the `LOCAL`
  line. Anything else addressed to a container is dropped: from the LAN port, an Open vSwitch port or a VPN server's
  interface, and also **from a different Docker bridge**. Docker's own inter-bridge isolation lives in FORWARD rules
  that Synology's `DEFAULT_FORWARD` runs ahead of, so the raw rule doesn't rely on it: a published proxy on an unrelated
  network can't reach the app's address. The generator takes each network's bridge name from the live interfaces
  (`docker0` and `docker-<8hex>` here, `br-<12hex>` on most other hosts) and writes exact names, never a pattern.
  **Rigging's own pool** works the same way: every network Rigging creates in `subnetPool` (in v1, each
  `rigging-<app>`) takes its own /24 and the bridge name `rg-s<n>` through `com.docker.network.bridge.name`, where
  `n` is that /24's index in the pool (`rg-s7` for the eighth). The agent records it in the wiring record, refuses an
  index already in use and checks the bridge really got the name. The pool's lines are written once for every /24, so
  the rule changes only when the pool does, and the generator refuses any interface named `rg-s*` that isn't the
  bridge recorded for its /24. So one wired app's containers can't reach another app's network, its database included,
  which on Synology only this rule enforces. The evidence check (v1 §4.1, check 4) applies the same tests to the live
  interfaces.
- **Guards in the generator.** It refuses a subnet that contains an address of the host's **non-Docker** interfaces
  (LAN, Open vSwitch, VPN server, VM bridges) or the default gateway's address, or overlaps a non-default route that
  leaves through one, such as the LAN (`192.168.0.0/24`), so the rule can't cut the NAS off. The default route itself
  is ignored (it overlaps everything). It also refuses a network with masquerading turned off
  (`com.docker.network.bridge.enable_ip_masquerade=false`), since replies to its containers would come back addressed
  to them and be dropped. Anything that reaches a container by its address from outside its own network (a VM on the
  NAS, or a container on another network) stops working, so check for that before applying. New networks need the
  rule regenerated; `rigging-<app>` networks come from `subnetPool`, which the rule already covers.
- **Keeping it.** A DSM boot-up task (root) re-applies the generated script, and a 5-minute task writes the evidence
  (v1 §4.1, check 4). Which OwnWaters app owns host firewall rules in the long run is for the OwnWaters chat to
  decide; v1 only prints them. The two bridges in public address space (`172.72.0.0/16`, `172.10.0.0/16`) are a
  separate exposure-audit finding, #42.

## 3. The plan model

### 3.1 One plan, three phases

A Rigging plan is canonical JSON (RFC 8785), hashed with SHA-256, as in §5.1. v1 adds phases, a HomePort part, and
the exact image and Compose version it will run with:

```jsonc
{ "v": 1, "id": "rp_4F7K...", "kind": "wire", "host": "h_7Q2K", "app": "compose:immich",
  "created": "2026-12-22T18:40:00Z", "expires": "2026-12-22T19:10:00Z",
  "basis": {                                   // what it was made against; checked again before every step
    "compose": "5.x.y (bundled, v5.5.0 or later, sha256 ...)",
    "containers": [ { "name": "immich_server", "id": "3f2a...", "configHash": "8d1c...",
                      "imageId": "sha256:9a0f...", "imageDigest": "ghcr.io/immich-app/immich-server@sha256:4b1d...",
                      "networks": [ { "name": "immich_default", "driver": "bridge", "options": "sha256:..." },
                                    { "name": "proxy", "driver": "bridge", "options": "sha256:..." } ],
                      "ports": [ "0.0.0.0:2283->2283/tcp" ] } ],
    "files": [ { "path": "/path/to/docker/immich/docker-compose.yml", "hmac": "..." },
               { "path": "/path/to/docker/immich/.env", "hmac": "..." } ],
    "dns": [ { "zone": "example.com", "name": "photos", "mode": "wildcard" } ] },
  "phases": [
    { "name": "A", "executor": "agent", "steps": [ ... ] },
    { "name": "HomePort", "executor": "homeport", "request": { "note": "rigging-plan rp_4F7K ...", "steps": [ ... ] } },
    { "name": "B", "executor": "agent", "ready": { "url": "https://photos.example.com/api/server/ping",
        "mode": "open" }, "steps": [ ... ] } ],
  "verify": [ ... ] }
```

- **File hashes are keyed** (HMAC with an agent-local key), so the control plane can tell a file changed but can't
  guess a short password in a small `.env` from its hash. No file content is ever in a plan.
- **The HomePort part is the exact request body** Rigging will POST. HomePort computes its own hash over what it
  stores; the person approves HomePort's part on HomePort's own page, so the hashes aren't compared.
- **The readiness check** (`ready`) is one request: `GET <health path>` to the policy's edge address with the app's
  name as SNI and `Host`, **`Accept: text/html`**, no cookies, no redirects followed. Asking as a browser matters: with
  `hostOnlyCookie` (always set, v1 §6.1) the gate answers a signed-out browser with a **handshake redirect**, and
  anything else with a bare `401` that the app could also send. Before the route exists, the name gets HomePort's
  unknown-host 404. Which answer counts depends on the mode and on the probe's **effective source**: the address
  HomePort sees after DSM, which the agent can't know (from a container it's usually a Docker address, not in the
  gate's LAN networks). So readiness accepts either column, and records which one it saw:

  | Mode for the health path | Seen as LAN | Seen as off-LAN |
  | --- | --- | --- |
  | `open`, or a public path | 2xx from the app | 2xx from the app |
  | `gate`, or a sign-in path | `302` to `<HomePort public URL>/gate/handshake?app=<gate app id>&state=...` | the same |
  | `lan` | 2xx from the app | the same `302` |
  | `lan-only` | 2xx from the app | `403` with the gate's "Only on the local network" page |

  `<gate app id>` is read back from `GET /gate/apps` by `ownerRef` and passed to the agent with the "applied" hint, so
  a redirect for another app doesn't count. It goes through HomePort, so it's **not independent evidence**: a
  compromised HomePort, DSM or DNS path (or a wrong id from the control plane) can answer it falsely. All that changes
  is when phase B, already approved, starts.

### 3.2 Risk

The four classes of §5.2 stay. Each step has one; the plan's class is the highest. For the Immich plan:

| Step | Executor | Rigging class | HomePort risk |
| --- | --- | --- | --- |
| Adopt the compose project | agent | Change | |
| DNS: `photos` covered by the `*` record, resolves to the edge (`wildcard` mode; in a `records` zone this is a tagged `dns.upsert`, class Wire, undone by `dns.delete`) | agent (check) | Read | |
| Certificate covers the name | agent (check) | Read | |
| Network `rigging-immich`, attach edge and app live | agent | Wire | |
| Gate app `photos.example.com`, mode `open` | HomePort | (shown) | High (new app, public: raises HomePort's alert) |
| Tab "Immich" in Photos | HomePort | (shown) | Normal (still approved: Rigging's token is plan-only) |
| Recreate `immich-server` with the pinned image, no published port, networks replaced | agent | Change (destructive, restarts the app) | |

### 3.3 Approval

- **v1: host CLI only** (`approval.mode: host-cli`, §5.3, §5.4). `plans approve <id>` talks to the running agent over
  a Unix socket in `/state/run/` (owner-only), prints every field the hash covers with control, bidi and invisible
  characters escaped (refusing plans that contain them in names, zones or images), shows the rendered override and the
  HomePort part under "then HomePort will be asked to:", and binds a single-use approval to the hash of what it
  printed. It shows the same short code as the UI so the owner knows they're looking at the right plan; the code proves
  nothing on its own.
- An approval expires 10 minutes after it's given if phase A hasn't started, and is used once.
- `plans show`, `plans list`, `plans reject` and `plans undo <id>` (roll back phase A from the journal, for when the
  control plane is gone) exist too. The control plane can't call any of them. `plans undo` obeys the outcome guard of
  v1 §3.5 **per attempt**. Attempts are **forward** (proposing HomePort's part) or **undo** (a HomePort undo plan).
  It rolls back phase A only if every forward attempt registered for the plan is confirmed not applied, or confirmed
  applied with a linked undo attempt confirmed applied, each from HomePort's own answer about that attempt (v1 §3.5).
  An unknown outcome on any of them refuses, saying which; phase A is safe to leave in place.
  Starting an undo, here or from the control plane, first journals a **fence**: from then on the agent refuses any
  registration of a forward attempt and won't start phase B, so the plan can't go on to be wired; undo attempts are
  still accepted, so Undo can finish. `plans undo` runs its guard and journals the fence in one step under the
  journal lock (the agent registers every attempt, so nothing can slip in between), so a refused `plans undo` leaves
  no fence. A fence set by Rigging's Undo is lifted only if, while **no** undo attempt for the plan has been applied,
  the latest one is refused or confirmed not applied. Once an undo attempt is applied or its outcome is unknown, the
  fence stays, and Undo retries.
- **Later:** TOTP plus check code (§5.3), then SHIP's plan approval, both per-host opt-ins in `policy.yaml`.

### 3.4 Clocks and drift

| Clock | Length | What happens at the end |
| --- | --- | --- |
| Plan waits for host approval | 30 minutes | `expired`; nothing ran; the agent forgets it |
| Rigging waits for HomePort's approval | 60 minutes (`Rigging:Plans:HomePortWait`) | Rigging asks HomePort to cancel and reads the plan back. The outcome follows v1 §3.5 |
| The agent's permission to start phase B | 2 hours after approval (`approval.holdFor`) | Phase B can't start under this approval any more. **Phase A stays**: the agent never rolls back on its own clock |
| HomePort plan | 24 hours (HomePort's) | HomePort marks it `expired`; Rigging reads that like any other status |

- **Before approval** the agent checks the basis when the plan is offered and again when it prints it. Any change
  (container recreated, image changed, a compose or `.env` file changed, the name taken) makes the plan `stale`.
- **Before every step** the agent checks that step's own precondition. A miss stops the phase and undoes it.
- **After apply**, drift is reported, never fixed silently: inventory, DNS reads where Rigging writes records, and
  HomePort's `GET /gate/apps` and `/tabs` filtered by `ownerRef` are compared with the wiring record. The one thing the
  agent restores by itself is **network attachment** the approved wiring already contains (v1 §4.3).

### 3.5 The saga: outcomes, records and recovery

Within HomePort, apply is all or nothing. DNS and Docker aren't transactional, so each agent step journals its undo,
and a failed step undoes the earlier steps of its phase in reverse order, with the plan's pinned image. Across the two
systems three rules hold:

1. **Phase A is safe to leave in place.** It adopts the project in the agent's state, checks DNS (or, in a `records`
   zone, adds a tagged record pointing at the edge, where HomePort answers 404 until the route exists) and attaches an
   internal network. It exposes nothing and breaks nothing, so whenever HomePort's outcome is unknown, it stays.
2. **Only a status read from HomePort settles HomePort's part.** No answer, a timeout, a lost answer or a 5xx is
   never taken as "cancelled".
3. **Phase A is rolled back only after a confirmed "can't apply any more"**: HomePort refused the plan when it was
   made, or a read shows `cancelled`, `rejected`, `expired` or `stale`.

Every saga ends in one of three **durable outcomes** for HomePort's part, recorded in Rigging's database and sent to
the agent's journal:

| Outcome | Means | What stays running | What happens next |
| --- | --- | --- | --- |
| **Not applied (confirmed)** | Creation refused, or a read shows `cancelled`, `rejected`, `expired` or `stale` | Phase A, until rolled back | The agent rolls back phase A → `rolled-back`. After `stale`, while phase B's permission lasts, the owner can choose **Propose HomePort's part again** instead (new attempt, no new host approval) |
| **Applied** | A read shows `applied` (with `planOnly: true`) | Phase A, plus HomePort's route and tab: the app works through the gate on the live network attach | Phase B, if its permission is still valid. Otherwise `parked`: Rigging offers **Finish wiring** (a phase-B-only plan, approved on the host) or **Undo** (a HomePort undo plan; the agent rolls back phase A only once a read shows that undo `applied`) |
| **Unknown, cleanup pending** | HomePort unreachable, an answer lost, or Rigging was down at the deadline. HomePort's plan may still be pending and could still be approved | Phase A. Possibly a pending HomePort plan | Rigging keeps the recovery record and retries "find, cancel, then read" with backoff (1 minute, up to 15) until a read settles it. The app row says "Wiring stuck: HomePort's answer unknown since 19:40". If nothing can settle it, it stays here (step 7 below) |

**Finding a plan again uses HP-2 and HP-7** (v1 §9; HP-2 merged in HomePort d1d2395, HP-7 in bc69860): a `clientRef`
set on create, returned on the plan, searchable with `GET /plans?clientRef=` (answering `{ "items": [...] }`, any
age), unique within its scope (a reuse is `409 plan.client-ref-exists` with `planId`), and kept forever, since
HomePort never deletes plans. With HP-7 the scope for plans from Rigging's service token is the owner `rigging`, not
the single token (v1 §3.7).

**Recovery records.** Rigging's `wiring_sagas` table holds, per plan: its id and hash, the saga state, and per HomePort
attempt its `clientRef` (`rg1/<plan id>/<attempt>`), its `Idempotency-Key`, the **scope it was sent in** (HomePort's API
address, a SHA-256 fingerprint of the token, never the token, and the plan's `createdByToken.id` when HomePort gives
one; it may be null), when it was first and last sent (the last written before each re-POST), HomePort's plan id once
known, the last status read and when. Each record is written **before** the external call it describes, so a crash
between "POST sent" and "answer stored" can be recovered. The agent keeps `/state/plans/<id>.json` (phase status,
approval expiry, registered attempts, fence, undo list) beside its journal.

**Attempts are registered with the agent first.** Each attempt has a kind, forward or undo, and its own `clientRef`
(`rg1/<plan id>/f<n>` or `rg1/<plan id>/u<n>`). Before a POST, Rigging sends the agent `plan.attempt` (plan, kind,
number, `clientRef`, HomePort address). The agent journals it as "outcome unknown" and acknowledges, signed.
Registering the same attempt again only records a new send time, and Rigging re-registers before **every** POST of
it, re-POSTs included. Once the plan is fenced (v1 §3.3) the agent refuses **any** registration of a forward attempt,
new or known, so the re-registration itself is the fence check; undo attempts are always accepted. Rigging records the
acknowledgement before it POSTs and never POSTs an attempt without one. Every `plan.outcome` names the attempt it
settles, and the agent applies it to that attempt only. So the agent always knows every attempt that might exist, an
undo can't race a new proposal, and an outcome for one attempt can't release another.

**Recovery only runs in the attempt's own scope.** HP-7 (merged, HomePort bc69860) shares plans made by any
`rigging`-owned token **except agent tokens** across all `rigging` tokens, revoked and expired ones included: lookups,
reads, `clientRef` uniqueness and cancelling (by any active `rigging` token). Rigging's token is a service token, so a
replaced token doesn't block recovery. What still does is a changed **HomePort address** (a moved or restored
HomePort): then steps 2 to 6 below don't run for that attempt, so no lookup that would miss it, **no re-POST** and
**no inference of absence from a lookup**, and the saga stays `homeport-unknown`. Against a HomePort older than
bc69860 (which Rigging doesn't support for v1), a token change would block recovery the same way.

**After a restart** Rigging:

1. loads every saga not in a terminal state;
2. for each attempt with a known HomePort id, reads `GET /plans/{id}` and applies the outcome rules;
3. for an attempt without a recorded acknowledgement, **re-registers it** with the agent first. If the agent refuses
   (a forward attempt on a fenced plan), and the agent never saw it, the attempt was never POSTed, since Rigging never
   POSTs without an acknowledgement, and it's settled as "not made";
4. for an attempt with no HomePort id, **looks it up** with `GET /plans?clientRef=`. Found: it records the id;
5. not found, and last sent **less than 24 hours ago** (HomePort's idempotency window): it re-registers the attempt
   with the agent, which is the fence check for a forward attempt. If that's acknowledged, it re-POSTs the same body
   with the same key and `clientRef`, and HomePort either replays the first answer, refuses a second plan with
   `409 plan.client-ref-exists` (Rigging records the `planId` it names), or creates the plan the lost request never
   stored. If it's refused, there's no re-POST; the attempt waits for the 24-hour mark and step 6. Undo attempts are
   never refused, so a lost undo POST is re-sent;
6. not found, and last sent **24 hours ago or more**: **no re-POST**, since a new request could create a second plan.
   Only the `clientRef` lookup counts now. Rigging calls HomePort directly on the `homeport` network (v1 §3.7), with no
   proxy that could hold a request, and gives up after 60 seconds, so a request HomePort hasn't stored a day later never
   will be. HP-2 stores the `clientRef` with the plan and HomePort never deletes plans, so "no plan with this
   `clientRef`" (in the attempt's own scope) means HomePort never stored the attempt: not applied (confirmed). If
   HomePort can't answer the lookup, the saga stays `homeport-unknown`. Should a plan with that `clientRef` ever turn
   up, Rigging cancels it while it's pending and raises an alert;
7. never infers "not applied" from a **replacement** attempt being refused or failing, from time passing alone, or from
   HomePort holding no items with this app's `ownerRef`: the agent's clock and expiry count aren't HomePort's, and a
   pending plan holds no items yet, nor does a delete whose answer was lost (Unwire). An attempt is settled only by
   HomePort's own answer about it (steps 2, 4 and 6), and no new **forward** attempt starts while an earlier one is
   unknown. A lasting `homeport-unknown` (HomePort unreachable, or its address changed) keeps phase A in place, which is
   safe; the plan page shows what Rigging can observe and why it's waiting, and once HomePort answers the lookup again,
   the ordinary outcomes and their Finish and Undo apply;
8. **sweeps orphans** by `clientRef`, not by listing: every `clientRef` Rigging ever sent is in its records, so any
   attempt still `pending` in HomePort whose saga has ended is cancelled and read back;
9. compares each agent's reported phase status with its records when the agent reconnects (for example phase A done
   but no HomePort attempt recorded: propose it, unless the plan is fenced).

**Saga states**, shared by WP1, WP2 and WP5 and settled before they start: `draft`, `queued`, `approved`, `phase-a`,
`holding`, `homeport-proposing`, `homeport-pending`, `homeport-unknown`, `phase-b`, `verifying`, `applied`, `parked`,
`rolling-back`, `rolled-back`, `failed`, `stale`, `expired`, `cancelled`.

Other failures:

| What goes wrong | Result |
| --- | --- |
| A phase A step fails | Phase A undone by the agent; `failed`, with the reason in words. No HomePort plan was made |
| The readiness check never passes after HomePort applied (for example a DSM rule wins) | Rigging shows the diagnosis while the agent holds; when phase B's permission lapses, `parked` (Finish or Undo, as above) |
| Phase B fails, or the agent's checks on it fail (before start: wrong image, wrong or LAN-addressable networks, ports still bound; after start: health down) | The agent undoes phase B back to the state after phase A, with the pinned image and a compensation override (v1 §4.1): the port is back **and** the network attach stays, so the gate route still works. `parked`, "isolation incomplete: the side door is still open", with **Finish** (retry phase B, host approval) or **Undo**. Rolling phase A back over a compensated container first restores the service from the user's files (create, inspect, start, as Unwire's restore), and `stack.release` then deletes the compensation override, so Undo leaves nothing behind either. Because that restore can't be approved anew, Undo checks its preconditions **before** proposing HomePort's undo (the user files' hash equals the adoption hash, the tag still resolves to the plan's image ID, and every named volume still passes the volume rule of v1 §4.1, check 3). If the files or the tag fail, Undo isn't offered and Rigging offers an Unwire plan instead, which shows the changed files or the image the tag now names and gets host approval for them (v1 §7). If only the volume rule fails, Undo shows `wire.empty-volume` and its fix instead (the compensated container keeps running, so the app can write to the volume) and is offered again once it passes. If the restore fails at any point after HomePort's undo (its precondition or the create), the compensated container keeps running and the app is listed under Leftovers with that same Unwire offer. The gate sends it no identity headers (v1 §6.1) |
| Agent offline mid-phase | On restart it reads its journal, checks each step's postcondition and finishes or undoes that phase |

### 3.6 What "applied" means

A wiring is **applied** only when all of these hold, and the app row shows which one is missing otherwise:

1. the agent's plan is applied (both phases), with its journal entries;
2. HomePort's plan was read as `applied`, with `planOnly: true`;
3. the agent's checks passed: the running container uses the pinned image ID, is on exactly the planned networks (all
   private bridges) and binds no host port; the old port is closed from the host's LAN address; the readiness check
   answers;
4. the other checks passed: the name resolves publicly to the edge (and, where Rigging writes records, `dns.list` shows
   the tagged record); the certificate covers the name for at least 14 more days; HomePort's `GET /gate/health` says
   `up` with a `statusCode` below 500 (Rigging's existing healthy classification: a 5xx is down, even when a gated
   readiness check only saw the handshake) and `served`; `GET /gate/apps` and `/tabs` read back the items with Rigging's
   `ownerRef` and the expected `whoGetsIn`.

Items 2 and 4 partly rest on HomePort's word. A compromised HomePort controls its own routes anyway; what it can't do
is make the agent run anything outside the approved plan.

The text form of the Immich plan, as the UI and the CLI show it:

```text
Wire Immich on nas          plan rp_4F7K  code 9C1E-77AB  expires 19:10  risk: Change (restarts Immich)
Made against: immich_server 3f2a (config 8d1c, image sha256:9a0f), 2 compose files, compose 5.x.y (bundled)

On nas (you approve on the host)
  1 = adopt     compose project immich (/path/to/docker/immich)
  2 ? dns       photos.example.com: covered by the * record, resolves to the edge (no change)
  3 ? cert      *.example.com covers photos.example.com, expires 2027-02-14 (check only)
  4 + network   rigging-immich (internal): homeport (edge), immich_server as rg-immich (no restart)
In HomePort (you approve in HomePort)
  5 + gate      photos.example.com -> http://rg-immich:2283, open: anyone, Immich asks for its own sign-in
  6 + tab       Immich in Photos, new window, seen by Users and above, ping http://rg-immich:2283/api/server/ping
Then on nas, once https://photos.example.com/api/server/ping answers through the gate (readiness only)
  7 ~ recreate  immich_server: image ghcr.io/immich-app/immich-server@sha256:4b1d (unchanged, no pull, no build)
                drop 0.0.0.0:2283->2283/tcp; networks exactly immich_default + rigging-immich, both private
                bridges (leaves proxy); created, inspected, then started (about 30 s)
  8 ? verify    image, networks, ports, port 2283 closed, DNS, certificate, gate health, HomePort read-back
```

### 3.7 Talking to HomePort

- **Addresses:** the API at `http://homeport:8080` (Rigging's control plane joins the `homeport` Docker network).
  HomePort answers as itself only on its `PublicUrl` host, loopback and the names in `HomePort__AdditionalHosts__0..n`,
  and any other host gets a 404, so **`homeport` must be listed there** (`HomePort__AdditionalHosts__0=homeport`;
  already set on the NAS). Test connection names that setting when it gets the 404. HomePort's **public** address is
  configured separately and used only for what a browser or the readiness check sees: approval links and the
  handshake redirect. Settings keeps both, and **Test connection** checks each.
- **Token:** a HomePort **service** token owned by `rigging` (never an agent token: HP-7 doesn't share agent-token
  plans across tokens) with `read`, `gate:read`, `config:plan` and (until HomePort changes it, v1 §9) `gate:write`.
  Never `config:apply`. **Every** plan answer is checked: if `planOnly` isn't `true`, Rigging cancels the plan, stops
  using the token and raises an alert.
- **Create:** `POST /api/admin/v1/plans` with the attempt's `clientRef` (HP-2) and `Idempotency-Key`; retries and
  recovery follow v1 §3.5.
- **Status:** poll `GET /plans/{id}` every 5 seconds while someone has the plan open in Rigging, every 30 seconds
  otherwise, honouring `Retry-After` on 429, until a terminal status. Each status change is audited.
- **Owners:** `owner` is never sent. Every created item carries `ownerRef: rg1/<host id>/<app id>` (under 100
  printable characters). A category Rigging creates carries `rg1/category`; Unwire deletes it only when it's empty.
- **Errors** are turned into Rigging's own sentences by `code` (the v0 table, plus `plan.*`, `precondition-failed` and
  the `step` number), never by repeating HomePort's text.

## 4. New agent operations

### 4.1 The minimum set

Every write runs only as a step of a plan this agent approved, re-checks its precondition, journals its before and
after, and is idempotent (running it again with the same arguments changes nothing). Reads can be called by the control
plane at any time, as in v0.

| Operation | Kind | Arguments | Guards | Idempotency and undo |
| --- | --- | --- | --- | --- |
| `host.facts` (extended) | Read | | Adds a **policy summary**: zones and their modes, protected names, edge containers, approval mode, bundled Compose version, lock state. No secret paths | |
| `dns.resolve` | Read | `name` | Name in an allowed zone. Public lookup, compared with the zone's edge target | Returns the addresses and `matchesEdge` |
| `dns.list` | Read | `zone` | Only zones in `records` mode. Returns name, type, TTL, target and the `rigging` tag | |
| `dns.upsert` | Write (Wire) | `zone`, `name`, `type` (`CNAME`, or `A` where policy allows), `target`, `ttl`, `tag` | Zone in `records` mode; type allowed; name not protected; target is the zone's edge target; record set absent (`If-None-Match: *`) or carrying this app's tag (`If-Match` its ETag) | Same values: no write. Undo: delete it, or put back the old values |
| `dns.delete` | Write (Change) | `zone`, `name`, `type`, `tag` | As above, and the record must carry exactly this tag | Already gone: success. Undo: recreate from the journal |
| `cert.status` (extended) | Read | `name`, optional `minDays` | Probes the **edge address from policy** with the name as SNI; name in an allowed zone | Returns issuer, names, expiry, `covers` |
| `probe.http` | Read | `url`, `expect` | Host in an allowed zone, connecting to the policy's edge address with that SNI; or, for standalone health (v1 §12), an app's published port on this host's own LAN addresses. No redirects followed; returns the status code and whether it matched, never headers or body | |
| `probe.port` | Read | `port` | Only this host's own LAN addresses (from policy) | Returns open or closed |
| `stack.adopt` | Write (Change) | `project` | Compose files on the host, inside an allowed root; every service passes the §5.4 mount and risk checks on the fully resolved config; the **adoption checks** below pass | Records the project, its file HMACs, the service's config hash and each service's image ID and digest. Undo: release |
| `stack.release` | Write (Change) | `project` | Only that the project is adopted and this plan owns its wiring: forgetting a project widens nothing, so later changes to it can't strand an Unwire | Forgets the project and deletes its override files (the wiring override and any compensation override). Already forgotten: success |
| `network.attach`, `network.detach` | Write (Wire) | `app`, `service`, `alias` | Creates or removes `rigging-<app>` (labelled, `internal`: edge-to-app traffic only, bridge `rg-s<n>` on its own /24, v1 §2.4); connects only the policy's **edge containers** and the named service of an adopted project | Already in place: no change. **Undo reverses only what this step journaled it changed**: Unwire's phase A attach, which only connects the restored container to the existing network, undoes as a disconnect of that container, leaving the network and the edge's endpoint alone |
| `stack.isolate`, `stack.restore` | Write (Change) | `project`, `service`, `networks` (the exact list) | Adopted projects only; the image must have a registry digest that is present locally and matches the plan's image ID; no `network_mode`; every kept network a private bridge (below); the rendered result passes policy; refuses if the basis moved. `restore` recreates from the user's own files only if the tag still resolves locally to the plan's image ID and every named volume it mounts already exists and isn't empty, checked just before the create (v1 §7) | Same override hash and container state: no recreate. Undo of `restore` recreates under the override the journal recorded before the step (the wiring override, or the compensation override when Unwire started from `parked`), with that override's pinned digest, inspected against the journal's image ID; if the restore changed the image and its container started, with the Unwire plan's digest instead, inspected against the plan's image ID, so a newer image that may have migrated data is never downgraded (v1 §7). Undo of Wire's `isolate` uses a **compensation override** in the agent's state: the same pinned digest, no pull or build, the original port bindings, and every network the journal recorded before phase B (the original ones, shared ones such as `proxy` included) plus `rigging-<app>` (with its alias), so it returns exactly to the state after phase A without depending on a tag. Every recreate is create, inspect, start (below) |

**Writable layers first (#3).** Keeping volumes doesn't make a recreate or remove reversible when an app keeps data in
its container's writable layer. So whenever a plan is made with a step that recreates or removes a container
(`stack.isolate`, `stack.restore`, adoption with relabelling, `stack.remove`), the control plane reads
`inventory.writable` (design.md §4.3) and the plan shows what each container keeps there. A plan where any container
keeps data, or where Docker couldn't say, is **refused by default** with that reason, and offers one choice to go
ahead anyway, which becomes part of the plan and so of its hash. The agent checks again just before the step, and
refuses unless the plan says to go ahead. Redeploy, which runs outside the plan model, already works this way: its
confirmation shows the check and offers "Redeploy anyway". Snapshotting the layer first (`docker commit` to a local image kept until Unwire) isn't
offered: it's a Docker write, and the agent's Docker client only sends GETs.

`stack.isolate` writes `/state/overrides/<project>.yaml` (protected, owner-only) and recreates the service in three
moves (see "Create, inspect, start" below), the first being the bundled Compose's `docker compose -p <project> -f
<the project's files> -f <override> up --no-start --no-deps --pull never --no-build <service>`. For Immich:

```yaml
services:
  immich-server:
    image: ghcr.io/immich-app/immich-server@sha256:4b1d...   # the digest the plan approved, never the tag
    pull_policy: never
    build: !reset null
    ports: !reset []
    networks: !override                                      # replaces the mapping; without it Compose merges
      default: {}                                            # the project's own network, as found
      rigging-immich: { aliases: [ rg-immich ] }
    labels: { io.rigging.managed: "true", io.rigging.app: immich, io.rigging.plan: 9c1e77ab... }
networks:
  default: !override { name: immich_default, external: true }   # exists already: Compose never rebuilds it
  rigging-immich: { external: true }
```

- **Networks.** Compose merges `networks` mappings, so a plain override would keep a shared network such as `proxy`.
  `!override` replaces the whole mapping with the plan's exact list: the project's own networks plus
  `rigging-<app>`. Networks the service shares with containers of other projects are listed in the plan as "leaves",
  as §8's isolation rule says.
- **Only private bridges are kept.** Being on the planned networks isn't enough: a project's own `macvlan` or `ipvlan`
  network gives the service its own LAN address, a side door with no published port. So every network the service
  keeps is checked by its driver and settings, at adoption (recorded in the basis), at render and on the created
  container. v1 accepts only driver `bridge` with the default `nat` gateway mode and IPv6 off; it refuses `macvlan`,
  `ipvlan`, `host`, `overlay`, other drivers, `routed` or `nat-unprotected` gateway modes and IPv6-enabled networks.
  A refused network means the app can't be wired (`wire.lan-network`); Rigging never claims isolation for it.
- **Adoption checks.** Each runs at adoption and again before each step that creates or claims isolation (Wire's
  phases, Finish, Re-apply); each failure refuses with a reason and a fix, and each input goes into the basis. For
  Unwire and every rollback, checks 2 and 4 are **reported but never gate**: they protect isolation, and Unwire
  restores the original exposure on purpose, so a publisher on `proxy` or stale firewall evidence can't strand an
  Unwire halfway. Check 1's target half and check 3 still gate, and create, inspect, start (below) still checks every
  recreate:
  1. **Reproducible recreate.** The agent runs its exact Compose invocation (bundled Compose, the project's files,
     `.env` and every `env_file`, `--project-directory`, and an **empty environment**, so no shell variable leaks in)
     as `config --hash <service>`. It checks two things, separately:
     - **the running state.** For steps that create or claim isolation (Wire, Finish, Re-apply), the running
       container's `com.docker.compose.config-hash` label must equal either the hash the agent recorded when it last
       created that container (wired, or compensated after a failed phase B) or the hash re-derived from today's
       user files alone (before Wire, or after someone recreated it without the override, §4.3). Anything else is a
       configuration nobody can reproduce, and those steps refuse. For **Unwire and every rollback**, a mismatch is
       reported but never gates: they rebuild from a target they check on its own (next), so an edit to the owner's
       files, an out-of-band recreate or a mid-saga state never blocks getting out;
     - **each recreate's target on its own**: Wire's (and Finish's or Re-apply's) target is files plus the new
       override; a compensation's is files plus the compensation override; Unwire's restore target is the user's
       files alone, whose hash must equal the one recorded at adoption (or the one the Unwire plan shows, if the owner
       changed his files since). The agent records the hash of every container it creates.

     A mismatch (a value that came from a shell when it was started, or a different Compose's hash) refuses
     (`wire.not-reproducible`: "put the value in the project's `.env`, recreate it once, then try again"). Every
     consumed env file (`.env` and each `env_file`) is HMACed into the basis and watched for drift. So undo and
     Unwire, from the same files, give back the same service.
  2. **No ingress except through the gate.** The agent walks the **whole reachable component**, starting from the
     app's **approved attachments for the phase** (before phase B and after it: the project networks it keeps plus
     `rigging-<app>`; never a network the plan removes, such as `proxy`, so a publisher there can't block the
     isolation that removes it). From each container it reaches, it follows **every** configured network, running
     or stopped, then every network those containers are on, and so on, stopping only at the policy's edge containers
     (the gate, which is the one allowed way in). It also checks every service in the project's resolved config,
     with **all profiles** included, so a service that hasn't been created yet counts. Every network in the
     component must pass the private-bridge rule above (no `macvlan`, `ipvlan`, `host` or other drivers), and **no
     container or service other than the app** may publish a port, use host networking or share another container's
     network namespace outside the component. Otherwise any of them could carry traffic to the app around the gate
     (an nginx publishing 8080 to `immich-server` over `immich_default`, or a sibling that also has a `macvlan`
     address). v1 refuses (`wire.sibling-ingress`, naming the container and the way in) rather than isolating others
     too. **The app itself** is checked against its phase-specific state instead: its actual attachments and port
     bindings, and its effective config, must match what the approved plan says for that moment (its original
     ports before phase B, none after, the restored ones during Unwire and compensation). The walk runs again before
     and after phase B and on every Docker event that touches the component (a container created or started, a
     network connected), reporting any new way in as "side door" drift. It can't see a tunnel a container opens
     outward (cloudflared, Tailscale Funnel, frp); v1 refuses known tunnel images in the component and says that
     others aren't detected.
  3. **Nothing a plain Engine start would miss, and no network Compose would rebuild**, on the service Rigging
     recreates (`wire.not-adoptable` otherwise):
     - no anonymous volumes (including ones from the image's `VOLUME`): a recreate's undo can't be sure to get them
       back. Immich's server has none;
     - every named volume it mounts is mounted `nocopy` in the files or provably holds data: listed by
       `GET /system/df?type=volume` with `UsageData.Size` above 0. Docker copies an image's files into an empty named
       volume at create, before any inspection. A volume `df` doesn't measure (another driver, or a `local` one with
       `driver_opts`, such as a Synology bind volume) can't be proven and refuses. Otherwise `wire.empty-volume`, with
       the fix: mark it `nocopy`, or, for a measured volume, let the app write to it first. Checked at adoption and
       before every recreate **by tag** (Unwire's restore and parked Undo's); every other recreate names a digest, so
       it can only copy the approved image's own files, and skips it;
     - no `pre_start`, `post_start` or `pre_stop` hooks, and no `configs` or `secrets` that Compose injects inline or
       from the environment, because the agent starts the created container by its id (below), which skips what
       Compose does around its own start, and Compose runs `pre_stop` during a recreate before any inspection.
       File-backed configs and secrets are bind mounts and are fine. Contract-tested;
     - no published port whose host port Docker picks (`"2283"` or a range): Unwire and undo must restore exact
       bindings, and a reallocated port can't match. The same check applies to an edited Unwire target;
     - nothing else that shares the service's namespaces (`network_mode`, `ipc` or `pid` set to `service:<it>` or
       `container:<it>`), in any container, running or stopped, or any service in any profile: recreating the service
       alone would leave those pointing at a removed container;
     - every project network it keeps must already exist and match what the files declare (driver, options, IPAM,
       `internal`), and the agent's overrides declare each of them `external` by its exact name. So Compose never
       recreates a network, which would stop sibling containers outside any approved step; a difference is shown as
       drift (`wire.network-drift`), never applied. Unwire's restore runs from the user's files without an override,
       so its precondition re-checks the networks and the files' hash just before the invocation.
  4. **The host blocks direct routing to container addresses**, shown by evidence, never assumed from a version. Without
     protection, a LAN client with a route to a bridge subnet can reach `<container IP>:2283` directly, published or
     not. Engine 28 blocks that by default, but `iptables: false`, `allow-direct-routing` or a command-line flag can
     turn it off, so a version check proves nothing. The agent accepts a host only when **host evidence** shows an
     effective drop: a root task writes `iptables-save -t raw`, the boot id and the time every 5 minutes into the
     evidence folder (`docker.hostEvidence`, v1 §5), and the agent requires it to be from this boot, under 10 minutes
     old, to show the jump to a `RIGGING-DIRECT*` chain ahead of any other raw `PREROUTING` rule that could accept those
     packets, to exempt only the host's own addresses (`addrtype LOCAL`) and, for each subnet, that network's own bridge
     (for the pool, one exact line per /24 with its recorded `rg-s<n>` bridge, and no other interface named `rg-s*`, v1
     §2.4), and to drop **every subnet in the component check 2 walked**, not only the app's own (Rigging's generated
     chain of v1 §2.4, or Engine 28's own drops if they cover them). Otherwise `wire.host-not-isolating`, with the fix.
     Evidence that later goes missing, stale or not covering raises `io.rigging.firewall.unverified.v1`, a **direct +
     Logbook** alert (v1 §12). The host itself, and containers with host networking (a policy exception such as
     Jellyfin), can still reach container addresses; they count as the host.

     The **evidence folder** is a protected path like the agent's state and the secrets root (§5.4): no app mount at,
     inside or above it, checked by file identity, so aliases don't help. The agent mounts it read-only and checks
     the file and its folder are owned by root and not writable by anyone else. Said plainly: an agent that can
     write to Docker is root-equivalent and could forge this file, so the evidence guards against mistakes (a rule
     that was never applied, or lost at a reboot), not against a compromised agent.
- **Compose version.** The agent image bundles one pinned Compose release, **v5.5.0 or later**: `!override` and
  `!reset` need 2.24.4, and v5.5.0 is the first release with docker/compose#14002, which makes `config --hash` resolve
  `env_file` the way container creation does (docker/compose#14001; 2.22.0 to 5.4.x hash it unresolved). The binary
  is checksum-verified at build, reported in `host.facts` and put in the plan's basis; the host's Compose is never
  used. A contract test checks `config --hash` equals the label for a service using `.env` interpolation, an
  `env_file`, both, and none, all under an empty environment. If the NAS's own Compose turns out to hash differently,
  every adoption there refuses, and the pilot shows it first.
- **Compose can't exec, whatever the files say.** Compose never talks to Docker directly: the agent points it at a
  filter of its own (in front of whichever v1 §2.4 write path the host uses). It refuses exec, build and pull with 403,
  and forwards a container create only under the one name the step expects and only when the request body's image and
  full mount set (built from `HostConfig.Mounts`, `Binds`, `VolumesFrom`, `Tmpfs` and `Config.Volumes`: every source,
  target, type and `nocopy`) equal the target the agent resolved at the check. Docker copies image files into an empty
  volume during the create, so a mount added to the files in that window is refused before it reaches Docker, not found
  by the later inspection. A create with a mount field the filter doesn't know is refused. So a hook added to the owner's
  files between the check and the invocation can't run: a `pre_stop` exec is refused even in the old container, and a
  `pre_start` hook's runner container is never created. The invocation fails and the step is undone as for any failure.
  Afterwards the agent also lists the project's containers, and anything it didn't expect counts as a failure and is
  removed with its anonymous volumes. A test inserts each kind of hook, and a new mount of an empty external volume over
  a populated image folder (long and short syntax, and a short-syntax bind), in that window and sees no exec, no extra
  container and no create reach Docker, and no canary file in the volume.
- **Image.** The plan records the running container's image ID and its registry digest. The override names the digest,
  so a tag that moves between approval and execution changes nothing. With no pull and no build, a pruned image makes
  the step fail (and undo) rather than fetch something new. An image with no registry digest (built locally) can't be
  wired in v1 (`wire.not-adoptable`).
- **Create, inspect, start.** Every recreate (Wire, Unwire and every undo) is `up --no-start`, then an inspection of
  the created, never-started container against **that operation's approved target state** and the §5.4 mount and
  risk checks, then a start of **that container by its id**:

  | Recreate | Image ID | Networks | Published ports |
  | --- | --- | --- | --- |
  | Wire (`stack.isolate`) | the plan's | the plan's list, all private bridges | none |
  | Unwire (`stack.restore`) | the plan's | the ones the Unwire plan shows and approves (recorded at adoption, or from the owner's files if they changed them since) | exactly the bindings the Unwire plan shows and approves (recorded at adoption, or from the owner's files if they changed them since) |
  | Undo of Wire's isolate (compensation override) | the plan's | as the journal recorded before the step: every original network, shared ones included, plus `rigging-<app>` | as the journal recorded before the step (the original bindings) |
  | Undo of Unwire's restore | the journal's (the image it ran before the restore), unless the restore changed it and its container started: then the Unwire plan's, pinned by digest, never the older one | as the journal recorded before the step (the override it ran under, so `rigging-<app>` included) | as the journal recorded before the step (none if wired, the original bindings if parked) |

  For that last row, the rest of the configuration comes from the owner's files **as they are now**, because Compose
  rereads them: if the Unwire plan showed changed files, its undo brings back the old override and the row's image with
  his current files, the inspection target is resolved from exactly that, and the Unwire plan says so before approval.

  Before the start, the agent also compares the created container's **full effective configuration** (command,
  entrypoint, environment, user, working directory, labels including `com.docker.compose.config-hash`, mounts,
  capabilities, devices, security options, restart policy) with a target it resolved at the check and bound to the
  plan by hash. Compose rereads the user's files at create time, so an edit in between (a changed `command` or
  `environment`) shows up here even when image, networks, ports and mounts still match. Environment values are
  compared on the host only; the plan and journal carry their hash, never the values. The same holds for every
  undo.

  This is v1's only start path. The Library's path through a container manager (Arcane) can't create without starting,
  so it checks right after start instead and brings the project down on any difference (Library §4.2).

  Any difference removes the created container unstarted and undoes the step, so no unapproved configuration or
  image's entrypoint ever runs. An undo that fails its own check stops with an alert instead of starting anything.
  Health is checked after start.

### 4.2 DNS rights, credentials and audit

Azure RBAC grants per zone and per record **type**, not per name. A role with CNAME write on `example.com` could add
`_acme-challenge.<anything>` CNAMEs, delegating DNS-01 validation and so certificate issuance for those names to
whoever holds it. The agent's protected-name list stops a compromised **control plane**; it can't stop a thief using
the credential directly. The choices:

| Option | Bounds a stolen credential | Cost |
| --- | --- | --- |
| Per-record-set role assignments | To the assigned names | Each record set must exist before it's assigned, so every new app needs a person with zone rights first |
| **Isolated automation subzone** (its own Azure zone, delegated by NS records, the role assigned on it only) | **To names under the subzone** | Names live under the subzone; the main wildcard certificate doesn't cover them |
| Zone-wide CNAME role, risk accepted | Not at all, within the zone | Nothing |

**Recommended:**

- **On `example.com`, `wildcard` mode: no DNS credential at all.** The `*` record already sends every name to the edge,
  so the DNS step is `dns.resolve`, a check. There is nothing to clean up on Unwire.
- **Rigging writes records only in `records`-mode zones, and the setup guide makes those isolated subzones.** For
  this setup, an optional `lab.example.com` zone proves the Azure path for real (`rigging-agent dns selftest`: upsert,
  list, delete a tagged record, and confirm the guards refuse). The `*.example.com` certificate doesn't cover names
  under it, so until a covering certificate exists (say `*.lab.example.com` in DSM), the form refuses to wire apps
  there and the lab zone serves `dns selftest` only. Its credential (`/state/secrets/azure-dns-lab/`,
  certificate preferred, mode 0400) is sent only to `login.microsoftonline.com` and `management.azure.com`, and
  Azure's error bodies are reduced to a code before they reach any log or result. In such a zone the record is a
  **phase A step** (`dns.upsert`, undone by `dns.delete` if the phase or the saga rolls back), and verification checks
  it with `dns.list` and a lookup at the zone's own name servers; a public resolver that cached the name's absence
  can lag by the zone's negative TTL, so that part is a retried warning, not a failure. Readiness doesn't wait for
  DNS: it connects to the edge address directly.
- **Defence in depth** worth doing anyway: a CAA record on `example.com` with `accounturi` naming the certbot
  account. Honest context: `azure.ini` on the NAS already holds zone-contributor rights on both zones, so root on the
  NAS has more DNS power than anything in this design.

**Journal and mounts:** `/state/journal/` gets one JSON line per step start and finish (plan hash, step, op,
non-secret arguments, before and after, result), also sent as signed events. The v1 agent adds `/:/host:ro` (§5.4) and
each allowed root read-only **at its host path**, so Compose resolves relative paths as the host would; it refuses to
start if they don't match `policy.yaml`.

### 4.3 Keeping approved state true

The agent watches Docker events (it already re-checks mounts on start, §5.4). When an edge container or a wired
service is recreated by someone else (a HomePort update, `docker compose up` without the override), it **reconnects
it to its `rigging-<app>` network**, because the approved wiring already says so and it widens nothing. It **never**
removes ports or networks on its own: a reopened side door is reported as drift with a "Re-apply" plan.

### 4.4 Deliberately not in v1

`cert.ensure` (ACME issuance), `secret.generate` and `secret.unseal`, `stack.apply`, `start`, `stop` and `remove`,
`route.*` (Caddy, Traefik, NPM), `backup.*`, quarantine, Cloudflare and Pi-hole, TOTP and SHIP approvals, the notify
push, the socket gateway and the Arcane adapter, path-mode gate routes, image updates, more than one host per wiring,
and anything that writes DSM (never).

Also later, deliberately: **wiring without isolation** (it needs its own plan shape: upstream through the host's
address, a LAN-bypass warning, no identity headers ever) and **projects whose compose files aren't on the host** (a
Portainer stack, which needs a delegated runtime adapter). Both would dilute what v1 has to prove.

## 5. Policy additions

```yaml
edge:
  containers: [ homeport ]                   # the only containers the agent attaches to app networks; more than one
                                             # only while routes move between proxies (Library §1.1)
  probeAddress: 192.168.1.10:443            # where probes connect, with the app's name as SNI
  lanAddresses: [ 192.168.1.10 ]            # for probe.port ("is the side door closed?")
dns:
  provider: azure
  zones:
    example.com:
      mode: wildcard                         # the * record points at the edge: check only, no credential
      target: example.com                   # what names must resolve like (the apex DDNS keeps current)
      publicBase: "https://{name}.example.com"   # every URL is built from this, port included (CI uses :8443)
      protect: [ "@", "*", www, mail, ship, homepage, rigging, "_acme-challenge" ]
    lab.example.com:                        # optional isolated subzone, its own Azure zone
      { mode: records, credential: /state/secrets/azure-dns-lab, types: [ CNAME ], target: example.com, ttl: 3600,
        publicBase: "https://{name}.lab.example.com" }
approval: { mode: host-cli, holdFor: 2h }
docker:
  hostEvidence: /path/to/rigging/host-evidence     # root-owned, protected like stateDir (v1 §4.1, check 4)
  subnetPool: 10.20.96.0/20                       # Rigging's networks, a /24 and rg-s<n> bridge each; in the rule
```

`publicBase` is how "no port but 443" is avoided: Rigging never assumes 443. The control plane reads this summary
from `host.facts` to draw the form; the agent enforces it.

## 6. Recipes, UI, API and MCP

### 6.1 Recipe format, v1 subset

The built-in index becomes a list of `x-rigging` blocks (the §9 format), schema version 1, without the compose part.
v1 reads only these fields; any other field is an error (the Cosmos lesson):

```yaml
x-rigging:
  recipe: 1
  id: immich
  name: Immich
  category: Photos
  icon: immich                                     # dashboard-icons slug
  match: { images: [ ghcr.io/immich-app/immich-server ] }
  http: { service: immich-server, port: 2283, health: /api/server/ping }
  address: { suggest: photos }
  access: { default: open }                        # open | gate | lan-only | admins
  tab: { opens: new-window }                       # new-window | portal
```

Each access choice maps to exact gate fields, tested end to end and read back from `whoGetsIn`:

| Choice | Gate import fields | Offered |
| --- | --- | --- |
| Anyone (app's own sign-in) | `mode: open`, no path rules | Always |
| People signed in to HomePort, group *X* | `mode: gate`, `group: X`, `identityHeaders: false` | Only with HP-6 |
| Only my home network | `mode: lan-only`, `identityHeaders: false` (refused if the gate has no LAN networks) | Only with HP-6 |
| Admins only | `mode: gate`, `group: 0`, `identityHeaders: false` | Only with HP-6 |

**Identity headers.** The gate always strips `Remote-*` (and similar) headers a client sends. Before HP-6 it then adds
`Remote-User`, `Remote-Email`, `Remote-Groups` and `Remote-Name` for every allowed caller in every mode except `open`
without sign-in path rules, with no per-app switch. An app that trusts those headers is safe only if nothing but the
gate can reach it. Wiring has non-isolated states: after phase A until phase B, `parked` after a failed phase B, Unwire
between its phase A (ports back) and HomePort removing the route, and drift that reopens a side door. In any of them a
LAN client could send its own `Remote-User` straight to the published port. So:

- **In v1 the gate never sends identity headers to an app Rigging wires**, in any state. No v1 recipe signs in by
  header. **HP-6 is merged (HomePort d1d2395)**: an `identityHeaders` bool, default `true`, accepted in `gate.import`
  apps (format `homeport-gate/1.1`), `gate.app.update` step bodies and `PATCH /gate/apps/{id}`, and returned by
  `GET /gate/apps` and `/gate/apps/{id}`. When it's off, no `Remote-*` headers are sent. `false` → `true` is High
  (a token needs `admin:high`; a plan needs the approver's TOTP); → `false` is Normal, so every gate app Rigging
  creates sets it to `false` in its own plan. Rigging confirms the field reads back; against an older HomePort without
  it, the form and API offer only `open` without path rules (Immich's default), which never sends the headers anyway.
- **Restricting trusted proxies in the app** (accept `Remote-*` only from HomePort's address) would also work, but it's
  per-app configuration Rigging doesn't do in v1, and it fails open if the app's setting is wrong. **Network-based
  stripping** was considered with HomePort and rejected: the leaked published port is on the private NAS LAN, so it
  wouldn't help.
- **Later, for apps that sign in by header:** headers go on only by a separate High-risk HomePort plan after phase B's
  isolation is verified (so no automatic undo can reopen the side door while they're on), and go off, confirmed
  applied, before any later step that reopens it (Unwire phase A). Drift that reopens a side door while they're on
  exposes the app until the owner approves turning them off, which Rigging proposes at once; the form says so.
- **Read-back:** a Rigging-owned gate app that would send identity headers (`identityHeaders: true`, or on a HomePort
  without HP-6 any mode but `open` or any sign-in path rule) is reported as security drift, whoever changed it.

Every new gate app also gets `hostOnlyCookie: true`, `preserveHost: true`, `framing: app-decides` and `enabled: true`.
The tab's group follows the gate group (User for `open` and `lan-only`). Later, with "add a new app": `questions`,
`secrets`, `identity`, `backup`, `security`, `dock`, and reading `x-rigging` from people's own compose files.

### 6.2 UI

- **Apps:** a **Wire** button on unwired apps, **Unwire** on wired ones, and a **Plans** badge. Address, DNS, Route,
  Tab and Health come from the wiring record first, discovery second. Stuck sagas show in words ("HomePort's answer
  unknown since 19:40").
- **Wire form** (`/apps/{host}/{app}/wire`): the three questions, live checks, then **Make plan**.
- **Plan page** (`/plans/{id}`): the text form, steps grouped by executor with live ticks, the **approvals panel**,
  the saga state, verify results and the journal summary. The panel says plainly: "Rigging can't approve for you.
  Approve what the host or HomePort shows you, not this page." The HomePort link opens top level with `rel=noopener`.
  Parked plans offer **Finish wiring** and **Undo**.
- **Plans** (`/plans`): pending, running, stuck and recent plans.
- **Settings > HomePort:** API address and public address, the scopes v1 needs, and a warning about too many.
- **Dock: gated docking (Dock 1.2.0, merged in HomePort #187, 04e7342; the spec is moving unchanged to
  joshlove007/OwnWaters-Dock, and this link moves with it).**
  Rigging stays behind the gate (app 23) and is docked anyway:
  - the manifest sets `embed.hostGate: "allowed"` and adds the `badge` and `surfaces` capabilities; the admin
    acknowledges the trust level at pairing, both sides record `gated: true`, and Rigging also treats a pairing as
    gated when HomePort's gate lists its own public host name. It shows "Docked in HomePort (proxied)" in its list of
    paired hosts and as a chip in its docked header;
  - **gate app 23's settings.** HomePort requires these before it pairs and while it docks (§13.7 of the spec): send the
    public host name on, HomePort bar off, "Showing inside HomePort" on "Let the app decide", "Fix http:// redirects"
    off, "Pass the Organizr cookie" off, host-only cookie on, "Where the Organizr cookie signs people in" in effect only
    for forward auth, and the legacy `homeport_session` cookie fallback turned off or every such ticket retired. It
    recommends, and shows at pairing, "Cookies the app gets" limited to Rigging's own (`__Host-rigging*`,
    `rigging_theme` and `.AspNetCore.Antiforgery.*`, or sign-in and sign-out fail). Rigging also keeps `identityHeaders`
    off, and `Rigging:TrustedProxies` lists the gate's address on the `homeport` network;
  - the gate passes Rigging's own headers through untouched, and the host fetches the manifest and runs the framing
    and surface checks through its proxy path;
  - the gate's handshake, refusal and maintenance pages are framable by the host only and never take credentials. A
    page the gate generates itself (unavailable, maintenance, refusal) never counts as Rigging allowing HomePort: at
    pairing the check fails, and on a re-check it's inconclusive and docking pauses;
  - the icon copies HomePort makes when Rigging connects go through the same proxy path as the manifest;
  - Rigging and HomePort share a site (`example.com`). A host that pairs apps on another site keeps its session
    cookie `Lax` (§13.5 of the spec); Rigging's own stays `Strict`;
  - `badges: { path }` under the `badge` grant ("1 plan waiting"), read by the browser with the admin's session, with
    credentialed CORS for the host's origin only, `no-store`, and the badge's `tone` (Rigging asked for one word,
    matching `dock:badge`);
  - a `rigging.wire` surface (minimum height 160) whose `dock:context` subjects are a host name, a container **by
    name** (Rigging recreates containers, so an id goes stale) or a project, so HomePort can offer "Wire this app" in
    its gate's "Add app" panel. It never changes anything itself: its button opens Rigging's Wire form;
  - Apps, Hosts and Plans as sections; approvals and sign-in always open top level, never in the frame. A look-alike
    approval page in the pane gains nothing, because v1 approves agent plans only on the host (v1 §3.3).

### 6.3 API

New token scopes: `plan` (make and read plans) and `apply` (queue a plan for approval). **No scope approves.**

| Call | Scope | Does |
| --- | --- | --- |
| `POST /api/v1/apps/{hostId}/{appId}/wire` | `plan` | Body: `{ name, zone, access: { kind, group? }, tab: { category } \| null, options: { health } }`. `201` with the plan (draft) |
| `POST /api/v1/apps/{hostId}/{appId}/unwire` | `plan` | `201` with the Unwire plan |
| `GET /api/v1/plans`, `GET /api/v1/plans/{id}` | `read` | Status, saga state, text, steps, approvals (`{ where: "host", command, code }`, `{ where: "homeport", url, status }`), progress, verify |
| `POST /api/v1/plans/{id}/queue` | `apply` | Offers the plan to the agent. Idempotent. Never applies anything |
| `POST /api/v1/plans/{id}/cancel` | `plan` | Withdraws it, including HomePort's part if pending (and reads that back) |

New error codes: `plan.stale`, `plan.expired`, `plan.not-draft`, `wire.name-protected`, `wire.name-taken`,
`wire.name-claimed` (the edge probe), `wire.zone-not-allowed`, `wire.not-adoptable`, `wire.lan-network`,
`wire.access-unavailable` (a choice that needs HP-6), `wire.not-reproducible`, `wire.sibling-ingress`,
`wire.host-not-isolating`, `wire.network-drift`, `wire.empty-volume`, `homeport.refused`.

### 6.4 MCP

| Tool | Does | Annotations |
| --- | --- | --- |
| `rigging_plan` | `{ kind: wire \| unwire, hostId, appId, answers }` → the draft plan, its text, hash, and `untrusted` paths | not read-only, not destructive |
| `rigging_apply` | Queues a plan for approval. Answers with the host command and, once it exists, a URL-mode elicitation to HomePort's approval page. It never applies | not read-only, not destructive, idempotent |
| `rigging_plan_status` | Saga state, steps, approvals, verify, and HomePort's status and `reason` | read-only |

Tool descriptions say what they can't do ("This can't approve or apply anything"); app and HomePort text stays fenced.

## 7. Unwire

Unwire is a plan made **from the wiring record**, not from discovery, plus a sweep for anything still carrying this
app's tag or `ownerRef`. It mirrors Wire, uses the same saga rules (v1 §3.5), and **restarts the app once**: the
network changes around that restart are live, so no second recreate is needed.

| Phase | Steps | Restart |
| --- | --- | --- |
| A (agent) | `stack.restore`: recreate from the user's own files with create, inspect, start (v1 §4.1), `--pull never --no-build`, refused early if the tag no longer resolves locally to the plan's image ID (`stale`); the published ports come back. Then `network.attach` live, so the gate path keeps working until HomePort's part is gone | **One**, about 30 s, shown in the plan |
| HomePort | `gate.app.delete` (HP-1: `id` and `ifMatch`, no body, Normal risk) and `tab.delete` for items with this `ownerRef`; `category.delete` if Rigging owns it and it would be empty | None |
| B (agent, once HomePort's deletion is confirmed by a read back from HomePort, below) | `network.detach` (edge and app, live) and remove the network; `dns.delete` where Rigging wrote a record; `stack.release`, which also deletes the override files (the wiring override and any compensation override) | None |

- **Phase B starts from a confirmed deletion, not from the edge.** It's confirmed when the HP-1 delete attempt is read
  as `applied` **and** `GET /gate/apps` and `/tabs` then show nothing with this wiring's `ownerRef`. Until both
  hold, phase B waits, with both ways in working (below). The agent's edge probe still runs once HomePort's part is
  gone, as a **diagnosis, not a gate**: if the name doesn't get HomePort's unknown-host answer (its 404, or its
  redirect home), an exact rule now claims it, typically a DSM rule someone added after wiring (v1 §2.3), which wins
  over the catch-all. Gating on the probe would wait forever then (#41). The plan page says "A DSM rule now claims this name", naming the rule (its description, host and destination) when Rigging's
  DSM adapter can see it, and otherwise that something Rigging can't see answers for it. Phase B still removes only
  Rigging's own state, so the DNS record Rigging wrote goes too and the plan says so; the rule itself is never touched.
- This hands the start of phase B to HomePort's read-back, relayed by the control plane, instead of the agent's own
  probe. That's no weaker: the probe was never evidence either (D2), and an early phase B only costs availability. The
  app's side door is already back from phase A, and detaching the edge while a gate route remained would make that
  route fail closed, never open.
- **Wire lite** has no phase A, so Unwire there is HomePort's part, then the DSM rule Rigging made (if any), then the
  same edge diagnosis, then the DNS record. The rule and record are kept until the read-back confirms HomePort's part
  is gone; a delete answered as done that HomePort still lists keeps them, and Unrig is run again.
- **HomePort's part of Unwire deletes items, so its outcomes read the other way.** `applied`, read back as above,
  means continue to phase B; `not applied` (cancelled, rejected, expired, stale) means undo Unwire's phase A while the gate route still
  exists, so the app goes back to wired, not to isolated-without-a-route. A lost answer is settled only by looking the
  attempt up (v1 §3.5), never by finding the items gone; until then phase A stays, with both ways in working.
- The live attach in phase A isn't durable (a recreate by someone else drops it, and the agent's reattach of v1 §4.3
  is off during Unwire). That only matters until HomePort's part is gone, and the plan says so.
- **The image can't change under Unwire without approval.** The Unwire plan names the image ID the user's tag resolves
  to locally when the plan is made: usually the wired image, or a newer one if the tag moved since (a routine `docker
  compose pull`), which the plan then shows as a change for the host approval to cover. A newer image may migrate the
  app's data when it starts, so once its container has started, nothing rolls back to the older one: an undo of this
  restore (HomePort's part not applied, or a check after start failed) recreates under the override the journal recorded
  with the newer image's digest instead, and the plan says so before approval. If it never started (a check before start
  failed, or the image went missing), the undo uses the journal's image as usual. Someone could still retag between the
  early check and the create, so the created container is inspected **before it starts**: if its image ID isn't the
  plan's, it's removed unstarted, so an unapproved image's entrypoint never runs. Docker also copies an image's files
  into an **empty** named volume at create time, before any start, so check 3's volume rule (v1 §4.1) runs again just
  before the create; a volume emptied since wiring stops the step before anything is created, with `wire.empty-volume`
  and its fix. A volume that already holds data is never written at create. Docker also makes a fresh anonymous volume
  for any `VOLUME` a retagged image adds; adoption refused anonymous volumes, so any on the created container is new,
  and a rejected container is always removed together with them (`v=true`). (Restoring by digest would avoid all this,
  but it changes the container's config hash and image reference, and Unwire must leave nothing.)
- **If the one recreate fails**, or a check fails (before start: image ID, networks, ports; after: health), the agent
  undoes it under the override the journal recorded before the step, with its pinned digest (or the newer image's, as
  above), again by create, inspect, start: the app is back as it was before the Unwire (wired, or parked), and the
  Unwire is `failed` with nothing else changed, apart from a newer image that already started (above). If the owner changed
  his files since, it's back on the old override, with the image the table names, but with his current files (v1 §4.1,
  as the plan said); should that fail its health check, it stays started with an alert.
- Phase B has no restart, and each of its steps is idempotent, so a failure there is retried, not undone.

**Nothing left behind**, checked by the verify step and by a test (v1 §8): no DNS record with this app's tag, no
HomePort tab, category or gate app with its `ownerRef`, no `rigging-<app>` network, no override file, no
`io.rigging.*` labels, the running image ID the Unwire plan named (the wired one, or the newer one the plan showed),
the service's compose config hash equal to the one recorded at adoption (or, if the owner changed their files since, the
plan says so), and the published ports and networks the Unwire plan approved. The journal and audit keep the
history; that's a record, not a leftover.

**Leftovers:** Apps shows "Rigging items with no wiring" (tagged DNS records, `ownerRef` items, `rigging-*` networks,
pending HomePort plans with no saga) and offers an Unwire plan for them.

## 8. Threat model: what changes from v0

v0's agent couldn't write. v1 adds writes, so each guarantee below needs a test that would fail if it broke.

| Part compromised | New in v1 | Still can't | Proved by |
| --- | --- | --- | --- |
| **Rigging control plane** | Draft and queue plans; post HomePort plans (plan-only); say "hold" or claim HomePort's outcome, which can cause a rollback of phase A (availability only) | Apply any agent step without a host approval of that exact hash; change a plan, image or override after approval; replay an approval; get HomePort to apply without HomePort's approval | A **hostile control plane** test double: forged and replayed approvals, plan swapped after approval, steps outside the plan, phase B pushed early, 50 queued plans (agent keeps 5). The journal must show no write outside approved plans |
| **Rigging UI only** (XSS, a lying page) | Can show the owner plan A while queuing plan B | B runs only if the owner approves B as printed by the agent | CLI printout test: every hashed field rendered; bidi, ANSI and zero-width text in names, zones or images refused |
| **HomePort, or the edge path** | Can fake the readiness check and report `applied` falsely, which **changes when phase B starts**; can make verification look green for its own routes | Make the agent run any step outside the approved plan, or anything after phase B | Fake HomePort fabricating success: phase B runs exactly the approved steps and nothing else; the agent's own container checks still run. Fabricated failure: the agent holds, then parks; no rollback without a confirmed outcome |
| **HomePort token stolen** | Plan-only writes; with `gate:write`, direct Normal-risk changes to Rigging-owned gate apps | Approve, touch items it doesn't own, or anything High risk | Rigging refuses a token whose plans come back `planOnly: false`. v1 §9 asks HomePort to remove the residual |
| **Agent host** | A DNS credential only for `records`-mode subzones | Through the agent: change protected names or untagged records. With the stolen credential: anything outside its subzone | Guard unit tests (protected names, other zones, types, untagged or foreign-tagged records); `dns selftest` on the NAS |
| **App container** | | Change the override or reach the agent's state | Overrides live in the protected state folder; the §5.4 mount tests cover it |
| **Registry or someone with Docker access** | Move a tag between approval and execution | Change the image phase B, Unwire or a compensation runs, or get an unapproved image's entrypoint to run at all | Retag before the create: Wire and every undo name a digest; Unwire's created container is removed unstarted, with any anonymous volume the create made, and it creates only when every named volume it mounts holds data, so the retagged image's files stay in no volume and the canary never fires |
| **Network path** | Sees plan text and HomePort steps (no secrets) | Forge or replay | v0 channel tests, plus plan messages |
| **A LAN client, while a side door is open** | Reach the app's published port directly (before phase B, `parked`, during Unwire, after drift) | Borrow a gate user's identity: the gate sends no `Remote-*` headers to Rigging-wired apps | Through the gate as a signed-in user in each non-isolated state, the fake app receives no `Remote-*` headers; without HP-6 the form and API refuse every access choice but `open` |
| **A LAN client, once isolated** | Try other ways in: a route to the container's address, a sibling service's published port | Reach the app around the gate: hosts that don't block direct routing and projects with sibling ingress are refused at adoption | Direct container-IP test from off the host; the sibling-ingress refusal (below) |

Cosmos lessons, re-checked for v1: no deterministic security values (plan ids, approval nonces and short codes come
from a CSPRNG; the idempotency key is derived on purpose and isn't a secret); every URL from `publicBase` (the whole
e2e suite also runs with the edge on `:8443`); no environment values anywhere (canary values seeded in `.env`,
compose environment and the Azure credential must never appear in plans, overrides, journal lines, events, API or MCP
answers, or logs); access choices map to exact fields and are read back; isolation is verified on the container and
by probing the old port.

Other tests:

- **Isolation:** start with the service on its project network **and** an external network shared with another
  project; after phase B it's on exactly the planned networks. A pruned image fails without a pull and is undone. A
  project-owned **`macvlan` network with no published ports**: wiring refuses (`wire.lan-network`) and never claims
  isolation; the same for `ipvlan`, a `routed` bridge and an IPv6-enabled bridge.
- **Adoption checks:** a sibling nginx publishing 8080 to the app over the project network is refused
  (`wire.sibling-ingress`), and so is a sibling with no published port that is also on a `macvlan` network, or on a
  second bridge with a container that publishes one, a **stopped** sibling or a not-yet-created profile service that
  publishes one, and a known tunnel image in the component; a sibling started after wiring raises "side door" drift. The
  app's own port 2283 before phase B doesn't refuse it, and a publisher on `proxy` (a network the plan removes) doesn't
  block the isolation that removes it. A service started with a shell-supplied variable (config hash differs under the
  agent's empty environment) is refused (`wire.not-reproducible`), but a normal Unwire of a wired app isn't; a `command`
  or `environment` edited between the check and the create leaves the created container unstarted and removed; a service
  with an anonymous volume, a `post_start` or `pre_stop` hook (and one added after the check never execs), an inline
  config, a Docker-picked host port (`"2283"`) or a sibling with `network_mode: service:immich-server` is refused; a
  project network whose live options differ from the files is refused as drift and never rebuilt, so siblings keep
  running; a cancelled Unwire undoes only its own attach, leaving the edge on `rigging-<app>`; the Compose contract test
  above passes. An interface named `rg-s*` that isn't the bridge recorded for its /24 makes the generator refuse, and
  evidence that exempts any interface other than a subnet's own bridge is refused.
- **Direct routing:** on a Synology-style host (bridges named `docker0` and `docker-<8hex>`, `bridge-nf-call-iptables`
  on) with the generated rule applied: gate to app over `rigging-<app>`, app to database over the project network,
  a container reaching a published port on the host's own address and one reaching `host.docker.internal` all still
  work; a LAN client reaching a published port works; a second network namespace on the "LAN" side with a route to
  the bridge subnets can't reach `<container IP>:<port>`, and **neither can a container on an unrelated network that
  publishes a port** or **a container that is only on another wired app's `rigging-<app>`
  network**, even with a FORWARD accept ahead of Docker's isolation rules. Re-running the script never leaves a moment
  without protection, and killing it part way leaves the old chain active. Without the rule, or with
  evidence that's stale, from another boot, not root-owned, missing a subnet or behind an earlier raw rule, adoption
  is refused (`wire.host-not-isolating`), and on Engine 28 with `iptables: false` too. The generator refuses a subnet
  that overlaps a non-Docker interface's address or route, and a network with masquerading off. The NAS pilot
  repeats the LAN test from the owner's PC before Immich.
- **Scope and offline undo:** a token replaced with an attempt unsettled recovers through the new token (HP-7, in the
  contract stage against bc69860), while a changed HomePort address stays `homeport-unknown` (no lookup, no re-POST, no
  absence inferred) for as long as it lasts, with phase A in place. `plans undo` refuses while any registered attempt is
  unknown and works once all are settled; once an undo has started, any forward `plan.attempt`, new or known, is
  refused, Rigging makes no POST for it and phase B can't start, while the undo attempt still goes through (and a lost
  undo POST is re-sent). A crash after an acknowledgement but before the POST, followed by a fence, never leads to a
  POST; a lost acknowledgement is re-registered before anything else. An attempt whose lookup can't be answered stays
  `homeport-unknown` past the agent's idea of expiry, and an Unwire whose delete answer was lost (items gone, outcome
  unknown) stays so too, until a lookup answers, never settled from time or from missing items. A plan that later turns
  up under a `clientRef` already settled as not applied is cancelled by Rigging while pending and raises an alert. An
  undo refused or confirmed not applied lifts its fence and Finish works again, while a failed read after an applied
  undo keeps the fence and Rigging reads again. A `plans undo` refused on an unknown outcome leaves no fence: when the
  outcome later settles as applied, phase B (or Finish) still runs.
- **Saga:** HomePort unreachable at the 60-minute deadline (`homeport-unknown`, phase A stays, no rollback); an orphan
  pending attempt swept by `clientRef`; HomePort approved after a failed cancel (settles as applied, then Finish or
  Undo); each row of v1 §3.5 with fakes.
- **Lost answers:** the create's answer lost and Rigging restarted within 24 hours (found by `clientRef`, or the
  same-key re-POST replays it, never a second plan); the answer lost and Rigging down for **more than 24 hours**, once
  with the plan applied meanwhile and once with it expired (settled by the `clientRef` lookup, no re-POST); the lookup
  unavailable (stays `homeport-unknown`; a refused or failed replacement never settles it); and, in the contract stage,
  finding an attempt by `clientRef` after **more than 50 newer plans**.
- **Unwire:** it completes with a publisher on `proxy` and with stale firewall evidence (both reported, neither gating).
  Its one recreate fails, and a retag lands between the early check and the create. The retagged image's entrypoint
  writes a canary file and calls a canary endpoint, and the image holds a canary file under a path the service mounts as
  a named volume: the test passes only if **none of these ever happens** (the created container is removed unstarted,
  and no canary appears in any volume) and the app is back exactly as wired; with that volume empty, the Unwire stops
  before the create (`wire.empty-volume`), and when the retagged image also declares an extra `VOLUME` holding a canary,
  no new volume exists afterwards. With the tag moved to a newer image that migrates a marker in the data, HomePort's
  part rejected afterwards brings the app back wired on the newer image, never the older one. The same canary guards
  Wire's recreate and every undo.
- **Parked, then on:** after a failed phase B, Finish passes check 1 against the recorded compensation hash and
  completes; Undo restores the service from the user's files, releases the project and leaves no override behind, so
  a later Wire starts clean; with the files or the image tag changed meanwhile, Undo isn't offered and the offered
  Unwire plan, showing the new files or image, completes once approved on the host, and if its recreate fails, the
  undo brings back the parked state (compensation override, old image, ports open, with the owner's current files); an
  out-of-band `docker compose up` of a wired service still allows Re-apply and Unwire.
- **Ports come back:** a successful Unwire, and a failed Wire's compensation (phase B failing before start and after
  start), each restart the app with exactly its original bindings (`0.0.0.0:2283->2283/tcp`), reachable on that port.
  A created container whose bindings differ from its operation's target is removed unstarted.
- **Readiness:** in the contract stage, against the real HomePort, each mode's answer from a LAN and an off-LAN source
  matches the v1 §3.1 table, a handshake redirect for another app id doesn't count, and a bare `401` never counts.
- **Basics:** stale basis at offer, at print and before a step; agent killed mid-phase; every op run twice; a Docker
  path that refuses writes shows "writes not available" and never starts a plan; **Wire then Unwire leaves nothing**
  (the zone, HomePort's items, Docker networks, the service's image, config hash and ports, and the agent's
  overrides, compared before and after).

## 9. What v1 needs from HomePort

| Ask | Owner | Why | Status |
| --- | --- | --- | --- |
| **HP-1:** `gate.app.delete` plan step `{ "op": "gate.app.delete", "id", "ifMatch" }`, no body (a body is `422`), `gate:write`, Normal risk, owner-checked when made and again at apply. A tab that used the app reverts to its own address as a new-window tab (shown before and after on the approval page). Direct `DELETE /gate/apps/{id}` with `If-Match`: `204`, or `404 gate.app-not-found`, `412`, or `403 owner.not-yours`, `gate.path-mode` or `auth.scope` | HomePort | Unwire leaves no disabled gate app behind | **Merged (HomePort d1d2395)** |
| **HP-2:** optional `clientRef` on `POST /plans` (trimmed, 1 to 100 printable characters; invisible, filler, variation-selector and bidi characters are `422 validation`), unique per token (a reuse is `409 plan.client-ref-exists` with `planId`), returned on the plan by `POST` and `GET /plans/{id}`, searchable with `GET /plans?clientRef=` (`{ "items": [...] }`, own plans, any age). Plans are never deleted | HomePort | Recovering a plan whose create answer was lost (v1 §3.5) | **Merged (HomePort d1d2395)** |
| **HP-3:** gate steps in plans without `gate:write` (or `gate:write` usable only inside plans for plan-only tokens) | HomePort | Today Rigging's token can make Normal-risk gate writes without approval | Asked; known residual until then |
| **HP-4:** confirm a Rigging tab can go into a category HomePort owns | HomePort | The form offers existing categories | Asked; blocks the "existing category" choice |
| **HP-5:** a "never proxy" host list (`ship.*`) | HomePort | Defence in depth for the SHIP rule | Asked |
| **HP-6:** `identityHeaders` (bool, default `true`) in `gate.import` apps (`homeport-gate/1.1`), `gate.app.update` step bodies and `PATCH /gate/apps/{id}`, returned by `GET /gate/apps` and `/gate/apps/{id}`. Off: no `Remote-*` headers; client `Remote-*` headers always stripped. `false` → `true` High (`admin:high` for a token, the approver's TOTP on a plan); → `false` Normal | HomePort | Before it, every mode but `open` without sign-in paths sent `Remote-*` headers, which a side door lets a LAN client forge (v1 §6.1) | **Merged (HomePort d1d2395)** |
| **HP-7:** plans from any `rigging`-owned token except agent tokens are shared across `rigging` tokens, revoked and expired ones included (`AgentPlans.SharedOwner`, a unique `(SharedOwner, ClientRef)` index): `clientRef` uniqueness, `GET /plans?clientRef=`, `GET /plans/{id}` and the plan list; any active `rigging` token can cancel a pending one; plans carry `createdByToken { id, name }`, which may be null | HomePort | HP-2 alone is per token, so a replaced token couldn't find or cancel earlier attempts; they'd stay `homeport-unknown` (v1 §3.5) | **Merged (HomePort #176, bc69860)** |

Rigging pins a HomePort release at or after bc69860. WP7's **contract stage** runs WP5's client, lost-answer recovery
(including lookup past 50 plans and `409 plan.client-ref-exists`), HP-6's read-back and the Unwire path against that
real HomePort image (not the fake) before the NAS pilot, and again whenever the pin moves.

## 10. Open questions for the owner

1. **DNS on `example.com`: wildcard mode with no DNS credential on the NAS, plus an optional `lab.example.com`
   subzone to prove Rigging's DNS writes?** *Recommended: yes to both, the lab zone with its own service principal and
   a certificate credential, and a CAA `accounturi` record on `example.com`.*
2. **Where do Immich's compose files live?** v1 requires them on the host inside an allowed root (D7); a Portainer
   stack keeps them inside Portainer and can't be wired in v1. *Recommended: `/path/to/docker/immich`; move it there
   first if it's a Portainer stack.*
3. **Immich's address and access?** *Recommended: `photos.example.com`, `open` (Immich's own sign-in; the mobile app
   keeps working). Keeping `immich.example.com` means removing its DSM rule by hand first.*
4. **Rigging's own address?** *Decided: Rigging stays behind the gate (app 23, Admins only, `identityHeaders` off)
   and is docked through Dock 1.2.0 gated docking (D10, v1 §6.2), merged in HomePort #187 (04e7342).*
5. **How does the agent get write access to Docker on the NAS (v1 §2.4)?** *Recommended: widen the wollomatic
   allowlist to exactly v1's calls, keeping exec, build, pull, volume create, plugins and swarm refused. It keeps one
   Docker path and an outside layer, and says plainly that the agent's own checks are the real guard.*
6. **Pilot v1 before HomePort ships HP-3?** *Recommended: yes, with the residual written in the security model. HP-1,
   HP-2, HP-6 and HP-7 are merged (HomePort d1d2395 and bc69860). (Approval stays host CLI only in v1, D4.)*
7. **Which standalone built-ins first (v1 §12)?** *Recommended order: health probes in v1; then the Viewer role and
   email or webhook alerts; then the built-in route, with its own design; recipe installs stay out for now.*

## 11. Work packages

Seven Rigging packages (HomePort's HP-1, HP-2, HP-6 and HP-7 are already merged), **starting after the sign-in design**
(see the top). WP1 goes first, and its **saga contract** (the states and outcome rules of v1 §3.5, the messages, and a
test table of transitions) is reviewed and merged before WP2 and WP5 start, so the agent and the control plane agree
on every state.

| WP | Scope | Depends on | Size |
| --- | --- | --- | --- |
| **WP1 Plan and saga contract** | `Rigging.Contracts`: plan model with phases, basis (image ID and digest, Compose version), canonical JSON and hash, the text renderer with escaping and refusal; the saga states, outcomes and transitions; plan channel messages (`plan.offer`, `plan.attempt` and its acknowledgement, `plan.event`, `plan.outcome` naming its attempt); the policy summary in `host.facts` | none | M |
| **WP2 Agent plan runtime** | Pending-plan store (max 5), `plans list/show/approve/reject/undo` over the local socket, approval binding, journal and `/state/plans`, phase runner with holds and the "never roll back on own clock" rule, restart recovery, basis and precondition checks, policy v1 and the new mounts | WP1 (saga contract merged) | L |
| **WP3 DNS** | `dns.resolve`; the Azure client (certificate or secret), `dns.list/upsert/delete` with tags, ETags and every guard; `dns selftest`; a fake Azure DNS server; the subzone and role setup doc | WP1 | M |
| **WP4 Docker writes and probes** | Bundled pinned Compose (v5.5.0 or later, checksum checked), `stack.adopt/release`, `network.attach/detach`, `stack.isolate/restore` with `!override` networks and the private-bridge rule, digest pinning, no pull or build, create-inspect-start for every recreate and undo, Unwire's single recreate; event-driven reattach; reporting which write calls the Docker path allows; `cert.status` with SNI, `probe.http`, `probe.port` | WP1, WP2 | L |
| **WP5 HomePort client and saga** | HomePort client at the API address (create with `clientRef`, poll, cancel, idempotency, `planOnly` check, error words); `wiring_sagas` with write-ahead records, restart recovery by `clientRef` (re-POST only inside the 24-hour window) and the orphan sweep; mapping answers to HomePort steps and `ownerRef`; read-back verify | WP1 (saga contract merged) | M |
| **WP6 UI, API and MCP** | Wire form, plan page with approvals panel and saga state, Plans page, Apps buttons and columns, standalone health probes (v1 §12), Settings (both HomePort addresses), `/api/v1` plan routes and scopes, the three MCP tools, recipe index v1 with the Immich entry and a `whoami` entry for the pilot (`traefik/whoami`, port 80, health `/`), docs (`api.md`, `security-model.md`, `configuration.md`) | WP1, WP5 | L |
| **WP7 End-to-end, hostile and contract tests** | Docker-in-Docker test host with a small fake Immich, fake HomePort and fake Azure DNS; the hostile control plane and hostile HomePort; the canary; the `:8443` run; the isolation, image, saga, lost-answer and Unwire tests of v1 §8; Wire then Unwire leaves nothing; then the **contract stage** against the pinned real HomePort | WP1 now; the rest as they land; the contract stage pins HomePort bc69860 or later | M |
| **HP-1, HP-2, HP-6, HP-7 (HomePort's repo)** | `gate.app.delete`; `clientRef` on plans; `identityHeaders`; plans shared across `rigging` tokens | Merged in HomePort #173 (d1d2395) and #176 (bc69860) | Done |

**First PR order:** (1) WP1 saga contract and plan model; (2) WP2 approve CLI with a no-op test op; (3) WP3 against
the fake DNS and WP5 against the fake HomePort, in parallel; (4) WP4; (5) WP6; (6) WP7 green on Docker Desktop;
(7) WP7 contract stage against HomePort bc69860 or later; (8) the NAS pilot.

**NAS pilot**, following the homelab rules: back up first; set up the lab subzone and its service principal (vault
first) and run `dns selftest`; write `policy.yaml`; give the agent its write path (question 5) and its new mounts;
apply the generated raw-table rule and its two DSM tasks (v1 §2.4) and confirm from the owner's PC, with a route to a
Docker subnet via the NAS, that `<container IP>:2283` doesn't answer; re-scope the HomePort token; wire and unwire a
throwaway `whoami` app (a compose project under `/path/to/docker`) at `rigging-test.example.com`; then Immich,
timed.

**Done when:** Immich is wired on the NAS in under five minutes with no file edited, Unwire leaves nothing (the WP7
check, run against the NAS's real HomePort and zone), and the hostile-control-plane, hostile-HomePort, isolation,
image and saga tests pass in CI.

## 12. Standalone Rigging (no HomePort, no SHIP)

Rigging has to stand on its own and give value without the rest of OwnWaters, as Cosmos does. So a few features exist
twice on purpose, under one rule: **when the owning app is connected, Rigging delegates; otherwise it offers a simpler
built-in, which steps aside cleanly when the owner connects.** HomePort owns the gate, routes, tabs, per-route health,
alerts and the Logbook; SHIP owns identity and step-up. Settings shows, per host, who owns each capability.

HomePort has agreed to three **step-aside conditions**:

1. **Routes.** With HomePort connected, Rigging's built-in proxy never competes for the same hosts or ports. It hands
   a route over by proposing it as a HomePort plan (`gate.import`, owned by `rigging`, approved in HomePort as usual)
   and stops serving it once HomePort reports it `served`. The handover is a plan shaped like Wire: the agent's
   `route.delete` is its phase B, approved on the host and started by its own readiness check, so a false "served"
   only changes when an approved removal happens. Unwire goes the other way: Rigging's proxy serves the name again
   only after HomePort's route is gone. Never two proxies on 443 for one name.
2. **Alerts** (an OwnWaters-wide rule; the wording matches the events design, #39, `docs/design-events.md`). Once
   paired, Rigging sends its events to HomePort's Logbook and also delivers some itself ("directly"). Until Rigging
   has email or webhook delivery, "directly" means its alert banner plus its audit log.
   - **Per event:** any event (heartbeats aside) without a `202` (`accepted` or `duplicate`) within 10 minutes of
     being queued, or lost for any reason (dropped, evicted, aged out, refused), is delivered directly, labelled
     "Logbook didn't confirm". A later `202` doesn't recall it, and the event still goes to HomePort while it's kept.
   - **Always direct + Logbook**, whatever HomePort answers, with no second direct copy from the per-event rule:
     (A) the integration's own trust: the HomePort token or connection, the Logbook source pairing, agent pairing and
     unpairing, Dock pairing (later), the DNS provider credential, the Docker write path; and (B) Tier-0 changes: a
     host policy change, a new approver (created, JIT-approved, re-enabled, `link --replace`), an admin disabled or
     deprovisioned, break-glass or local-admin use, sign-in provider changes, break-glass networks widened, and host
     firewall evidence missing, stale or not covering (`io.rigging.firewall.unverified.v1`, v1 §4.1, check 4).
   - **"HomePort unreachable"** is a separate status, not a delivery: shown once HomePort has given no answer for 10
     minutes, cleared by the next answer. No double alerts on a normal day.
3. **Health.** Once connected, Rigging shows HomePort's per-route health (from the gate API) instead of its own
   probe **for each app that has a matching HomePort route**, keeps its own probes for apps without one, and keeps
   container-level health from Docker for all. (Plan readiness checks and verification, v1 §3.1 and §3.6, aren't
   monitoring and stay.)

**Approvals don't move:** no owner, connected or not, approves an agent plan; that stays on the host (§5.3). Rigging's
own sign-in, and how SHIP takes it over, belong to the sign-in design. HomePort wants a **ping before any of these
built-ins is built**, so it can check the handover against its code.

| Built-in | Standalone | When the owner connects | Recommendation |
| --- | --- | --- | --- |
| HTTP health probes | The agent probes each recognised app's health path (from the index) on its published port at this host's own LAN address, shown on Apps. `probe.http` gains that target, limited to the host's own addresses and the app's published ports | Replaced, per app, by HomePort's per-route health where a HomePort route covers the app; kept for the others; Docker's container health stays (condition 3) | **v1**: a small extension of a probe v1 already has |
| Viewer role | v0 already allows several admins (`admin create`). A Viewer sees Apps, Hosts and Plans, can't make, queue or cancel plans or open Settings, and its API tokens are `read` only | SHIP groups map to Admin and Viewer | **Right after v1**, with the sign-in work |
| Email and webhook alerts | Health and drift alerts by SMTP or webhook; the URL and SMTP password are write-only and encrypted, payloads carry no secrets and requests carry none of Rigging's tokens or cookies, only admins set them | Events go to HomePort's Logbook; Rigging delivers directly only unconfirmed events and the direct + Logbook types (condition 2) | **Right after v1** |
| Built-in route through a proxy adapter | A Rigging-managed Caddy (or Traefik) container written only by the agent (`route.upsert/delete`, admin API on a Unix socket), with its own sign-in in front | Handed over by a HomePort plan, then stops serving (condition 1) | **After those, with its own design**: a route with sign-in in front is a gate, which needs its own threat model |
| Install an app from a recipe | The "add a new app" flow (§9) | In OwnWaters, Arcane installs and Rigging wires | **Out for now**; revisit after the built-in route |

Until the built-in route lands, a standalone Rigging discovers apps and shows their status, health, DNS and
certificates; "Wire this app" needs a router, so it needs HomePort.
