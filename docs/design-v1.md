# Rigging v1 design: "Wire this app"

**Status: proposal for Josh's review, 2026-12-22.** It builds on the agreed v0 design ([design.md](design.md)) and
changes none of its rules. Section numbers like "§5.3" point into design.md; "v1 §3" points here. Each open question
in v1 §10 has a recommended default, so work can start before every answer is in.

**The milestone in one sentence:** Josh picks an Immich that's already running on the NAS, answers up to three
questions, approves once on the host and once in HomePort, and within five minutes `https://photos.josh-nas.com`
works through HomePort's gate, has a tab, a tagged DNS record and a health check, Immich's side door (port 2283) is
closed, and no file was edited by hand. **Unwire** puts everything back and leaves nothing behind.

## 1. Decisions at a glance

| # | Decision | Why |
| --- | --- | --- |
| D1 | One "Wire this app" is **one Rigging plan with three phases**: agent phase A (safe, no restart), then a HomePort plan, then agent phase B (the restart). Two approvals: on the host for the agent's steps, in HomePort for HomePort's | Nothing exposed or broken while waiting; the only thing that can need a second human approval to undo is the HomePort part, and it's ordered so that's rare |
| D2 | The host approval covers the whole Rigging plan, HomePort's part included as information. The agent starts phase B only when **its own probe** shows the route is served, never on anyone's word | A compromised control plane or HomePort can make the agent wait or undo, never do more |
| D3 | The control plane's word is trusted **only in the safe direction**: "hold" and "roll back what this approval did" | Lets the saga work without giving the control plane power |
| D4 | v1 approval mode is **host CLI only**. TOTP plus check code and SHIP stay designed (§5.3) but ship later | Smallest thing that meets "a compromised UI can't apply"; still well under five minutes |
| D5 | DNS: a **per-app CNAME to the zone's apex**, tagged with Azure record-set metadata, written by a **new service principal with a custom CNAME-only role** on `josh-nas.com` | The apex already follows DDNS; the credential can't touch `@`, `*`, MX or `_acme-challenge` even if stolen |
| D6 | Certificates: **check only**. The DSM wildcard is probed through the edge with the app's name as SNI. No ACME in v1 | The wildcard already covers every `*.josh-nas.com` name |
| D7 | Isolation uses a **compose override kept in the agent's protected state**, applied with a pinned `docker compose` bundled in the agent. The user's compose files are never written | "No file edited", and nothing an app can reach can change the override |
| D8 | Recipes in v1 are **only the built-in index**, in the `x-rigging` schema with nine fields. Reading `x-rigging` from people's own compose files comes with "add a new app" | v1 wires existing apps; nothing else is needed |
| D9 | v1 **needs two things from HomePort**: a `gate.app.delete` plan op (Unwire) and, preferably, gate steps in plans without the `gate:write` scope | Without the first, Unwire leaves a disabled gate app behind |

## 2. The flow, with Immich

### 2.1 What Josh sees

1. **Apps** lists `immich` on josh-NAS as "not wired: reachable from the LAN on port 2283, bypassing the gate". He
   clicks **Wire**.
2. The form asks at most three things, filled in from the built-in index:

   | Question | Default for Immich | Choices |
   | --- | --- | --- |
   | Public name | `photos` . `josh-nas.com` | Any free name in a zone the host allows (from the agent's `host.facts`) |
   | Who gets in | **Anyone; Immich asks for its own sign-in** (so the mobile app works) | Anyone (app's own sign-in) → `open`; People signed in to HomePort, from group *X* → `gate`; Only my home network → `lan-only`; Admins only → `gate`, group 0 |
   | Tab | Yes, in **Photos** | No tab; or a category (existing, or a new one Rigging owns) |

   Two options sit under the plan rather than in the form: **Close the side door** (on by default when the app can be
   isolated; says "LAN apps using `192.168.0.113:2283` will need the new address") and **Health check** (on).
3. Rigging renders the plan (v1 §3.6 shows the text). The form checks first, so most mistakes never reach a plan: the
   name isn't protected, isn't a record Rigging doesn't own, isn't already a gate app, and isn't claimed by a DSM rule
   (the edge probe, v1 §2.3).
4. **Approvals panel** (v1 §6.2), two numbered cards:
   1. *On josh-NAS:* `sudo docker exec -it rigging-agent rigging-agent plans approve rp_4F7K` with the plan's short
      code `9C1E-77AB`. The CLI prints the whole plan from the agent's own copy, Josh types `approve`, and phase A runs
      (seconds, no restart).
   2. *In HomePort:* appears when phase A is done. "Open HomePort's approval page" (top level, new tab). HomePort shows
      the real before and after, marks the new gate app High, and asks for a fresh TOTP.
5. Rigging watches HomePort's plan. When it's applied, the agent probes the new address itself, then runs phase B:
   recreate `immich-server` without the published port. About 30 seconds of Immich downtime, said in the plan.
6. **Verify** ticks green: DNS resolves to the edge, the certificate covers the name, the public probe answers, port
   2283 is closed, HomePort's gate health is up, and every HomePort item reads back with Rigging's `ownerRef`. The app
   row says **wired**.

### 2.2 What happens underneath

```mermaid
sequenceDiagram
  participant P as Josh
  participant R as Rigging control plane
  participant A as Agent (josh-NAS)
  participant H as HomePort
  P->>R: answers (name, access, tab)
  R->>A: plan.offer (canonical plan)
  A-->>R: stored, basis still matches, hash
  P->>A: plans approve rp_4F7K (CLI on the host)
  A->>A: phase A: adopt, DNS CNAME, network + edge attach
  A-->>R: phase A done, holding
  R->>H: POST /plans (gate.import, tab.create), Idempotency-Key
  P->>H: approve at /admin/plans/{id} (TOTP)
  R->>H: GET /plans/{id} until applied
  R->>A: HomePort part applied (a hint only)
  A->>A: own probe through the edge, then phase B: recreate without port
  A-->>R: phase B done, verify results
  R->>H: GET /gate/apps, /tabs (read back ownerRef, whoGetsIn)
```

### 2.3 The edge on Josh's NAS

DSM terminates TLS with the `*.josh-nas.com` wildcard and a custom catch-all (`http.homeport_edge.conf`) sends every
name without an exact DSM rule to HomePort's gate. Rigging never writes DSM. Two consequences:

- A name that still has an exact DSM rule (today `immich.josh-nas.com` has one) wins over the catch-all, so a gate route
  for it would never be reached. The form's **edge probe** asks the agent to fetch the name through the edge; if the
  answer isn't HomePort's (HomePort's 404 for an unknown host), the form says "a DSM rule claims this name; remove it
  in DSM or pick another". That's why the default is `photos`.
- `ship.josh-nas.com` (and `homepage`, `www`, the apex) are on the zone's **protect** list in `policy.yaml`. The agent
  refuses DNS steps for them and the control plane refuses to plan them. HomePort's approval is the guard for its own
  part; v1 §9 asks HomePort for a "never proxy" list too.

## 3. The plan model

### 3.1 One plan, three phases

A Rigging plan is canonical JSON (RFC 8785), hashed with SHA-256, as in §5.1. v1 adds phases and a HomePort part:

```jsonc
{ "v": 1, "id": "rp_4F7K...", "kind": "wire", "host": "h_7Q2K", "app": "compose:immich",
  "created": "2026-12-22T18:40:00Z", "expires": "2026-12-22T19:10:00Z",
  "basis": {                                   // what it was made against; checked again before every step
    "containers": [ { "name": "immich_server", "id": "3f2a...", "configHash": "8d1c..." } ],
    "files": [ { "path": "/volume1/docker/immich/docker-compose.yml", "hmac": "..." },
               { "path": "/volume1/docker/immich/.env", "hmac": "..." } ],
    "dns": [ { "zone": "josh-nas.com", "name": "photos", "type": "CNAME", "exists": false } ] },
  "phases": [
    { "name": "A", "executor": "agent", "steps": [ ... ] },
    { "name": "HomePort", "executor": "homeport", "request": { "note": "...", "steps": [ ... ] } },
    { "name": "B", "executor": "agent", "when": { "probe": { "url": "https://photos.josh-nas.com/api/server/ping",
        "expect": "app-health" } }, "steps": [ ... ] } ],
  "verify": [ ... ] }
```

- **File hashes are keyed** (HMAC with an agent-local key), so the control plane can tell a file changed but can't
  guess a short password in a small `.env` from its hash. No file content is ever in a plan.
- **The HomePort part is the exact request body** Rigging will POST. HomePort computes its own hash over what it
  stores; the two hashes aren't compared, because the person approves HomePort's part on HomePort's own page anyway.
- **Expect** is `app-health` (2xx from the recipe's health path, for `open` and `paths`), `gate-signin` (a redirect
  to HomePort's configured sign-in URL, for `gate` and `lan`) or `gate-lan-only` (HomePort's "Only on the local
  network" 403, for `lan-only`, since the agent's probe may not count as LAN). Each proves the gate serves the name.

### 3.2 Risk

The four classes of §5.2 stay. Each step has one; the plan's class is the highest. For the Immich plan:

| Step | Executor | Rigging class | HomePort risk |
| --- | --- | --- | --- |
| Adopt the compose project | agent | Change | |
| CNAME `photos` → `josh-nas.com` | agent | Wire | |
| Certificate covers the name | agent (check) | Read | |
| Network `rigging-immich`, attach edge and app live | agent | Wire | |
| Gate app `photos.josh-nas.com`, mode `open` | HomePort | (shown) | High (new app, public: raises HomePort's alert) |
| Tab "Immich" in Photos | HomePort | (shown) | Normal (still approved: Rigging's token is plan-only) |
| Recreate `immich-server` without its published port | agent | Change (destructive, restarts the app) | |

### 3.3 Approval

- **v1: host CLI only** (`approval.mode: host-cli`, §5.3, §5.4). `plans approve <id>` talks to the running agent over
  a Unix socket in `/state/run/` (owner-only), prints every field the hash covers with control, bidi and invisible
  characters escaped (refusing plans that contain them in names, zones or images), shows the HomePort part under "then
  HomePort will be asked to:", and binds a single-use approval to the hash of what it printed. It shows the same short
  code as the UI so Josh knows he's looking at the right plan; the code proves nothing on its own.
- An approval expires 10 minutes after it's given if phase A hasn't started, and is used once.
- `plans show <id>`, `plans list` and `plans reject <id>` exist too. The control plane can't call any of them.
- **Later:** TOTP plus check code (§5.3), then SHIP's plan approval, both per-host opt-ins in `policy.yaml`.

### 3.4 Expiry, holds and drift

| Clock | Length | What happens at the end |
| --- | --- | --- |
| Plan waits for host approval | 30 minutes | `expired`; nothing ran; the agent forgets it |
| Agent holds after phase A, waiting for HomePort | Rigging cancels the HomePort plan after **60 minutes** (`Rigging:Plans:HomePortWait`); the agent's own backstop is **2 hours** (`approval.holdFor`) | Phase A rolled back (v1 §3.5) |
| HomePort plan | 24 hours (HomePort's) | Never reached: Rigging cancels it first |

- **Before approval** the agent checks the basis when the plan is offered and again when it prints it. Any change
  (container recreated, a compose or `.env` file changed, the DNS name taken) makes the plan `stale`: nothing runs.
- **Before every step** the agent checks that step's own precondition (for example "record absent or ours with this
  ETag"). A miss stops the run and rolls back (v1 §3.5).
- **After apply**, drift is reported, never fixed silently: the agent's periodic `dns.list` and inventory, and
  HomePort's `GET /gate/apps` and `/tabs` filtered by `ownerRef`, are compared with the wiring record. The one thing
  the agent restores by itself is **network attachment** that the approved wiring already contains (v1 §4.3), because
  it widens nothing.

### 3.5 Partial failure and compensation

Within HomePort, apply is all or nothing (one transaction). DNS and Docker aren't transactional, so each agent step
journals its undo, and a failed step undoes the earlier steps of its phase in reverse order. The approval covers that
rollback. Across the two systems the phases are ordered so the common failures need no second approval:

| What goes wrong | Result | Who acts |
| --- | --- | --- |
| Host approval never comes | `expired`. Nothing ran, no HomePort plan exists | Nobody |
| A phase A step fails | Phase A rolled back; `failed`, with the reason in words | Agent, automatically |
| HomePort refuses the plan (`owner.not-yours`, `validation`, name taken) | Rigging tells the agent to roll back phase A | Agent, automatically |
| HomePort plan `rejected`, `cancelled` or `expired` | Phase A rolled back; HomePort's `reason` shown | Agent, automatically |
| HomePort plan `stale` | Rigging offers **Propose HomePort's part again** (re-reads ETags) while the agent still holds; no new host approval | Josh, one click plus HomePort approval |
| HomePort applied, but the agent's probe never passes (for example a DSM rule wins) | Rigging shows the diagnosis while the agent holds. At the deadline: Rigging proposes a **HomePort undo plan** (`gate.app.delete`, `tab.delete`), then the agent rolls back phase A once HomePort says it's applied | Josh approves the undo in HomePort |
| Phase B fails (recreate fails) | The agent undoes phase B back to the state after phase A: the app keeps its port **and** its network attach, so the gate route still works. Status **wired, isolation incomplete**, and HomePort's gate rule is never given identity headers for it | Agent, automatically |
| Agent offline mid-run | On restart it reads its journal, checks each step's postcondition and either finishes the phase or rolls it back | Agent |

Race at the 60-minute mark: Rigging first **cancels** the HomePort plan and reads it back. Only a confirmed `cancelled`
leads to "roll back phase A"; if HomePort says `applied`, the run continues to phase B instead.

### 3.6 What "applied" means

A wiring is **applied** only when all of these hold, and the app row shows which one is missing otherwise:

1. the agent's plan is applied (both phases), with its journal entries;
2. HomePort's plan status is `applied` and `planOnly` was `true`;
3. verification passed: DNS (`dns.list` shows the tagged record, and a public lookup resolves to the edge), the
   certificate covers the name for at least 14 more days, the edge probe expects what the access choice says, the old
   published port is closed from the host's LAN address, HomePort's `GET /gate/health` says `up` and `served`, and
   `GET /gate/apps` and `/tabs` read back the items with Rigging's `ownerRef` and the expected `whoGetsIn`.

The text form of the Immich plan, as the UI and the CLI show it:

```text
Wire Immich on josh-NAS          plan rp_4F7K  code 9C1E-77AB  expires 19:10  risk: Change (restarts Immich)
Made against: immich_server 3f2a (config 8d1c), 2 compose files, photos.josh-nas.com: no record

On josh-NAS (you approve on the host)
  1 = adopt     compose project immich (/volume1/docker/immich)
  2 + dns       photos.josh-nas.com CNAME josh-nas.com, ttl 3600, tagged rigging=h_7Q2K/compose:immich
  3 ? cert      *.josh-nas.com covers photos.josh-nas.com, expires 2027-02-14 (check only)
  4 + network   rigging-immich: homeport (edge), immich_server as rg-immich (no restart)
In HomePort (you approve in HomePort)
  5 + gate      photos.josh-nas.com -> http://rg-immich:2283, open: anyone, Immich asks for its own sign-in
  6 + tab       Immich in Photos, new window, seen by Users and above, ping http://rg-immich:2283/api/server/ping
Then on josh-NAS, once https://photos.josh-nas.com/api/server/ping answers through the gate
  7 ~ recreate  immich_server: drop 0.0.0.0:2283->2283/tcp, keep immich_default, join rigging-immich (about 30 s)
  8 ? verify    DNS, certificate, public probe, port 2283 closed, gate health, HomePort read-back
```

### 3.7 Talking to HomePort

- **Token:** a HomePort service token owned by `rigging` with `read`, `gate:read`, `config:plan` and (until HomePort
  changes it, v1 §9) `gate:write`. Never `config:apply`. **Every** plan answer is checked: if `planOnly` isn't `true`,
  Rigging cancels the plan, stops using the token and raises an alert.
- **Create:** `POST /api/admin/v1/plans` with `Idempotency-Key: rigging-<plan hash, 32 hex>-<attempt>`. A network error
  retries with the same key. `409 idempotency.answer-lost` makes Rigging list its own plans (`GET /plans`) and find the
  one whose note starts with `rigging-plan rp_4F7K`. A new attempt (after `stale`) gets a new attempt number.
- **Status:** poll `GET /plans/{id}` every 5 seconds while someone has the plan open in Rigging, every 30 seconds
  otherwise, honouring `Retry-After` on 429, until a terminal status. Polling resumes after a restart from the
  database. Each status change is audited.
- **Owners:** `owner` is never sent. Every created item carries `ownerRef: rg1/<host id>/<app id>` (under 100
  printable characters). A category Rigging creates carries `rg1/category`; Unwire deletes it only when no tab is left
  in it.
- **Errors** are turned into Rigging's own sentences by `code` (the v0 table, plus `plan.*`, `precondition-failed` and
  the `step` number), never by repeating HomePort's text.

## 4. New agent operations

### 4.1 The minimum set

Every write runs only as a step of a plan this agent approved, re-checks its precondition, journals its before and
after, and is idempotent (running it again with the same arguments changes nothing). Reads can be called by the control
plane at any time, as in v0.

| Operation | Kind | Arguments | Guards | Idempotency and undo |
| --- | --- | --- | --- | --- |
| `host.facts` (extended) | Read | | Adds a **policy summary**: zones, record types, protected names, edge container, approval mode, lock state. No paths to secrets | |
| `dns.list` | Read | `zone` | Allowed zones only. Returns name, type, TTL, target and the `rigging` tag, never other metadata | |
| `dns.upsert` | Write (Wire) | `zone`, `name`, `type` (`CNAME`, or `A` where policy allows), `target`, `ttl`, `tag` | Zone allowed; type allowed for that zone; name not protected; target is the zone's configured edge target; the record set is absent (`If-None-Match: *`) or carries this app's tag (`If-Match` its ETag) | Same values: no write. Undo: delete it (if created) or put back the old values (if updated) |
| `dns.delete` | Write (Change) | `zone`, `name`, `type`, `tag` | As above, and the record must carry exactly this tag | Already gone: success. Undo: recreate from the journal |
| `cert.status` (extended) | Read | `name`, optional `minDays` | Probes the **edge address from policy** with the name as SNI; names must be in an allowed zone | Returns issuer, names, expiry, `covers` |
| `probe.http` | Read | `url`, `expect` | Host must be in an allowed zone; connects to the edge address from policy with that SNI; no redirects followed; returns status code and whether it matched, never headers or body | |
| `probe.port` | Read | `port` | Only this host's own LAN addresses (from policy) | Returns open or closed |
| `stack.adopt`, `stack.release` | Write (Change) | `project` | Compose files must be on the host, inside an allowed root, and every service must pass the §5.4 mount and risk checks on the fully resolved config | Records or forgets the project and its file HMACs in agent state |
| `network.attach`, `network.detach` | Write (Wire) | `app`, `service`, `alias` | Creates or removes `rigging-<app>` (labelled, `internal`, so it carries only edge-to-app traffic; the app keeps its own project networks); connects only the policy's **edge container** and the named service of an adopted project. Never any other container | Already in place: no change. Undo is the other op |
| `stack.isolate`, `stack.restore` | Write (Change) | `project`, `service`, `closePorts`; `restore` also `keepNetwork` | Adopted projects only; renders the override from the plan's intent and the current files, re-checks policy on the result, refuses if the basis moved | Same override hash and container config: no recreate. Undo is the other op |

`stack.isolate` writes `/state/overrides/<project>.yaml` (protected, owner-only) and runs the bundled `docker
compose -p <project> -f <the project's files> -f <override> up -d --no-deps <service>`. For Immich:

```yaml
services:
  immich-server:
    ports: !reset []                                   # Compose 2.24+; the agent bundles a pinned compose
    networks:
      default: {}                                      # the project's own networks, as found
      rigging-immich: { aliases: [ rg-immich ] }
    labels: { io.rigging.managed: "true", io.rigging.app: immich, io.rigging.plan: 9c1e77ab... }
networks:
  rigging-immich: { external: true }
```

The approval printout shows this file exactly as it will be written. Networks the service shares with containers
outside its project are listed in the plan and removed by default, as §8's isolation rule says.

### 4.2 Credentials and audit

- **Azure DNS:** a client certificate (preferred) or secret for a new service principal, in `/state/secrets/azure-dns/`
  (mode 0400, agent user). It's read only by the DNS adapter, sent only to `login.microsoftonline.com` and
  `management.azure.com`, and Azure's error bodies are reduced to a code before they reach any log or result.
- **Journal:** `/state/journal/` gets one JSON line per step start and finish: plan hash, step, op, non-secret
  arguments, before and after (for undo), result. The control plane gets the same as signed events for progress and
  its own audit log.
- **Mounts the v1 agent adds:** `/:/host:ro` (path checks, §5.4) and each allowed root read-only **at its host path**,
  so compose resolves relative paths as the host would. The agent refuses to start if they don't match `policy.yaml`.

### 4.3 Keeping approved state true

The agent watches Docker events (it already re-checks mounts on start, §5.4). When the edge container or a wired
service is recreated by someone else (a HomePort update, `docker compose up` without the override), it **reconnects
it to its `rigging-<app>` network**, because the approved wiring already says so and it widens nothing. It **never**
removes ports again on its own: a reopened side door is reported as drift with a "Re-apply" plan.

### 4.4 Deliberately not in v1

`cert.ensure` (ACME issuance), `secret.generate` and `secret.unseal`, `stack.apply`, `start`, `stop` and `remove`,
`route.*` (Caddy, Traefik, NPM), `backup.*`, quarantine, Cloudflare and Pi-hole, TOTP and SHIP approvals, the notify
push, the socket gateway and the Arcane adapter, path-mode gate routes, more than one host per wiring, and anything
that writes DSM (never).

## 5. Policy additions

```yaml
edge:
  container: homeport                        # the only container the agent attaches to app networks
  probeAddress: 192.168.0.113:443            # where probes connect, with the app's name as SNI
  lanAddresses: [ 192.168.0.113 ]            # for probe.port ("is the side door closed?")
dns:
  provider: azure
  credential: /state/secrets/azure-dns
  zones:
    josh-nas.com:
      publicBase: "https://{name}.josh-nas.com"   # every URL is built from this, port included (CI uses :8443)
      types: [ CNAME ]
      target: josh-nas.com                         # the apex DDNS keeps current
      ttl: 3600
      protect: [ "@", "*", www, mail, ship, homepage, "_acme-challenge" ]
approval: { mode: host-cli, holdFor: 2h }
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

| Choice | Gate import fields |
| --- | --- |
| Anyone (app's own sign-in) | `mode: open` |
| People signed in to HomePort, group *X* | `mode: gate`, `group: X` |
| Only my home network | `mode: lan-only` (refused if the gate has no LAN networks) |
| Admins only | `mode: gate`, `group: 0` |

Every new gate app also gets `hostOnlyCookie: true`, `preserveHost: true`, `framing: app-decides` and `enabled: true`.
The tab's group follows the gate group (User for `open` and `lan-only`).

Later, with "add a new app": `questions`, `secrets`, `identity`, `backup`, `security`, `dock`, and reading a
validated `x-rigging` block from people's own compose files.

### 6.2 UI

- **Apps:** a **Wire** button on unwired apps, **Unwire** on wired ones, and a **Plans** badge. The Address, DNS,
  Route, Tab and Health columns now come from the wiring record first, discovery second.
- **Wire form** (`/apps/{host}/{app}/wire`): the three questions, live checks, then **Make plan**.
- **Plan page** (`/plans/{id}`): the text form, steps grouped by executor with live ticks, the **approvals panel**,
  verify results, and the journal summary. The panel says plainly: "Rigging can't approve for you. Approve what the
  host or HomePort shows you, not this page." The HomePort link opens top level with `rel=noopener`.
- **Plans** (`/plans`): pending, running and recent plans.
- **Settings > HomePort:** shows which scopes the token needs for v1 and warns about too many.
- **Dock:** `badge` counts plans waiting for Josh; approvals never open inside the frame.

### 6.3 API

New token scopes: `plan` (make and read plans) and `apply` (queue a plan for approval). **No scope approves.**

| Call | Scope | Does |
| --- | --- | --- |
| `POST /api/v1/apps/{hostId}/{appId}/wire` | `plan` | Body: `{ name, zone, access: { kind, group? }, tab: { category } \| null, options: { closePorts, health } }`. `201` with the plan (draft) |
| `POST /api/v1/apps/{hostId}/{appId}/unwire` | `plan` | `201` with the Unwire plan |
| `GET /api/v1/plans`, `GET /api/v1/plans/{id}` | `read` | Status, text, steps, approvals (`{ where: "host", command, code }`, `{ where: "homeport", url, status }`), progress, verify |
| `POST /api/v1/plans/{id}/queue` | `apply` | Offers the plan to the agent. Idempotent. Never applies anything |
| `POST /api/v1/plans/{id}/cancel` | `plan` | Withdraws it, including HomePort's part if pending |

New error codes: `plan.stale`, `plan.expired`, `plan.not-draft`, `wire.name-protected`, `wire.name-taken`,
`wire.name-claimed` (the edge probe), `wire.zone-not-allowed`, `wire.not-adoptable`, `homeport.refused`.

### 6.4 MCP

| Tool | Does | Annotations |
| --- | --- | --- |
| `rigging_plan` | `{ kind: wire \| unwire, hostId, appId, answers }` → the draft plan, its text, hash, and `untrusted` paths | not read-only, not destructive |
| `rigging_apply` | Queues a plan for approval. Answers with the host command and, once it exists, a URL-mode elicitation to HomePort's approval page. It never applies | not read-only, not destructive, idempotent |
| `rigging_plan_status` | Status, steps, approvals, verify, and HomePort's status and `reason` | read-only |

Tool descriptions say what they can't do ("This can't approve or apply anything"). App and HomePort text stays fenced
as untrusted data, as in v0.

## 7. Unwire

Unwire is a plan made **from the wiring record**, not from discovery, plus a sweep for anything still carrying this
app's tag or `ownerRef`. It mirrors Wire so the app is never unreachable longer than one restart:

| Phase | Steps |
| --- | --- |
| A (agent) | `stack.restore` keeping the network: recreate with an override that only adds the network (the original ports come back), so both paths work |
| HomePort | `gate.app.delete` and `tab.delete` for items with this `ownerRef`; `category.delete` if Rigging owns it and it would be empty |
| B (agent, after its probe sees the name gone from the gate) | `network.detach` (edge and app), remove the network; `stack.restore` with no override (a recreate only if the config differs); `dns.delete`; `stack.release`; delete the override file |

**Nothing left behind**, checked by the verify step and by a test (v1 §8): no DNS record with this app's tag, no
HomePort tab, category or gate app with its `ownerRef`, no `rigging-<app>` network, no override file, no
`io.rigging.*` labels, the service's compose config hash equal to the one recorded at adoption (or, if Josh changed
his files since, the plan says so), and the published ports as recorded. The journal and audit keep the history; that's
a record, not a leftover.

**Leftovers:** Apps shows "Rigging items with no wiring" (tagged DNS records, `ownerRef` items, `rigging-*` networks)
and offers an Unwire plan for them.

## 8. Threat model: what changes from v0

v0's agent couldn't write. v1 adds writes, so each guarantee below needs a test that would fail if it broke.

| Part compromised | New in v1 | Still can't | Proved by |
| --- | --- | --- | --- |
| **Rigging control plane** | Draft and queue plans; post HomePort plans (plan-only); tell the agent "hold" or "roll back" | Apply any agent step without a host approval of that exact hash; change a plan after approval; replay an approval; make the agent start phase B without its own probe passing; get HomePort to apply without HomePort's approval | A **hostile control plane** test double: forged and replayed approvals, plan swapped after approval, steps outside the plan, phase B pushed early, 50 queued plans (agent keeps 5). The agent journal must show no write |
| **Rigging UI only** (XSS, a lying page) | Can show Josh plan A while queuing plan B | B can only run if Josh approves B as printed by the agent | CLI printout test: every hashed field is rendered; bidi, ANSI and zero-width text in names, zones or images is refused |
| **HomePort** | Can report a plan `applied` that isn't | Make the agent do anything: its word is only a hint. Phase B waits for the agent's own probe | Fake HomePort reporting `applied` while the route is absent: the agent holds, then rolls back |
| **HomePort token stolen** | Plan-only writes; with `gate:write`, direct Normal-risk changes to Rigging-owned gate apps (timeouts, maintenance, turning one off) | Approve, or touch items it doesn't own, or anything High risk | Rigging refuses a token whose plans come back `planOnly: false`. v1 §9 asks HomePort to remove the residual |
| **Agent host** | The Azure DNS credential | Change anything but CNAMEs in `josh-nas.com`, or any record without its tag through the agent | Unit tests for every guard (protected names, other zones, other types, untagged or foreign-tagged records); the custom role is checked in setup |
| **App container** | | Change the override or reach the agent's state | Overrides live in the protected state folder; the §5.4 mount tests cover it |
| **Network path** | Sees plan text and HomePort steps (no secrets) | Forge or replay | v0 channel tests, plus plan messages |

Cosmos lessons, re-checked for v1: no deterministic security values (plan ids, approval nonces, short codes and
idempotency attempts come from a CSPRNG; the idempotency key is derived on purpose and isn't a secret); every URL from
`publicBase` (the whole e2e suite also runs with the edge on `:8443`); no environment values anywhere (canary values
seeded in `.env`, compose environment and the Azure credential must never appear in plans, overrides, journal lines,
events, API or MCP answers, or logs); access choices map to exact fields and are read back; isolation is verified by
probing the old port.

Other tests: stale basis at offer, at print and before a step; each partial-failure row of v1 §3.5 with fakes; agent
killed mid-phase and restarted; every op run twice; **Wire then Unwire leaves nothing** (snapshot of the zone,
HomePort's items, Docker networks, the service's config hash and ports, and the agent's overrides, compared before and
after).

## 9. What v1 needs from HomePort

| Ask | Why | Blocks |
| --- | --- | --- |
| A `gate.app.delete` plan op (owner-checked, like `tab.delete`) | Unwire. Today an app can only be disabled, and a disabled app is left behind | Unwire |
| Gate steps in plans without `gate:write` (or `gate:write` usable only inside plans for plan-only tokens) | Today Rigging's token can make Normal-risk gate writes without approval | Nothing; known residual until then |
| Confirm a Rigging tab can go into a category HomePort owns | The form offers existing categories | The "existing category" choice |
| A "never proxy" host list in HomePort's settings (`ship.*`) | Defence in depth for the SHIP rule | Nothing |

## 10. Open questions for Josh

1. **Per-app CNAME even though `*.josh-nas.com` already exists?** The wildcard makes DNS work with no write at all.
   *Recommended: yes, a tagged CNAME per app. It's explicit, survives the wildcard ever going, and exercises the DNS
   path v1 must prove. Zones with a wildcard can switch to "covered, no change" per zone later.*
2. **Which Azure identity does the agent get?** *Recommended: a new service principal, `Rigging-Agent-DNS`, with a
   certificate credential and a custom role (CNAME read, write, delete; record set read) on `josh-nas.com` only. Don't
   reuse `PowerShell-Automation-SP`, which can change the apex, the wildcard and `_acme-challenge`.*
3. **Where do Immich's compose files live?** Isolation needs them on the host inside an allowed root. A Portainer stack
   keeps them inside Portainer. *Recommended: Immich lives in `/volume1/docker/immich` (move it first if it's a
   Portainer stack). Otherwise v1 wires it through its published port and shows "isolation incomplete".*
4. **Immich's address and access?** *Recommended: `photos.josh-nas.com`, `open` (Immich's own sign-in, the mobile app
   keeps working), side door closed. Keeping `immich.josh-nas.com` means removing its DSM rule by hand first. SHIP
   sign-in for Immich comes when SHIP's provider ships.*
5. **TOTP plus push approval in v1?** *Recommended: no. Host CLI only for v1; Pushover as the first opt-in in v1.1.*
6. **Ship v1 before HomePort removes the `gate:write` residual?** *Recommended: yes for the NAS pilot, with the residual
   written in the security model. `gate.app.delete` is a hard blocker for calling v1 done.*

## 11. Work packages

Seven packages for parallel agents. Contracts (WP1) go first; the rest build against them and the fakes.

| WP | Scope | Depends on | Size |
| --- | --- | --- | --- |
| **WP1 Plan contract** | `Rigging.Contracts`: plan model with phases, canonical JSON and hash, the text renderer with escaping and refusal, plan channel messages (`plan.offer`, `plan.event`, `plan.hint`), step and status enums, the policy summary in `host.facts` | none | M |
| **WP2 Agent plan runtime** | Pending-plan store (max 5), `plans list/show/approve/reject` over the local socket, approval binding, journal, phase runner with holds, rollback and restart recovery, basis and precondition checks, policy v1 loading and the new mounts | WP1 | L |
| **WP3 Azure DNS** | ARM client (certificate or secret credential), `dns.list/upsert/delete` with tags, ETags and every guard; a fake Azure DNS server for tests; the role definition and a setup doc | WP1 (WP2 for wiring into the runner) | M |
| **WP4 Docker writes and probes** | Pinned `docker compose` in the agent image, `stack.adopt/release`, `network.attach/detach`, `stack.isolate/restore` with override rendering and policy re-check, event-driven reattach, `cert.status` with SNI, `probe.http`, `probe.port` | WP1, WP2 | L |
| **WP5 HomePort plans and the saga** | HomePort client (create, poll, cancel, idempotency, `planOnly` check, error words), mapping answers to HomePort steps and `ownerRef`, the orchestrator that sequences phases, deadlines and compensation, read-back verify | WP1 | M |
| **WP6 UI, API and MCP** | Wire form, plan page with approvals panel, Plans page, Apps buttons and columns, Settings scope check, Dock badge, `/api/v1` plan routes and scopes, the three MCP tools, recipe index v1 schema and the Immich entry, docs (`api.md`, `security-model.md`, `configuration.md`) | WP1, WP5 | L |
| **WP7 End-to-end and hostile tests** | A Docker-in-Docker test host with a small fake Immich, fake HomePort and fake Azure DNS; the hostile control plane; the canary; the `:8443` run; Wire then Unwire leaves nothing; every partial-failure row | WP1 now; the rest as they land | M |

**First PR order:** (1) WP1 plan contract and renderer; (2) WP2 approve CLI with a no-op test op; (3) WP3 against the
fake DNS and WP5 against the fake HomePort, in parallel; (4) WP4; (5) WP6; (6) WP7 green on Docker Desktop; (7) the
NAS pilot.

**NAS pilot**, following the homelab rules: back up first; create the service principal and role (vault first); write
`policy.yaml`; upgrade the agent with its new mounts; re-scope the HomePort token; wire and unwire a throwaway
`whoami` app at `rigging-test.josh-nas.com`; then Immich, timed.

**Done when:** Immich is wired on the NAS in under five minutes with no file edited, Unwire leaves nothing (the WP7
check, run against the NAS's real zone and HomePort), and the hostile-control-plane and hostile-HomePort tests pass in
CI.
