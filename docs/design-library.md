# Rigging Library design: one-click installs

**Status: Proposed, 2026-12-22.** The suite-scope questions were signed off by the Suite chat the same day
(Library §10); the rest is proposed for the owner's review. It builds on the agreed v0 design ([design.md](design.md)) and on the v1 "Wire this app" design
([design-v1.md](design-v1.md), PR #38; this design merges after it).
"§5.3" points into design.md, "v1 §3" into design-v1.md, and "Library §3" here. The scope is "Rigging scope v2"
(approved by the owner 2026-12-22) with its trims of the same day, plus the gate split in #49: the Library starts now, in
parallel with OwnWaters suite v1, is admin-only, and comes first in the roadmap, with installs through Arcane and
14 curated recipes. The few places where this changes v0 or v1 are listed in Library §1.1.

**What it is.** Pick an app from the Library, answer at most three questions, read one plan, approve it, and Rigging
installs the app, gives it a name and a certificate through whichever proxy the host has, connects it to your gate
when you have one, and checks that it works. For a small business that means standing up a document archive or a Git
server with every change reviewed and audited. For a homelabber it means a new app is ten minutes of reading, not an
evening of compose files. Both get the same thing: nothing changes on the host until a person approves exactly what
will run.

**The milestones in two sentences.** First, on the NAS: the owner installs Forgejo from the Library, answers three
questions, approves on the host and in HomePort, and within ten minutes Arcane has deployed it,
`https://git.example.com` works through HomePort's gate, its database password was generated on the NAS and never
shown, and it publishes no port. Then, on a bare Docker host with only Rigging: the same recipe and plan shape,
deployed by the agent, and served by a Caddy that Rigging set up because the host had no proxy, with a certificate,
Forgejo's own sign-in, and its first-run page reachable only from the LAN until the admin finishes setup.

## 1. Decisions at a glance

| # | Decision | Why |
| --- | --- | --- |
| L1 | **An install is Wire with a deploy**: one plan, one host approval, v1's saga (v1 §3.5), and the same wiring record at the end (Library §5) | Unwire, drift and health already work from that record. Two plans would mean two approvals and an app that runs unwired in between |
| L2 | **One plan shape, any executor.** Deploy steps say what to run, not how. Library deploys on a host go through one executor: a connected container manager (Arcane first, never assumed, #44) or the agent's direct Docker path | Recipes and plans don't fork per manager, and the plan names who does the work |
| L3 | **Every executor call is an agent step.** The manager's API key lives on the agent | Credentials only on the agent (§2, rule 3) |
| L4 | **The plan carries the rendered compose and every image by digest.** The agent (or the manager) may pull exactly those digests. Nothing is built | What was approved is what runs (Library §7.2) |
| L5 | **Recipes are signed.** The agent checks the signature against keys in its own `policy.yaml` and fetches the catalog's index itself | A compromised control plane can't pass off a forged or withdrawn recipe |
| L6 | **At most three questions**, plain substitution, no conditionals, never a password | Cosmos's short form was its best idea; its templating and silent field renames were its worst |
| L7 | **Recipe secrets are generated on the agent**, written as files where the app reads them, never shown, logged or sent | §2, rule 4 |
| L8 | **Apps are born isolated**: no published ports, every network a private bridge with a subnet from `docker.subnetPool`, and `rigging-<app>` shared only with the edge. First-run "create the admin" pages are claimed safely (Library §6.3) | Wire's side door never exists, and nobody else claims a fresh app |
| L9 | **Library apps have the manager's auto-update and auto-heal off.** Rigging proposes updates as plans | One owner per decision (scope v2) |
| L10 | **Routes go through proxy adapters** (#49). The install targets whichever proxy the host has. The "built-in route" is the first proxy adapter's "no proxy yet" case: Rigging deploys Caddy | No proxy is assumed, and a bare host still gets a working app, as Cosmos manages |
| L11 | **Who gets in is never Rigging's.** It's HomePort's access rules (in HomePort's proxy, or by forward auth to HomePort's `/auth/check`) or a third-party gate the admin already runs, wired per #49. Without one, apps use their own sign-in | Never a Rigging-built gate (#49) |
| L12 | **Certificates: existing files now**, Let's Encrypt through lego in roadmap step 2 | One certificate owner from the start |
| L13 | **Admin-only.** No app requests from non-admins | The owner, 2026-12-22 |
| L14 | **Approval stays host CLI only** (v1 D4) | Nothing new to trust; other approval modes come later for every plan kind at once |
| L15 | **Adapters one at a time**: The owner's own first, then the most popular, up to 3 to 5 per kind, each with contract tests, reads before writes (Library §4.6) | The owner's trim C |

### 1.1 Changes to v0 and v1

- **v1 §2.4, the Docker write path,** gains image pull (by digest only) and volume create, used only by install and
  update plans. Wire, Unwire and every undo still never pull.
- **v1 §4.1, create, inspect, start,** holds on the direct path. Through a manager, the agent verifies right after
  start instead and brings the project down on any difference (Library §4.2).
- **v1 §5, policy.** `edge.containers` replaces `edge.container`, so more than one edge can be listed while routes
  move between proxies; adoption check 2's walk stops at each (Library §6.5). Probes still go to the outermost edge's
  `probeAddress`. `docker.subnetPool` now covers every network a Library project creates, not only `rigging-<app>`.
  New keys: `library.catalogs`, `library.allowLocal`, `library.dataRoot`, `library.stacksRoot`.
- **v1 §2.4, §4.1 and check 4: bridge names and the pool lines.** Every network in the pool, Wire's own
  `rigging-<app>` included, takes a /24 and the bridge name `rg-s<n>`, where `n` is that /24's index in the pool
  (`rg-s7` for the eighth), kept in the wiring record (or, for the edge's own network, the edge setup plan's record).
  This replaces v1's `rg-<12 hex>` names, which can't be tied to a /24, so v1 needed one `-i rg-+` line that let any
  pool bridge reach any pool subnet. The generator writes one exact line per /24
  (`-d <subnet n> -i rg-s<n> -j RETURN`) before the pool's `DROP`, so traffic reaches a subnet only from its own
  bridge, as for every other network: on Synology the raw rule is what keeps one app's containers off another app's
  database. Check 4 expects exactly those lines, and the generator and check 4 refuse any interface named `rg-s*` that
  isn't the bridge recorded for its /24. The rule is written once for the whole pool and changes only when the pool
  does. The `rg-<app>` DNS alias is unchanged.
- **v1 §6.1, and §9 of design.md:** recipe schema 2 is a superset of v1's schema 1 and replaces §9's sketch. The
  official catalog's clean-room rule (Library §3.5) is stricter than §9: no reading GPL, AGPL or unlicensed catalogs.
- **v1 §12:** "recipe installs stay out for now" is superseded by scope v2. The built-in route becomes the Caddy proxy
  adapter's "no proxy yet" case, with no sign-in of its own (#49). Moving routes into HomePort's proxy keeps condition
  1 as agreed. **Keeping routes in Caddy with forward auth to HomePort (#49) is new**: HomePort's rules still decide,
  but its proxy doesn't serve those names, so it needs HomePort's sign-off (Library §6.5).
- **#44** gains one capability, `updates.optout` (Library §4.4).

## 2. The Library UX

### 2.1 Browse and search

**Library** is a top-level page beside Apps, Hosts and Plans: a grid of recipe cards with a search box (name, summary,
category, tags) and filters for category, sign-in kind, source (Official, a third-party catalog, and Local in
development builds only) and **fits this host** (architecture, free memory and disk against the recipe's hints).

A **card** shows the icon (dashboard-icons, as today), name, one line, a trust badge, the sign-in kind and a resource
line ("about 1 GB RAM"). Installed apps carry "Installed on nas" and, when a newer recipe exists, "Update
available". A recipe the host can't run stays visible but greyed, with the reason in words. The **detail page** says
what will be installed before anyone clicks: services and images with versions, the data it keeps and where, backup
hints, sign-in options, links to the upstream project and its license, the recipe's revision and signer, and "What
Rigging will do" in plain words.

### 2.2 The install form: at most three questions

The host is picked on the card's Install button when there's more than one; it isn't a question. For Forgejo on
the NAS:

| Question | Default | Choices |
| --- | --- | --- |
| Name | `git` . `example.com` | Any free name in a zone the host allows (v1 §2.1) |
| Who gets in | **Admins only until you finish setup, then anyone (Forgejo asks for its own sign-in)** | The connected gate's choices: for HomePort, v1 §2.1's four (Anyone; People signed in to HomePort, group *X*; Only my home network; Admins only) |
| Where should repositories live? | `/path/to/docker/forgejo` | A folder inside an allowed root (`policy.yaml`), never inside a project or stacks folder |

Name and Who gets in are always two of the three; a recipe adds at most one question of its own. Everything else has a
default the plan shows, under **Options**: tab category (with HomePort), health check (on), and recipe options such as
Forgejo's "Git over SSH", shown as "not available in Library v1" (Library §3.2).

**Who gets in depends on the gate** (#49). With HomePort's rules, enforced in HomePort's proxy or by forward auth, the
form offers HomePort's choices. With a third-party gate the admin chose (Authelia first, then authentik, oauth2-proxy
and Pomerium), it offers that gate's mapping, shown in the plan. With no gate, it's a fact rather than a question,
"Anyone; Forgejo asks for its own sign-in", with a link: **Want one sign-in for all your apps? Install HomePort, or
connect the gate you already run.** A recipe whose app has no sign-in of its own (`signin: none`) needs a gate; without
one its Install button offers HomePort first.

Live checks run as you type, exactly as Wire's do (v1 §2.1): protected names, names already taken, another proxy or a
DSM rule claiming the name, certificate coverage. On top of those: the folder is inside an allowed root and meets the
question's `must` (new or empty, or an existing folder such as a media library), the host fits the hints, and the
executor and the proxy can do their parts.

### 2.3 One plan preview

**Make plan** renders one plan, the same text the host CLI prints. On the NAS, where HomePort's proxy sits behind DSM:

```text
Install Forgejo on nas          plan rp_8M2D  code 41F0-9A2C  expires 15:40  risk: Change (new app)
Recipe forgejo 3 (Forgejo 13.x) from OwnWaters Library, signed by key 7C1E-0B44
Executor: Arcane, agent 0      Proxy: HomePort (gate)

On nas (you approve on the host)
  1 + secrets   forgejo/db_password (readers: forgejo 1000, db 999), forgejo/secret_key, forgejo/internal_token
                generated here, never shown
  2 + network   rigging-forgejo (internal, 10.21.0.0/24, bridge rg-s0): homeport (edge)
  3 + project   forgejo in Arcane: 2 services, compose sha256:5be0..., no published ports, no build
                codeberg.org/forgejo/forgejo@sha256:1a2b...   docker.io/library/postgres@sha256:3c4d...
                network forgejo_default 10.21.1.0/24 (bridge rg-s1)   data /path/to/docker/forgejo (new)
                volume forgejo_pgdata (new)   Arcane auto-update off, auto-heal off (labels)
  4 ~ deploy    up through Arcane, pulls only the digests above; then checked from Docker against the plan
  5 ? health    forgejo and db report healthy in Docker (HTTP health comes once the route exists)
  6 ? dns       git.example.com: covered by the * record (no change)
  7 ? cert      *.example.com covers git.example.com, expires 2027-02-14 (check only)
In HomePort (you approve in HomePort)
  8 + gate      git.example.com -> http://rg-forgejo:3000, Admins only (until you finish setup)
  9 + tab       Forgejo in Development, new window
Then on nas
 10 ? ready     /api/healthz through the edge gives the gate's answer for Admins only (v1 §3.1)
 11 ? verify    nothing published, images, config and networks as planned, gate health, HomePort read-back
```

On a bare host with only Rigging, the executor is the direct path (`+ stack forgejo: pull by digest, create, inspect,
start`), there's no HomePort part, and the route is the agent's own last phase:
`+ route git.example.com -> rg-forgejo:3000 on rigging-edge (Caddy), Forgejo's own sign-in, LAN only until you finish
setup`. The plan also says what it doesn't do: "Reaching git.example.com from the internet needs a port forward of
443 to this host. Rigging doesn't change your router yet." Once the UniFi adapter ships (roadmap step 3: a read-only
audit plus port forwards), the audit shows whether that forward exists, and a missing one becomes an optional
`router.forward` step in the same plan. Firewall, VLAN and DHCP changes stay out.

### 2.4 Approve, progress, done

- **Approve.** The approvals panel from v1 §6.2: the host command
  (`sudo docker exec -it rigging-agent rigging-agent plans approve rp_8M2D`) with the short code, and HomePort's card
  when there's a HomePort part. "One click" here means one approval on the host, plus HomePort's own for its part;
  when other approval modes ship (§5.3) the same plan approves with a click.
- **Progress.** Steps tick live, grouped by where they run: pulls show bytes, the deploy shows the manager's own log
  lines (Arcane streams them) as untrusted text, health shows tries left. Stuck states are words: "Arcane hasn't
  answered for 2 minutes; the agent is still waiting".
- **Done.** "Forgejo is ready at https://git.example.com" with **Open**, and a first-run card: "Create your account
  now; the first account becomes Forgejo's admin. Only HomePort's Admins can reach it until you click **Finish
  setup**, which opens it to anyone, as you chose." Finish setup is a small follow-up plan. The app row on **Apps**
  says **wired**, from the Library, recipe revision 3.
- **Failed.** The step that failed, why, and what was undone (Library §4.5). Data the plan made is kept and listed.

### 2.5 Standalone and docked

- **Standalone,** Rigging's navigation gains **Library** between Apps and Plans, and the whole flow happens at
  Rigging's own address. HomePort is a card like any other, pinned first under "Suite": "One sign-in and a gate for
  all your apps".
- **Docked in HomePort** (Dock 1.2.0 gated docking, merged in HomePort #187 as 04e7342, as v1 §6.2; the spec is moving
  to `joshlove007/OwnWaters-Dock`), Library is a docked section with
  HomePort's search ("Install Forgejo" finds the recipe) and a badge for updates waiting. HomePort's **Add app** panel
  offers v1's `rigging.wire` surface for a container that's already running, and a new **`rigging.install`** surface
  ("Install from the Library", subjects `hostname`, so a name typed in Add app carries over). It changes nothing
  itself: its button opens Rigging's install form in the docked tab. Approvals always open top level. A tab or link to
  something already reachable stays HomePort's own Add app (ownership table, row 8), and HomePort holds no Rigging
  token.

### 2.6 Admin-only

The Library, install, update and remove are for Rigging admins only. There's no request queue and no "ask an admin"
button, and HomePort shows Rigging's surfaces only to people who can open Rigging's docked tab, which is Admins only.
API tokens can make install plans with the `plan` scope (v1 §6.3) and never approve them.

## 3. Recipe format v1

### 3.1 An example

A recipe is plain compose plus one `x-rigging` block (§9), so it stays a valid compose file. v1's nine fields (v1
§6.1) are a strict subset. The example is illustrative; catalog recipes are tested against the real images.

```yaml
services:
  forgejo:
    image: codeberg.org/forgejo/forgejo:13            # pinned to a digest by x-rigging.images
    environment:
      FORGEJO__database__DB_TYPE: postgres
      FORGEJO__database__HOST: db:5432
      FORGEJO__database__PASSWD__FILE: /run/secrets/db_password
      FORGEJO__security__SECRET_KEY__FILE: /run/secrets/secret_key
      FORGEJO__security__INTERNAL_TOKEN__FILE: /run/secrets/internal_token
      FORGEJO__server__ROOT_URL: ${PUBLIC_URL}
    volumes: [ "${Q_DATA}:/data" ]
    secrets: [ db_password, secret_key, internal_token ]
    depends_on: { db: { condition: service_healthy } }
    healthcheck: { test: [ "CMD", "curl", "-fsS", "http://localhost:3000/api/healthz" ], interval: 15s }
  db:
    image: docker.io/library/postgres:17
    environment: { POSTGRES_USER: forgejo, POSTGRES_PASSWORD_FILE: /run/secrets/db_password }
    volumes: [ "pgdata:/var/lib/postgresql/data" ]
    secrets: [ db_password ]
    healthcheck: { test: [ "CMD", "pg_isready", "-U", "forgejo" ], interval: 10s }
volumes: { pgdata: {} }
secrets:                                              # per-reader copies; Rigging fills in the paths
  db_password: { file: "${SECRETS}/db_password" }
  secret_key: { file: "${SECRETS}/secret_key" }
  internal_token: { file: "${SECRETS}/internal_token" }

x-rigging:
  recipe: 2                                           # schema version; v1's index entries are schema 1
  id: forgejo
  version: 3                                          # recipe revision, only ever goes up
  name: Forgejo                                       # plus summary, category, icon, license and links
  app: { version: "13.0.2" }
  images:                                             # tag -> the index digest this revision was tested with
    codeberg.org/forgejo/forgejo:13: sha256:1a2b...
    docker.io/library/postgres:17: sha256:3c4d...
  platforms: [ linux/amd64, linux/arm64 ]
  match: { images: [ codeberg.org/forgejo/forgejo ] }
  questions:
    - { id: Q_DATA, label: "Where should repositories live?", type: path, default: "${APPS_ROOT}/forgejo",
        must: new-or-empty }
  options:
    - { id: ssh, label: "Git over SSH", type: bool, default: false,   # declared, not offered in Library v1
        on: { ports: [ { service: forgejo, container: 22, host: 2222, protocol: tcp, reason: "Git over SSH" } ] } }
  http: { service: forgejo, port: 3000, health: /api/healthz }
  address: { suggest: git }
  access: { default: open, firstRun: claim }
  signin: { kind: own, oidc: { via: ship, redirect: [ /user/oauth2/ship/callback ] } }
  secrets:
    db_password: { generate: { bytes: 32, alphabet: base64url }, readers: { forgejo: 1000, db: 999 } }
    secret_key: { generate: { bytes: 48, alphabet: base64url }, readers: { forgejo: 1000 } }
    internal_token: { generate: { bytes: 48, alphabet: base64url }, readers: { forgejo: 1000 } }
  data:
    - { mount: Q_DATA, holds: "repositories, attachments, settings", backup: required }
    - { volume: pgdata, holds: database, backup: required,
        consistent: { hook: { service: db, run: [ pg_dumpall, -U, forgejo ] } } }
  upgrade: { migrates: true, backupFirst: true }
  resources: { memory: { min: 512M, typical: 1G }, disk: { min: 2G } }
  security: { privileged: false, capAdd: [], devices: [], socket: none, hostNetwork: false }   # socket: none | ro | rw
```

### 3.2 Fields

Unknown fields are errors at every level (the Cosmos `AuthAdmin`/`AdminOnly` lesson, §8).

| Field | What it is | Checked by |
| --- | --- | --- |
| `recipe`, `id`, `version` | Schema version (2), a stable id (`^[a-z0-9][a-z0-9-]{1,39}$`), and the revision, a whole number that only goes up. Display fields (`name`, `summary`, `links`...) are untrusted text; links are `https` only | Linter, control plane, agent |
| `images`, `platforms` | Every image the compose names, each tag mapped to the **index digest** it was tested with, and the architectures those cover. No `build:` anywhere | Linter, agent |
| `questions` | 0 or 1 (Name and Who gets in make three). Types: `text` (`pattern`, `maxLength`), `choice`, `bool`, `number` (a range), `path` (`must: new-or-empty` or `existing`). **No secret or password type** | Linter; the agent re-checks answers |
| `options` | Defaults shown under the plan, never asked. A `bool` may add only published `ports`, extra `environment` keys or a profile. **Published-port options are declared but not offered in Library v1**: phase A would expose them before any route or gate exists, so they wait for their own plan shape (a side door by design, with its own exposure step, verify target and wiring-record entry). A recipe that needs one to work at all isn't in the first set | Linter; installs refuse them |
| `http`, `address`, `access`, `tab` | v1's wiring defaults (v1 §6.1). The `http` service must carry a Docker `healthcheck` (the linter fails without one), which is what phase A waits on; its `health` path is checked over HTTP only once the route exists (readiness and verify), because nothing else can reach it before then. `access` applies only where a gate is connected. `access.firstRun: claim` holds the app back from everyone but its admin until Finish setup (Library §6.3) | Linter, control plane, read-back |
| `signin` | `own`, `none` (needs a gate: never offered as "Anyone"), `header` (trusts `Remote-*`; **not offered in Library v1**, v1 §6.1's later rule applies) or `oidc` with `via: ship` and redirect paths, offered once SHIP is connected and its provider ships | Control plane |
| `secrets` | How to generate each one and its `readers` (service to uid after any privilege drop, as §3) | Agent |
| `data` | Each bind question or named volume: what it holds, `backup: required \| optional \| skip`, and how to get a consistent copy | Linter; coverage reported (ownership table, row 7) |
| `upgrade` | `migrates` (the app changes its data on start, so no automatic image rollback), `backupFirst`, and notes | Linter |
| `resources` | Memory, disk and CPU hints for the fits-this-host filter. Hints only | Control plane |
| `security` | What the app asks for. Anything in the §5.2 Exception class is refused unless the host's `policy.yaml` names an exception for this app. An app that wants to read Docker gets a read-only socket proxy sidecar, never the socket. `socket: ro` gets that proxy. `socket: rw`, the real socket, is allowed only for a container manager (Arcane, Library §3.6) on the catalog's reviewed allowlist; it needs a named policy exception on the host, and its plan says the manager becomes root-equivalent there | Agent |

**Variables** a recipe may use: `${APP}`, `${PUBLIC_URL}` (from `publicBase`, port included), `${HOSTNAME}`,
`${APPS_ROOT}` (policy `library.dataRoot`), `${SECRETS}`, `${TZ}` and its own question ids. **Rendering never
treats an answer as YAML.** The recipe is parsed first; variables may appear only inside string scalars (never as
keys, and never as a whole value that could change its type); each value is then substituted into its scalar as data,
with `$` written as `$$` so Compose can't interpolate it, and the result is serialized again, never re-parsed from
text. Answers are also checked by type before that: `path` answers must be absolute, normalized and free of quotes,
`:`, `$`, newlines and control characters; `text` answers must match the question's `pattern`. The rendered compose
must be valid, name only listed images, and pass the agent's policy checks on the resolved config. No conditionals,
loops or expressions.

**What Rigging adds at render,** each shown in the plan and covered by its compose hash: `rigging-<app>` (external) on
the `http` service with the alias `rg-<app>`, after first writing out the networks the service had implicitly (a
service with no `networks:` key is on `default`, so it gets `default: {}` before `rigging-<app>` is added, as v1's
override does; otherwise it would lose its database); for **every** network the project creates, a free /24 from
`docker.subnetPool` as its `ipam` subnet, the matching bridge name `rg-s<n>` through
`driver_opts: { com.docker.network.bridge.name: ... }` and an `io.rigging.app` label, so the host rule's pool lines
already cover it and let in only its own bridge's traffic (Library §1.1; check 4 needs every subnet in the component
covered, and Synology's Docker 24 can't be relied on to block direct routing);
`io.rigging.*` labels and the executor's opt-out labels; digests in place of tags; and per-reader secrets: a secret
with several readers becomes one secret per reader (`db_password_1000`, `db_password_999`), and each service's
`secrets:` entry points at its own with `target: db_password`, so the app still reads `/run/secrets/db_password`.
Nothing else is removed or rewritten.

### 3.3 Recipe secrets

- **Generated on the agent** with the OS's CSPRNG (`secret.generate`, §4.3), as one step of the approved plan. The plan
  carries names only (`forgejo/db_password`).
- **Stored where the app reads them:** one file per secret per reading uid under the secrets root (§3; on the NAS
  `/path/to/rigging/secrets/forgejo/`), mode 0400, owned by the reader, mounted read-only into that service only. Apps
  read them through `*_FILE` variables or Docker secrets.
- **Never shown, logged or sent:** not in plans, journal lines, events, API or MCP answers, or a manager's project
  files or API. The canary test (v1 §8) seeds every generated secret.
- **Environment-only secrets.** An app that can only read a secret from its environment gets a root-only env file
  through `env_file:`, **on the direct path only**, with the plan marking it "readable through Docker inspect".
  Through a manager the recipe is refused: Compose runs inside the manager, which would read the value and return it
  in its own API (Arcane's project runtime answer includes the service config). Official recipes use `*_FILE`.
- **Never asked for.** Outside credentials (an SMTP password) go into the app's own settings after install; a sealed
  write-only field (to the agent's X25519 key, §4.3) comes later.
- **Kept on Remove** with the data until a later "Delete data" plan (§4.3). Rotation is the renewal calendar's
  (roadmap step 2).

### 3.4 Versions and updates

- A signed revision never changes; a new digest is a new revision. The index keeps older revisions fetchable by hash,
  so an installed app is always shown against the revision it came from.
- When a newer revision appears, the app's row says "Update available: Forgejo 13.0.2 → 13.0.3" and offers
  **Update**, an approved plan: new digests, the recipe's `upgrade` notes, then the executor's own recreate (create,
  inspect, start on the direct path; a redeploy and verify through a manager) and health.
- **Rollback.** If health fails and the revision doesn't declare `migrates`, the plan rolls back to the old digests.
  If it does, old images never run on migrated data, so recovery needs a backup. When the executor declares
  `backup.run` (#44; Arcane has project backups), the plan takes one first and a failure offers its restore. When it
  doesn't (the direct path, and Library v1 until that capability lands), the plan says "No backup: if this update
  fails, the app stays stopped and its data may already be migrated", and the admin must tick that before the plan is
  made. The `consistent` hints are for the executor's backup; Rigging never execs into a container. The linter
  refuses a database major-version change without `migrates`.
- Scheduled updates are Rigging's update policy, roadmap step 4. Until then, updates happen only when an admin
  approves one.

### 3.5 Catalogs and trust

| Source | Where | Trust |
| --- | --- | --- |
| **Official** | [`joshlove007/OwnWaters-Library`](https://github.com/joshlove007/OwnWaters-Library) (Apache-2.0, recipes only, an owner-approval ruleset on `main`, a clean-room README), published as a signed index | The OwnWaters catalog keys, listed in the default `policy.yaml` from the setup guide; a host can remove them |
| **Third-party** | An index URL and key, added by an admin in Settings | Shown by name. The agent accepts its recipes only if the host's `policy.yaml` lists the URL and key (`library.catalogs`); none are listed by default |
| **Local** | Recipes an admin pastes or uploads | "Local, not reviewed". **Development builds of the agent only**, and only with `library.allowLocal: true`; release builds ignore the setting and refuse them. That lets the Arcane pilot start before the key ceremony below. The plan shows the whole compose |

**Signing,** with two keys, both listed per catalog in `policy.yaml`. The offline **release key** signs `index.json`:
the catalog id, a `serial` that only goes up, and each recipe's id, revision and SHA-256. CI's online **freshness
key** signs only a small `timestamp.json` (the index's serial and hash, and an `expires` 30 days out), re-signed
weekly, so a stolen CI key can delay updates but never vouch for a recipe. Both are ECDSA P-256 over canonical JSON
(RFC 8785), the agent channel's primitive (.NET 11 has no Ed25519, §4.2). Keys change only through `policy.yaml` on
each host, never through a signed statement, because nothing remote may change host trust (§5.4). The agent tracks the
highest serial **per release key**, so a serial inflated with a stolen key doesn't lock out the genuine index once the
key is replaced.

**The key ceremony** (the owner, once, before the first signed release; Suite sign-off, 2026-12-22):

1. **Generate, test and encrypt on the offline machine** (networking off; a live USB boot is fine), in one session:
   `openssl ecparam -name prime256v1 -genkey -noout -out release.key` and
   `openssl ec -in release.key -pubout -out release.pub`; sign and check a test file
   (`openssl dgst -sha256 -sign release.key -out t.sig t.txt`, then
   `openssl dgst -sha256 -verify release.pub -signature t.sig t.txt`); then encrypt it
   (`openssl pkcs8 -topk8 -v2 aes-256-cbc -in release.key -out release.key.enc`), note
   `sha256sum release.key.enc`, and delete the plain `release.key`. The plain key never leaves that machine.
2. **Vault first.** Carry only `release.key.enc` and `release.pub` on a USB stick to the owner's PC, store them in
   Vaultwarden ("OwnWaters Library release key", attachments on a secure note) and confirm they read back
   (`Verified=True`). Keep one more copy of the `.enc` file offline. The passphrase goes on paper, kept apart from both
   copies and never in the vault, so the vault alone can't sign anything. Nothing is published until all of this
   exists.
3. **Verify.** Download the vault copy and check its SHA-256 matches step 1's note. Record the key's fingerprint
   (SHA-256 of the public key's DER) in the Library repo (`keys/release.pub`) and in the default `policy.yaml`. Wipe
   the USB stick and the copies on the owner's PC.
4. **Each release** is signed on the offline machine, the only place the key is ever decrypted.
5. **The CI freshness key** is made the same way but lives as a GitHub Actions secret in an environment limited to
   `main` and scheduled runs, with no required reviewer for the timestamp job, so the weekly re-signing never waits on
   anyone. Any job that could touch the index needs the owner's approval. It's listed beside the release key.
**The agent checks for itself.** When a plan is offered, the agent fetches the catalog's index and timestamp from the
URL in its policy (an outbound call, like its channel), so the control plane can't hold back a newer index. It refuses
a serial lower than the highest it has seen (rollback), an expired timestamp for new installs (freeze), and a recipe
revision the current index no longer lists. Then it checks the recipe bytes in the plan against the index, renders the
compose again from the recipe and the answers, and compares. The CLI prints "Recipe forgejo 3 from OwnWaters Library,
signed by key 7C1E-0B44", or "Local recipe, not reviewed by anyone". A signature says who reviewed the recipe, not
that the app is safe; host policy and the plan are still the guards.

**Clean-room import rule** (the Library repo's README; Suite sign-off, 2026-12-22): recipes are written in
`OwnWaters-Library`, or imported only from catalogs licensed **Apache-2.0 or MIT**, with their copyright and license
notices kept in the repo's `NOTICE`. Nothing is copied from **GPL, AGPL or unlicensed** catalogs, not even as a
starting point. (This tightens §9, which allowed reading other catalogs at run time from a copy the admin points at;
for the official catalog that's out.) Other platforms' app files (Cosmos, CasaOS, Runtipi, Umbrel) are for the
importers (#43), never the catalog.

### 3.6 The first curated recipes

Fourteen, decided at the Suite sign-off (2026-12-22): between them they cover what both audiences ask for first and
every feature of the format. Each one's details (first-run behaviour, `*_FILE` support, uids) are confirmed against
the real images when it's written.

| Recipe | For | What it proves |
| --- | --- | --- |
| **HomePort** | One sign-in and a gate for everything | The way from "no gate" to a gate (Library §6.5) |
| **Immich** | Photos, for families and offices | Several services, large data, a first-run claim, a mobile app that needs the app's own sign-in |
| **Nextcloud** | Files, calendars, contacts | The most requested suite: a database, background jobs, large data |
| **Paperless-ngx** | Documents and invoices | `*_FILE` secrets, a database and a broker, a path question for the inbox |
| **Vaultwarden** | Passwords | A sensitive app with its own sign-in and its admin page off (no admin token to show) |
| **Forgejo** | Git hosting | A first-run claim, OIDC with SHIP, and a declared published-port option (SSH) that Library v1 doesn't offer yet |
| **BookStack** | Wikis and documentation | A small-office favourite with its own database |
| **Uptime Kuma** | Monitoring | A first-run "create the admin" page (seen in the Cosmos lab) |
| **Jellyfin** | Media | A first-run wizard; hardware transcoding needs devices, so it's off unless policy allows it |
| **Audiobookshelf** | Audiobooks and podcasts | An `existing` path question for a media library |
| **Mealie** | Recipes and meal plans | A simple single-service app for families |
| **Actual Budget** | Budgeting at home or in a small office | One service, its own sign-in, local data |
| **Stirling-PDF** | PDF tools for an office | `signin: none`: installs only where a gate is connected |
| **Arcane** | Adding a container manager | A bare host gets a manager from the Library itself. It needs the Docker socket, so it installs only with a named exception in the host's `policy.yaml`, and its plan says Arcane becomes root-equivalent on the host. Afterwards the admin makes Arcane's key by hand (Library §4.2) and can switch the host's executor (Library §4.1) |

Plus `whoami`, hidden, for tests and the NAS pilot. Left out on purpose:

- **SHIP.** Its broker runs on a domain controller, not as a container on the app host, so it joins through suite
  bootstrap (roadmap step 5), or through SHIP's Linux broker when that lands.
- **Home Assistant,** while it needs host networking: v1 can't wire an app without isolation (v1 §4.4).

## 4. Deploy paths

### 4.1 One plan shape

Install plans use v1's plan model (v1 §3.1) with `kind: install`, a `recipe` block (catalog, id, revision, hash) and
these agent steps, whatever the executor:

| Step | Does | Undo |
| --- | --- | --- |
| `secret.generate` | Writes this app's secret files (Library §3.3) | Removes them if no container ever started with them; otherwise kept and listed |
| `network.attach` | Creates `rigging-<app>` (internal, its pool subnet and `rg-s<n>` bridge) and attaches the edge, as v1 §4.1 | Detach and remove |
| `stack.create` | Puts the rendered compose (and a non-secret `.env`) where the executor reads it | Removes what it wrote |
| `stack.up` | Pulls the plan's digests if missing, creates and starts the services | Down, keeping volumes and data |
| `stack.verify` | From the agent's own Docker read path: image IDs and digests, each service's **full effective configuration** against the target bound to the plan (v1 §4.1: command, entrypoint, user, environment hash, labels, mounts, capabilities, restart policy), networks and subnets, ports, health | Read only |

Each step names its executor (`arcane:<agent id>` or `docker`), and the plan text says who does the work. The host's
Library executor is set in Settings, checked against the adapter's declared capabilities (#44: `inventory`,
`projects.location`, `deploy`, and later `backup.*`, `updates.check`, `logs.link`, `managed-lock`), and recorded in the
plan's basis. **New Library deploys on a host go through that one executor**, and each app's wiring record keeps the
executor it was installed with: switching the executor (say, after installing Arcane from the Library) applies to new
installs, and moving existing apps to the new executor is a later plan. The agent's own direct writes stay what v1
and this design already need: Wire's network and isolation steps, Unwire, and deploying the edge itself
(Library §6.2). A Library app the agent finds recreated outside its executor is drift, and **Re-apply** redeploys it
through its recorded executor. A host whose executor can't deploy says "installs not available on this host" up front.

### 4.2 Through a container manager: Arcane first

What Arcane offers, from its docs and its source on `main` as of 2026-12-22 (latest release v3.4.2, BSD-3-Clause): a
REST API with OpenAPI 3.1 at `/api/openapi.json`, keys in `X-Api-Key`, and NDJSON progress on deploys (`activityId`,
`log`, `done`, `error`) ([API reference](https://getarcane.app/docs/reference/api)); scoped keys with per-agent grants
that never exceed their owner's access, though creating projects can't be scoped to one resource
([Roles](https://getarcane.app/docs/access/roles)); and `com.getarcaneapp.arcane.updater=false` and `auto-heal` labels
per container ([Compose labels](https://getarcane.app/docs/reference/compose-labels),
[Auto updates](https://getarcane.app/docs/docker/auto-updates)). Routes are per Arcane agent
([module.go](https://github.com/getarcaneapp/arcane/blob/main/backend/internal/project/module.go),
[types/project.go](https://github.com/getarcaneapp/arcane/blob/main/types/project.go)); older docs say
`/api/environments/{id}` and grants still say `environmentId`, so the adapter reads the OpenAPI document at connect
and pins the versions it was tested against. **The adapter's flow,** all from the agent:

1. **Capabilities:** read `/api/openapi.json` and the key's grants, and declare `deploy` only if the key holds what
   installs need. `projects.location` is Arcane's projects directory; the agent reads it through its read-only host
   mount to hash the files for drift, and refuses a data path that overlaps it.
2. **`stack.create`:** `POST /api/agents/{id}/projects` (`name`, `composeContent`; saved stopped,
   [Projects](https://getarcane.app/docs/docker/projects)), then read it back
   with `GET .../compose` and compare the hash; any difference deletes the project and fails the step.
3. **`stack.up`:** `POST .../projects/{projectId}/deploy` with `up`, `pullPolicy: missing`, no `forceRecreate` or
   `recreateVolumes`. Images are named by digest, so a pull fetches exactly the approved content.
4. **`stack.verify`** right after start, from Docker, never from Arcane's answer, against the full target. Any
   difference brings the project `down` through Arcane and fails the step.

**The key** belongs to a dedicated Arcane user, `rigging`, with a custom role on one Arcane agent: `projects:list`,
`projects:read`, `projects:create`, `projects:deploy`, `projects:down`, `projects:update` (updates),
`projects:delete` (undo), `containers:list` and `containers:read`; never `containers:exec`, settings, users, roles or
keys, and never the static admin key. It's stored at `/state/secrets/arcane/`, sent only to Arcane (on the NAS over
`arcane-internal`), and its errors are reduced to a code.

**Said plainly: Arcane, and any key that can deploy through it, are host-root principals.** Arcane holds the Docker
socket, and a key with `projects:create` and `projects:deploy` can deploy any project with any mounts, outside
Rigging's policy and verification, reading whatever the host holds (the secrets root included). Rigging can't scope
that away; Arcane's grants stop at "projects on this agent". So the key lives only on the agent, which is
root-equivalent already, and adds no new holder of that power; it's never in the control plane, and its use is
audited on both sides. Rigging's guarantees on this path hold only for an **honest** Arcane: `up` creates and starts
in one call, so nothing is inspected before it starts, and if the project changed between read-back and deploy, verify
brings it down, but a compromised Arcane can ignore `down`. Then the agent raises a direct + Logbook alert (v1 §12,
exception A) with the container ids, and stopping them is the admin's. The plan says "Arcane runs this deploy" so
nobody mistakes it for the direct path.

**Not confirmed yet** (LW5's spike, against a pinned Arcane in CI, never first on the NAS): whether deploys also need
`images:pull`; whether Arcane's Compose, inside its container, must see bind and secret file sources (the secrets root
isn't mounted into Arcane); whether it honours `ipam` subnets and the `com.docker.network.bridge.name` driver option
as written (the host rule depends on both; if not, the adapter can't declare `deploy`); how its updater treats
digest-only references; and whether anything could serve as `managed-lock` (we found none).

### 4.3 Direct Docker

With no manager, the agent deploys through v1's write path (v1 §2.4) and its bundled, pinned Compose (v1 §4.1).
`stack.create` writes the rendered compose to `<stacksRoot>/<app>/compose.yaml`: a root-owned folder from policy
(`library.stacksRoot`), outside every allowed root, never mounted into an app. The agent refuses any data path that
overlaps a stacks folder or a manager's project folder, so an app can't rewrite the files it's redeployed from.
`stack.up` pulls each missing digest (`repo@sha256:...`, never a tag), checks the pulled image's `RepoDigests`, then
runs `up --no-start --pull never --no-build` and v1's create, inspect, start for each service in dependency order,
waiting for `service_healthy` conditions. Nothing starts that wasn't inspected against the plan.

The write path grows by exactly image pull and volume create. A path-and-method proxy can't tell that a pull names a
digest, so the agent's own check is the real guard, as for creates. On the NAS, where Arcane deploys, the proxy keeps
refusing pulls. Private registries aren't supported in Library v1.

### 4.4 Manager auto-update and auto-heal

Rigging owns update decisions for Library apps, so the adapter renders the manager's opt-outs into the compose: for
Arcane, `com.getarcaneapp.arcane.updater=false` and `com.getarcaneapp.arcane.auto-heal=false` on every service. Update
checks stay on; `updates.check` reads them later. The plan lists the labels, verify checks them, and drift on them is
reported, never silently fixed. This adds `updates.optout` to #44's capabilities, and it's **required**: a manager
adapter declares `deploy` for the Library only when it can turn off both automatic updates and automatic restarts or
recreates for the apps it deploys. Otherwise the manager could change an app outside any approved plan, and a warning
wouldn't undo that.

### 4.5 Undo, Remove and leftovers

- A failed step undoes the earlier steps of its phase in reverse (v1 §3.5). Undoing `stack.up` is `down`, keeping
  volumes and data folders: once an app has started, its data is data. They show under **Leftovers** ("forgejo_pgdata,
  made by plan rp_8M2D, 41 MB") until a later "Delete data" plan (§4.3: none before a verified backup and restore).
- **Remove** uses Unwire's route, gate and network steps (v1 §7) without its recreate: the route goes first, then the
  agent takes the app down and removes the project from the executor, keeping volumes, data and secrets, all listed.

### 4.6 Adapters, one at a time

The owner's rule (trim C): their own first, then the most popular, up to 3 to 5 per kind, added one at a time, each with
contract tests against pinned versions and each shipping its read half before any write. Later adapters slot in
between roadmap steps without blocking them. Where the Library touches each kind:

| Kind | First (the owner's) | Then | What the Library needs from it |
| --- | --- | --- | --- |
| Container manager | Arcane | Portainer, Komodo, Dockge (files), Dockhand (API, BSL 1.1) | `deploy`. Dockge has no deploy API, so on a Dockge host the executor is `docker` and Dockge only supplies `projects.location`: the agent writes the project into Dockge's folder and Dockge lists it |
| Proxy (#49) | HomePort's proxy (v1), Caddy | Traefik, NPM, nginx, Cloudflare Tunnel; DSM read only (v1: never written) | A route for the name, and the TLS hand-off (Library §6) |
| Gate (#49) | HomePort's rules | Authelia, then authentik, oauth2-proxy, Pomerium | Who gets in, wired per #49, mapping shown in the plan |
| DNS | Azure DNS | Cloudflare, Route 53, Pi-hole and AdGuard Home, DuckDNS or Porkbun | The name check, and `dns.upsert` in a `records` zone (v1 §4.2) |
| Certificates | Let's Encrypt through lego | ZeroSSL, existing files | A certificate for the name; existing files first (Library §6.4) |
| Network gear | UniFi | pfSense, OPNsense, MikroTik, OpenWrt | Only the 443 forward to the host's proxy, after the read-only audit |

## 5. From install to wired app

**Decision: Wire is part of the install plan,** not a second plan the install hands over to. The install plan is a
Wire plan whose phase A also creates the app:

| Phase | Install | Wire (v1, for comparison) |
| --- | --- | --- |
| A (agent) | Secrets, `rigging-<app>` with the edge, create and start the app **already isolated**, verify, health, DNS and certificate checks | Adopt, DNS and certificate checks, attach the network live |
| Route | HomePort's proxy: HomePort's part (gate app and tab, `identityHeaders: false`, `ownerRef`, v1 §3.7), approved in HomePort. Caddy: the agent's `route.upsert`, as phase B | HomePort's part |
| B (agent) | **Nothing to recreate**: the readiness check, then verify | Recreate without the published port |

Why:

- **One approval, one saga, one record.** Two plans would ask twice on the host and leave a gap where the app runs
  unwired. v1's saga already handles an outside part whose outcome is unknown, and the end state is the same wiring
  record as a Wire, so Unwire, drift, health and updates don't care how an app arrived.
- **Phase A stays safe to leave in place** (v1 §3.5, rule 1): the new app publishes nothing and sits on internal
  networks, so it's unreachable until the route exists. That's why the route is never in phase A, whichever proxy
  serves it.
- **Wire's hardest part disappears.** Wire recreates a running container to close its side door; an install never
  opens one. Adoption checks still run (v1 §4.1), and check 4 passes because every subnet comes from the pool the host
  rule covers (Library §3.2).

## 6. Routes: proxy adapters and the "no proxy yet" case

### 6.1 Whichever proxy the host has

Per #49, routes and TLS are pluggable: Rigging writes routes through **proxy adapters**, each reading routes before
writing any, with a TLS hand-off in its contract. The proxy adapter contract itself is #49's to design; the Library
only uses it. An install plan's route step targets the host's proxy, named in `policy.yaml`:

- **HomePort's proxy:** the route is HomePort's part of the plan, as in Wire (the NAS today, with DSM as the TLS edge
  in front).
- **Caddy:** the agent's `route.upsert` on the Caddy admin API, in an approved plan.
- **Later proxies** (Traefik, NPM, nginx, Cloudflare Tunnel) plug in the same way, one at a time. DSM stays read only.

### 6.2 No proxy yet: Rigging deploys Caddy

The "built-in route" is the Caddy adapter's **"no proxy yet" case**: on a host with no proxy, Rigging offers a plan
that deploys Caddy (Apache-2.0) as `rigging-edge`, and from then on the host's proxy is Caddy like any other.

- **Deployed by the agent on the direct path** (Rigging's own infrastructure, labelled `io.rigging.system`), image
  pinned by digest.
- **Configured only by the agent.** Caddy's admin API listens on a Unix socket shared only with the agent, never on
  TCP. The agent renders the whole config from its wiring records; a route changed outside Rigging is drift.
- **It's the edge** (`edge.containers: [ rigging-edge ]`), so each app's `rigging-<app>` is shared only with it. Its
  own network, which publishes 443, also takes a /24 and `rg-s<n>` bridge from the pool, so the host rule covers it.
- **It publishes 443** (and 80 for redirects). Every URL comes from `publicBase`, so a host where 443 is taken can use
  another port; CI runs on `:8443`.
- **It never takes a name another proxy serves.** Before a `route.upsert` for a name that isn't in this host's wiring
  records, the agent probes it through the edge address and accepts only Caddy's own unknown-host answer, or, once
  Caddy passes unrouted names to HomePort (Library §6.5), HomePort's unknown-host answer confirmed by a
  `GET /gate/apps` read showing no route for that name. For a name already in the records (Finish setup, an update, the
  route move), the route must match the record and the name must give the app's expected answer.
- **Caddy's automatic HTTPS stays off**, so certificates have one owner (Library §6.4).

### 6.3 Who gets in

Never Rigging (#49). It's **HomePort's access rules**, enforced in HomePort's proxy or by **forward auth** from any
proxy to HomePort's `/auth/check`, or a **third-party gate** the admin already runs (Authelia, authentik,
oauth2-proxy, Pomerium). Rigging wires the forward-auth link per proxy (Caddy `forward_auth`, Traefik `forwardAuth`,
nginx `auth_request`) per #49; that wiring and the gate adapters are designed there, not here. For the Library it
means:

- **The plan shows the gate's part** next to the route: HomePort's part, or the third-party gate's access mapping.
- **No gate connected:** whoever reaches the name reaches the app's own sign-in, as if the app were published
  directly, but on a name with a certificate and with no side door. Caddy strips client-sent `Remote-*` and
  `X-Forwarded-*` headers and never sends identity headers. `signin: none` recipes are refused (`library.needs-gate`).
- **The first-run window.** With a gate, a `firstRun: claim` app is Admins only until Finish setup. With no gate,
  Caddy answers that name only from the host's LAN networks (from policy) until Finish setup, so nobody on the
  internet claims a fresh app. That's a network rule for the setup window, not a sign-in (Library §10, item 9). Docker's
  userland proxy can hide client addresses, so the edge plan checks that Caddy sees real ones; where it can't, those
  recipes need a gate.

### 6.4 Certificates until Rigging issues them

Issuing and renewing certificates (Let's Encrypt through lego, DNS-01) is roadmap step 2. Until then, a Caddy the
agent manages uses **existing certificate files**: a certificate and key the admin puts in a root-owned folder,
loaded by Caddy and watched by `cert.status`, which warns at 14 days. It's the "existing files" certificate adapter,
built early. In step 2 an approved plan moves each zone to Rigging-issued certificates deployed to the proxy. Behind
HomePort's proxy on the NAS, DSM's wildcard stays, checked as in v1 (D6).

### 6.5 Adding HomePort later

When someone wants one sign-in and a gate, the Library installs HomePort like any recipe: one plan, then two host
steps nothing remote may do (HomePort's `create-admin`, and naming HomePort's gate in Rigging's `policy.yaml`), then a
HomePort service token in Rigging's Settings (v1 §3.7). Then (decided, Suite sign-off 2026-12-22):

- **Routes move into HomePort's proxy first**, exactly as v1 §12's condition 1 says, never two proxies for one name.
  A one-time plan gives Caddy a catch-all that
  passes every name it doesn't route to HomePort's gate, as DSM's catch-all does on the NAS, with HomePort's trusted
  proxies set to `rigging-edge`'s address so source addresses (and `lan-only`) stay right. Then per app, a plan shaped
  like Wire: phase A attaches HomePort's gate to `rigging-<app>` (policy lists both edges while routes move, Library
  §1.1); HomePort's part imports the route (`gate.import`, `homeport-gate/1.1`, `open`, or Admins only (`gate`,
  group 0) for an app still in its first-run window, since a gate is now connected, `identityHeaders: false`, owned by
  `rigging`) and, in the same phase A, Caddy gets a
  temporary probe matcher: a request for that name carrying `X-Rigging-Probe: <plan id>` goes to HomePort's gate
  instead of the app. That can only ever send a request to the stricter path, so it opens nothing. Once a read shows
  `applied` and `GET /gate/health` reports the route `served`, the agent's **readiness check** goes through Caddy's
  `probeAddress` with that header and expects v1 §3.1's answer for the mode, proving HomePort serves the name before
  anything changes. That check starts phase B, the agent's **`route.delete`** (the app route and the probe matcher):
  Caddy stops routing the name, so it falls through to HomePort, and verify probes again without the header. Caddy is
  then only the TLS edge, as DSM is on the NAS. One proxy decides each name, and nothing else binds 443.
- **Forward auth comes after #49:** keeping Caddy as the proxy and adding HomePort's rules by forward auth to
  `/auth/check`, wired per #49. It's an alternative for later, new relative to condition 1, and needs HomePort's
  sign-off then (Library §1.1).

Unwire, or disconnecting HomePort, goes the other way: Caddy routes the name again only after HomePort's route is gone
(read back), and **never with less protection than the gate gave**. An app routed straight to the app again must be
one whose access was `open` (the app's own sign-in) and whose first-run window is over. Apps with `signin: none`,
apps in their first-run window, and apps whose access was stricter than `open` keep a Caddy route that answers only
"this app needs a gate" until a gate is connected again, or until the admin approves a plan that shows the relaxed
access in words ("Stirling-PDF would be reachable by anyone, with no sign-in"; refused outright for `signin: none`).
A false "served" only changes when an approved step runs (v1 D2). HomePort asked for a ping before any of this is
built; this section is that ping. SHIP and the rest of bootstrap stay in roadmap step 5.

## 7. Security model

### 7.1 Credentials only on the agent, scoped tightly

| Credential | Where | Scope |
| --- | --- | --- |
| Arcane API key | `/state/secrets/arcane/` | Dedicated `rigging` user, custom role, one Arcane agent (Library §4.2) |
| DNS | As v1 §4.2 | None on `wildcard` zones; an isolated subzone in `records` mode |
| Certificate files | A root-owned folder, read by the proxy only | The zones in policy |
| Catalog keys and URLs | `policy.yaml` | Which signers this host accepts |
| App secrets | The secrets root | One app, one reader each |

The control plane holds none of these. Each new credential is a trust event, delivered directly and to the Logbook
(v1 §12, exception A).

### 7.2 Every change is an approved plan, and only approved digests run

- Install, update, remove, edge setup and route moves are plans, approved on the host and bound to their hash.
- **Reconciling "no pull" with installs.** v1 never pulls or builds. Library install and update plans may pull, but
  only digests in the hashed plan, and the agent checks each pulled image's digest (or, through a manager, each running
  container's image). Tags are display only. `build:` is refused everywhere. Wire, Unwire and undo still never pull.
- **Registries:** only those in `policy.yaml` `images.registries`; a recipe naming another (Forgejo's `codeberg.org`)
  is refused until the admin adds it on the host.

### 7.3 Supply chain

Recipes: reviewed by pull request, a linter that fails on Exception-class requests (except `socket: rw` for a
recipe on the catalog's reviewed container-manager allowlist, Arcane only today), published ports without a
reason, environment-value secrets, `latest` tags, missing digests and unknown fields; a signed index the agent fetches
itself, with rollback and freeze protection. Images: digests chosen when the revision is made, checked per platform;
where upstream signs images (cosign), the catalog's CI checks it and the detail page says so. Defaults start from the
least access that works: Cosmos's Filebrowser recipe mounted the host's `/`, ran as root and turned its own sign-in
off, and each of those is a refusal here, not a default.

### 7.4 Threats

| Part compromised | New with the Library | Still can't | Proved by |
| --- | --- | --- | --- |
| **Rigging control plane** | Draft install plans from any recipe it holds; claim "official" in its own UI | Get an unsigned or withdrawn recipe past the agent (which fetches the index itself); hold back a newer index; change the compose, digests or secrets after approval; read a secret | Hostile control plane double: forged index, swapped recipe bytes, a render that differs from the agent's, an old serial, a withdrawn revision |
| **Catalog repo or a maintainer** | Publish a harmful revision | Get past host policy (Exception class, protected paths, registries) or run without a host approval of the plan that shows it | Policy tests on hostile recipes (socket, `/` mount, `privileged`, host network, unlisted registry) |
| **Catalog signing key** | Release key: sign anything. Freshness key (CI): delay updates | Be accepted once removed from `policy.yaml`; vouch for a recipe with the freshness key; lock out the genuine index with an inflated serial (serials are tracked per release key) | Rotation, expiry and inflated-serial tests |
| **Registry, or a moved tag** | Serve different content for a tag | Change what runs: plans name digests, pulls are checked | Retag canary (v1 §8); a digest mismatch fails the step |
| **Arcane, or its deploy-capable key** | Root on the host: deploy any project with any mounts, outside Rigging's policy, and read host-stored secrets; change a Library project between check and deploy; ignore `down` | Make the agent run anything outside an approved plan, or pass a changed Library project as verified: the agent checks from Docker and raises a direct + Logbook alert. Containment is the admin's | Fake Arcane that swaps the compose after read-back, injects an environment value, or ignores `down`: verify fails, alert raised, plan `failed` |
| **The proxy (Caddy)** | Serve or misroute any route it carries, read its certificate key | Reach the agent's state or other credentials; change routes durably (the agent re-renders and reports drift) | The edge container mounts only its config, data and certificate folder |
| **An internet visitor, no gate** | Reach the app's own sign-in page | Reach an app with no sign-in, or a first-run page: refused or LAN only | `signin: none` refused without a gate; an off-LAN client gets Caddy's refusal during the first-run window |
| **A LAN client** | Try to reach a fresh app around the proxy | Reach it: no published ports, private bridges from the pool, host firewall evidence (v1 §4.1, check 4) | Direct container-IP and port tests after install, including the project's own network |
| **An app container** | Read its own secrets | Read another app's secrets or the agent's state | One file per reader, mode 0400; §5.4 mount tests |

## 8. API, MCP and Dock additions

| Call | Scope | Does |
| --- | --- | --- |
| `GET /api/v1/library?q=&category=&hostId=` | `read` | Recipe cards, with `fits` per host and the trust badge |
| `GET /api/v1/library/{catalog}/{id}` | `read` | The detail page's data |
| `POST /api/v1/library/{catalog}/{id}/install` | `plan` | Body `{ hostId, name, zone, access, answers, options }`. `201` with the draft plan |
| `POST /api/v1/apps/{hostId}/{appId}/update`, `.../remove`, `.../finish-setup` | `plan` | Draft plans |

New error codes: `library.not-found`, `library.untrusted`, `library.stale-index`, `library.expired-index`,
`library.withdrawn`, `library.question`, `library.no-executor`, `library.no-proxy`, `library.needs-gate`,
`library.platform`, `library.resources`, `library.registry`, `install.path-not-empty`. MCP gains read-only
`rigging_library_search`, and `rigging_plan` takes `kind: install | update | remove`. Dock: the `rigging.install`
surface (minimum height 160, subjects `hostname`), a Library section and Library search entries.

## 9. Work packages and order

The roadmap after the owner's trims: **(1) the Library and installs through Arcane** with the recipes of Library §3.6, then
the standalone path (direct Docker, and Caddy for hosts with no proxy); **(2)** certificate issue and renewal and the
renewal calendar; **(3)** UniFi, read-only audit plus port forwards; **(4)** update policy; **(5)** suite bootstrap.
Later adapters per kind (Library §4.6) and #49's work items slot in between, one at a time.

LW1 to LW3 and LW5's read half don't need v1's plan runtime; LW4, LW5's deploy half and LW6 wait for v1's WP1 (plan
and saga contract) and WP2 (agent plan runtime) and reuse WP4's create, inspect, start and network operations.

| WP | Scope | Depends on | Size |
| --- | --- | --- | --- |
| **LW1 Recipe schema and linter** | Schema 2 as JSON Schema, the renderer (substitution, render additions, parse), the linter rules, golden tests | none | M |
| **LW2 Catalog, signing and recipes** | `OwnWaters-Library` with CI (lint, digest and platform checks, render tests, weekly re-signing), index signing, the verifier shared by control plane and agent, the recipes of Library §3.6, each deployed and health-checked in CI | LW1 | M |
| **LW3 Library UI and read API** | Library page, search, filters, cards, detail, fits-this-host, catalogs in Settings, read routes, `rigging_library_search`, Dock section, search and `rigging.install` | LW1 | M |
| **LW4 Install plan and agent steps** | `install`, `update`, `remove` and `finish-setup` plans on v1's model; `secret.generate`, `stack.verify` with the full-config target; the agent's own index fetch and re-render; the install form with live checks | v1 WP1, WP2, WP4; LW1, LW2 | L |
| **LW5 Arcane adapter** | Read half now (capabilities, inventory, projects location); then deploy (create, read back, up, down, delete), NDJSON progress, opt-out labels, the spike on Library §4.2's open points; contract tests against pinned Arcane versions | Read half: none. Deploy: LW4 | M |
| **LW6 Standalone** | Direct-path `stack.create/up` (pull by digest, volume create), the Caddy adapter's route steps and its "no proxy yet" setup plan, the first-run LAN window and its client-address check, existing certificate files, the HomePort recipe and the route-move plan | LW4; #49's proxy adapter contract | L |
| **LW7 Tests** | Hostile control plane and catalog, canary secrets, retag canary, fake and real Arcane, the `:8443` run, `signin: none` refused without a gate, the firewall evidence covering every project subnet, one app's container unable to reach another app's database across bridges (installed and wired-only apps), "install then remove leaves only data" | All, as they land | M |
| **LW8 Docs** | `library.md` (using and writing recipes), `api.md`, `security-model.md`, `configuration.md` | All | S |

**First PR order:** LW1; LW2 and LW3 in parallel; LW5's read half; after v1's WP1 and WP2, LW4 and LW5's deploy half
against Arcane in CI; LW7 for that path; a NAS pilot through Arcane and HomePort (`whoami`, then Forgejo), following
the homelab rules and only when the owner says so, with the new `docker.subnetPool` and the host rule regenerated by hand
first (Library §10, item 7); then LW6.

## 10. Decisions and defaults

**Decided at the Suite sign-off, 2026-12-22:**

1. **Catalog home:** [`joshlove007/OwnWaters-Library`](https://github.com/joshlove007/OwnWaters-Library), Apache-2.0,
   with the owner-approval ruleset and the clean-room import rule (Library §3.5): Apache-2.0 or MIT catalogs only,
   notices kept in `NOTICE`, never GPL, AGPL or unlicensed catalogs.
2. **Starter recipes:** the 13 plus Arcane as the 14th ("add a container manager"), and `whoami` hidden for tests.
   SHIP is left out (its broker runs on a domain controller; it joins through bootstrap or the Linux broker), and so is
   Home Assistant while it needs host networking (Library §3.6).
3. **Signing:** an offline release key plus a CI key that only signs 30-day timestamps, with the owner's one-time key
   ceremony (Library §3.5). Unsigned local recipes work in development builds only, so the Arcane pilot isn't blocked
   on the ceremony.
4. **HomePort arriving on a Caddy host:** routes move into HomePort's proxy first, exactly condition 1, never two
   proxies for one name; forward auth comes after #49 (Library §6.5).
5. **The standalone path** (direct Docker, and Caddy on a host with no proxy) is in Library step 1, right after the
   Arcane pilot.

**Rigging-internal defaults, which stand:**

6. **Arcane's key:** a dedicated Arcane user with a custom role on one Arcane agent, made by hand in Arcane by the owner
   and entered straight into the agent on the host, never Arcane's static admin key. It isn't kept in the vault: it's a
   host-root credential (Library §4.2), and it can be revoked and remade in Arcane at any time.
7. **The NAS for the pilot:** a new `docker.subnetPool` in an unused range, `10.21.0.0/18` (64 networks, about 30
   apps, 65 lines in the host rule; `10.20.0.0/16` already holds `homeport` and `arcane-internal`), the host rule
   regenerated and re-applied by hand once, after a backup; `library.dataRoot` and `library.stacksRoot` separate from
   Arcane's projects directory; image pulls still refused on the NAS's Docker proxy, since Arcane pulls there; a
   development build of the agent until the key ceremony is done.
8. **Updates of apps that migrate data, before any backup capability exists:** allowed only with the plan's "no
   backup" acknowledgement (Library §3.4); `backup.run` joins the Arcane adapter before the first such update on the
   NAS.
9. **The first-run window on Caddy with no gate:** LAN only until Finish setup. It's a network rule for the setup
   window, not a sign-in.
10. **Also:** one Library executor per host for new installs (L2, Library §4.1); `updates.optout` required for a
    manager to deploy Library apps (Library §4.4); manager auto-update off for Library apps (L9); environment-only
    secrets refused on manager hosts (Library §3.3); published-port options declared but not offered in Library v1
    (Library §3.2); data from failed or removed installs kept as Leftovers (Library §4.5); third-party catalogs trusted
    only through `policy.yaml` (Library §3.5); certificates from existing files until step 2, with Caddy's own HTTPS
    off (Library §6.4).
## 11. Out of scope

- App requests from non-admins, user-facing app stores, ratings or payments.
- A Rigging-built gate, ever. The proxy adapter contract, forward-auth wiring and third-party gates are #49's designs.
- Building images, private registries, Kubernetes, multi-host apps, GPUs, apps that need host networking.
- Recipes that sign in by identity headers (v1 §6.1's later rule first), secrets typed in by the admin, and
  published-port options (Library §3.2).
- SHIP as a recipe (bootstrap, or its Linux broker later), and Home Assistant while it needs host networking.
- Everything in later roadmap steps: Rigging-issued certificates, router changes beyond port forwards, scheduled
  updates and standing approvals, SHIP and the rest of bootstrap, and adapters beyond §4.6's First column.
- Migration from Cosmos, CasaOS, Runtipi or Umbrel (importers, #43), deleting app data, and writing DSM (never).
