# Rigging design

**Status: proposal for review, 2026-12-22.** v0 (read-only discovery, §12) is built; everything after it is still a
proposal. Sections marked
**Decide** need the owner's call; each has a recommendation.

Rigging is the wiring service of a three-part suite: [HomePort](https://github.com/joshlove007/HomePort) (the portal),
[SHIP](https://github.com/joshlove007/SHIP) (identity) and Rigging. It wires each app, one you already run or a new
one, into your cloud: DNS name, certificate, reverse-proxy route, gate rule, sign-in client, portal tab, health check
and backup policy. The apps run on your Docker: Rigging starts, stops and redeploys them and shows what they use (CPU,
memory and disk), but it streams no logs and opens no shells. For that, keep the tool you like (Arcane first, Komodo
later), docked into HomePort.

## 1. Goals and non-goals

| Goals | Non-goals |
| --- | --- |
| Wire an existing app in minutes, with no file edited by hand, and unwire it leaving nothing behind | Log streaming or shells into containers (Arcane, Komodo, Portainer). Starting and stopping apps, their CPU and memory, and disk use are in |
| Show, for every app on a host, what it's wired to and what's missing | Our own reverse proxy or gate (HomePort has one) or identity provider (SHIP) |
| Work with what people already run: runtimes, proxies, DNS hosts, sign-in | Billing, a public SaaS, Kubernetes in the first milestones |
| Be safe to give the Docker socket and the DNS key to | Taking over containers nobody asked it to manage |
| Work alone; every integration (HomePort, SHIP, Arcane) is optional | Bundling other projects' catalogs that aren't Apache-2.0 or MIT |

Three audiences share one core: the homelabber with thirty containers, the family that wants its own photos and files,
and the small office that wants "our own Azure".

## 2. Components and trust boundaries

```mermaid
flowchart LR
  B[Admin browser] -- "UI, API, MCP" --> CP["Rigging control plane<br/>container, non-root<br/>no socket, no DNS key"]
  AG["Rigging agent<br/>one per host<br/>holds docker.sock, DNS and cert credentials"] -- "outbound only, signed messages,<br/>both keys pinned at pairing" --> CP
  AG -- "named operations" --> D[(Docker / compose)]
  AG -- "adapters" --> I[(Azure DNS, certificates, proxy)]
  CP -- "plans for its own parts" --> HP[HomePort /api/admin/v1]
  CP -. "later: client registration" .-> S[SHIP]
  B -- "approve (later: at SHIP with MFA)" --> S
```

| Part | Holds | Can | If compromised |
| --- | --- | --- | --- |
| **Control plane** (`joshlove007/rigging`) | Wiring records, plans, redacted inventory, its own signing key, a HomePort API token that can read (v0) and later **propose** plans, never apply them | Read inventory, compute status, **propose** plans, forward approved plans | Sees redacted inventory, can propose plans. **Can't apply anything**: every executor checks the approval itself (§5) |
| **Agent** (`joshlove007/rigging-agent`) | Docker socket, DNS and ACME credentials, generated app secrets, the approver's second-factor secret, host policy | Run named operations, only from approved plans | Root on that host. Kept tiny, no inbound port, pinned updates, a local lock switch |
| **HomePort** | Gate routes, tabs, its own sessions | Apply its own part of a plan (tab, gate rule) after its own approval check | Can't deploy containers or touch DNS |
| **SHIP** (later) | Identity, the approval signing key on its broker | Sign plan approvals; register OIDC clients from approved plans | As today: identity is tier 0 |

Rules that hold everywhere:

1. The agent makes **only outbound** connections. It never opens a port.
2. The agent offers **named operations** (§4), never a Docker API pass-through.
3. The control plane holds **no host rights and no infrastructure credentials**.
4. **No secret values** in API responses, plans, MCP results, logs, events or exports. Secrets are generated on the
   host, written to files only that app can read, and referred to by name.
5. **Discovered containers are read-only.** Rigging changes only what it was asked to manage (adoption, §4.3 and §7.2).

## 3. Data

| Where | What | Format |
| --- | --- | --- |
| Control plane `/data/rigging.db` | Hosts (id, name, agent public key, last seen), inventory snapshots, wiring records, plans and their status, audit, admin accounts | SQLite through EF Core, like HomePort |
| Control plane `/data/keys/` | Its message-signing key (ECDSA P-256, `control-plane.key`), ASP.NET Data Protection keys | Files, owner-only |
| Agent `/state` (a private host folder owned by the agent's user, by default `/var/lib/rigging-agent`; set as `stateDir` in `policy.yaml`) | `agent.key` (ECDSA P-256 signing), `agent-sealing.key` (X25519 sealing), `pairing.json` (pinned control-plane key and host id), `policy.yaml` (host-owned rules, §5.4), `approvers.json` (TOTP secrets, §5.3), `secrets/` (the agent's own credentials only: DNS, ACME, push service), `journal/` (append-only log of every operation), `state/` (applied plans, undo data) | Files |
| App secrets, outside `/state` and outside every allowed root (default `/var/lib/rigging-secrets/<app>/`; on the NAS `/path/to/rigging/secrets/<app>/`; set as `secretsRoot`) | Secrets the agent generates or unseals for an app. Compose mounts them read-only into that app only (`${SECRETS}` in recipes) | One file per secret **per reading user**, mode 0400, owned by the uid that reads it after any privilege drop (the recipe's `readers`, or a uid the person enters when wiring an adopted app, shown in the plan; never guessed from environment variables or the image's `USER`). When the app and its database both need a password, each gets its own copy. Never readable by other apps |

A **wiring record** is the desired state of one app: which containers it is, its host names, route, access rule, sign-in
kind, tab, health check, backup policy, and which DNS records and certificates Rigging created for it. Apply, drift
check, unwire and (later) quarantine all work from it.

## 4. The agent and its channel

### 4.1 Pairing

Pairing works like SHIP pairing its broker: a one-time code, no shared long-term secret.

1. In Rigging: **Hosts > Add host** shows a command with a one-time code (10 minutes, single use). The code is a public
   id and a secret, like `7KQ2-K7QX-M2PD`: Rigging stores the id and a hash of the secret, finds a submitted code by
   its id and compares the secret in constant time. A wrong secret counts only against the code its id names, which
   is burned after five; a submission with an unknown id burns nothing, so junk sent to the pair endpoint can't use up
   live codes (the endpoint is also rate-limited per address).
2. On the host the admin runs one command, which starts the agent for good with `run --url … --code …`; it pairs
   on its first start and remembers the code's hash, so a restart never sends it again. On Linux the command first
   creates the state folder owned by the agent image's user (uid 1654), because Docker would otherwise create a
   missing folder owned by root and the agent couldn't write its keys, and gives the agent the Docker socket's group.
   On Docker Desktop it uses a named volume. It never points an agent's container at a loopback address: Docker
   Desktop gets `host.docker.internal`, and elsewhere Rigging asks for an address. `pair` alone still works, and
   checks the folder is writable before it sends the code, so a wrong owner never uses the code up.
3. The agent creates its keys and sends its public keys and the code. The control plane answers with its public key and
   the host id.
4. Both sides show the same **6-word fingerprint** of the keys: the control plane's signing key, the agent's signing
   key, the agent's sealing key and the host id. The sealing key is included, so a swapped sealing key changes the
   words too. The agent prints it in the terminal and the UI shows it. The admin confirms they match. From then on
   both keys are pinned. Re-pairing needs a new code and
   replaces the old key (audited, and the agent records it in its own journal).

`pair` only writes the keys, `pairing.json` and (on re-pair) a journal entry to `/state`; it doesn't run the §5.4
checks. The long-running agent uses the layout §5.4 relies on. On the NAS, with the §13 paths (elsewhere the §3
defaults):

```yaml
services:
  rigging-agent:
    image: joshlove007/rigging-agent
    restart: unless-stopped
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /:/host:ro                                        # to resolve host paths and compare identity
      - /path/to/rigging/agent:/state                     # stateDir in policy.yaml
      - /path/to/rigging/agent:/path/to/rigging/agent     # also at its host path
      - /path/to/rigging/secrets:/path/to/rigging/secrets # secretsRoot
```

The agent refuses to start if `stateDir` and `secretsRoot` in `policy.yaml` don't match these mounts (§5.4).

Pairing trusts the control plane at that moment (like SSH's first connection). That's acceptable because **nothing the
channel carries can apply a change on its own**: approvals are checked by the agent against something the channel
can't forge (§5.3).

### 4.2 Channel

- The agent opens a WebSocket to `/agent/v1` on the control plane and keeps it open. Every message is signed with the
  sender's pinned key and carries a nonce, a timestamp (2 minutes) and the host id, so **integrity** holds end to end
  even when TLS ends at a reverse proxy (HomePort's gate or DSM), which would break plain mTLS.
- Signing is ECDSA P-256 with SHA-256, because .NET 11 has no Ed25519. The agent's X25519 key is only for sealing
  secrets sent to it (§4.3).
- **Confidentiality** comes from TLS, so a proxy that terminates TLS can read the traffic. That's acceptable because
  the channel never carries secret values (§6.1 redaction, §5.1 plans hold names only). Where the agent and control
  plane share a host, the agent connects over a private Docker network and skips the proxy.
- Requests are typed: `{ op, args, planId?, approval? }`. Answers are typed and redacted by construction.
- If the channel drops, the agent reconnects with backoff. Nothing queues on the agent while it's offline.

### 4.3 Operations

| Operation | Kind | v0 | Notes |
| --- | --- | --- | --- |
| `host.facts` | Read | ✅ | OS, Docker and compose versions, disk free, agent version (lock state from v1) |
| `inventory.list`, `inventory.get` | Read | ✅ | §6.1. Never environment variables, commands, file contents or secret-looking labels |
| `stats.app` | Read | | CPU and memory of one app's running containers, from Docker's stats. Numbers only, nothing kept |
| `inventory.writable` | Read | ✅ | What an app's containers keep in their writable layers, which a recreate or remove loses: how many files `docker diff` lists as added or changed, and up to five of their paths, never contents (not the layer's size: Docker sums it on the spot, and it counts the noise too). Left out as noise that a fresh container makes again: deletions (the image brings the file back), folders listed only because something under them changed, anything under `/tmp`, `/var/tmp`, `/run`, `/var/run`, `/var/lock`, `/var/cache`, `/var/log`, `/dev`, `/proc` and `/sys`, any `.cache` or `__pycache__` folder, `/etc/hostname`, `/etc/hosts`, `/etc/resolv.conf` and `/etc/mtab`, `/etc/passwd`, `/etc/group`, `/etc/shadow` and `/etc/gshadow` and their `-` backups (images such as linuxserver's rewrite them for PUID and PGID on every start), `.pid` and `.sock` files, and the mount points of the container's volumes and bind mounts, which Docker adds when the image doesn't have them. Redeploy (through Arcane) is refused while a container keeps anything else, or when Docker can't say, unless the request says to discard it ("Redeploy anyway"); every step that recreates or removes a container checks it first (v1 §4.1) |
| `firewall.plan` | Read | ✅ | Whether the host needs the firewall rule of design-isolation.md section 4, the scripts for it, and what the host's own report shows. Changes nothing |
| `stack.adopt` | Write | | Records a discovered project as managed **in the agent's own state** (project, compose snapshot hash). Docker can't relabel a running container, so labels (`io.rigging.*`) are added only when a later approved plan recreates it |
| `stack.apply`, `stack.stop`, `stack.start`, `stack.remove` | Write | | Managed projects only (§5.4); images pinned by digest when the plan is made, so the hash covers them; `remove` always keeps volumes: deleting volume data isn't offered until a verified backup and restore exists, because no undo can bring it back |
| `network.isolate`, `network.restore` | Write | | Puts an app on its private network with the edge, and removes the ways around the gate: published ports and shared networks (this recreates the container, and the plan says so). `restore` puts back the original exposure on Unwire |
| `secret.generate`, `secret.unseal` | Write | | Writes files in the app's secrets folder (§3), one copy per reading user, never in `/state`; unseals SHIP-delivered client secrets sealed to the agent's X25519 key |
| `dns.list` | Read | | Records in the allowed zones, with Rigging's ownership marker (v1; status and drift) |
| `dns.upsert`, `dns.delete` | Write | | Allowed zones only; touches only records Rigging owns (§7.2) |
| `images.updates` | Read | `images.updates` | Which digest each of the host's own images' tags points at now, from its registry: anonymous manifest `HEAD`, at most every 6 hours per image, backing off on 429 (FEAT-003) |
| `cert.ensure`, `cert.status` | Write / read | `cert.status` | Watch an existing certificate, or ACME DNS-01 later |
| `route.upsert`, `route.delete` | Write | | Proxies the agent writes to (Caddy, Traefik files, NPM). The HomePort gate goes through HomePort |
| `disk.usage` | Read | | What images, volumes and the build cache take, from Docker's `/system/df`. Names and sizes only, measured about once a day |
| `disk.cleanup` | Write | | Unused images or build cache, removed by Arcane once it shows it has one of this host's containers. Never volumes |
| `arcane.backups` | Read | ✅ | Each app's volumes and writable host folders, and when Arcane last backed each up, from its project and volume backup records. Read only; Arcane keeps the repository password |
| `arcane.backup` | Write | ✅ | "Back up now" for one app, through Arcane (its project backup, stopped for the copy, then volumes outside it). Never stops Arcane or Rigging |
| `backup.run`, `backup.restore` | Write | | After v1. Restore always goes to a new volume first |
| `lock`, `unlock`, `approvers add`, `plans show`, `plans approve` | Local CLI only | | The control plane can't call them |

**In v0 the agent's Docker client only knows GET requests.** The write operations don't exist in the v0 binary, so v0
can't change anything even if every other part is compromised.

## 5. Plans and approvals

> **Owner decision (December 2026):** there are no approvals on the host. An admin's action in Rigging happens at once;
> the agent's guardrails (named operations, one DNS zone, only Rigging's own records, audit) stay. HomePort's own plan
> approval still applies to HomePort changes its token can't make directly. The host CLI approval below is superseded.

### 5.1 Plans

Every change is a **plan**: a list of steps, each naming its executor (agent, HomePort, later SHIP), its operation and
its arguments, plus the state it was made against.

- The plan is canonical JSON (RFC 8785). Its **hash** is SHA-256 over that JSON. Plans never contain secret values, only
  names (`secret: immich/db_password`).
- Each plan has a readable **text** form, the same idea and shape as HomePort's (`+ dns  photos.example.com A 203.0.113.7`).
- Plans expire after 30 minutes. If the state changed since the plan was made (a container was recreated, a DNS record
  edited), apply refuses with "plan is stale" and nothing runs.
- Every step is idempotent and records how to undo itself. A failed step stops the run and offers "Undo what was done".

### 5.2 Risk classes

| Class | Examples | Approval |
| --- | --- | --- |
| Read | Inventory, status, plans themselves | None |
| Wire | DNS record, route, tab, health check, generate a secret | An approval (§5.3), bound to the plan hash |
| Change | Adopt a project, deploy or recreate containers, isolate on a private network (it recreates), unwire, delete DNS | An approval (§5.3), bound to the plan hash, and shown as destructive |
| Exception | Privileged containers, host network, host mounts outside allowed folders (other than the app's own secrets folder, read-only) | **Never by approval.** Only the host's own `policy.yaml` can allow them (§5.4), and never a mount at, inside or above the agent's state or the secrets root |

### 5.3 How an approval is checked

The executor checks the approval, never the control plane. The difficulty: a compromised UI can show you plan A and
ask you to approve plan B, and a TOTP code can't tell the difference. So **the person must read the plan on a display
the threatened parts can't fake**, rendered from the canonical plan by something they can't control.

- **Interim, default: approve on the host.** `rigging-agent plans approve <id>` always prints the complete plan from
  the agent's own copy and asks for a typed confirmation; the approval is bound to the hash of exactly what it printed,
  in one step, so there's no way to approve without seeing the plan (having the host is the proof, the same idea as
  the `admin approve-plan` command proposed for HomePort). The approval is used once and expires after 10 minutes.
  The printout is a complete rendering of every field the hash covers, and every string in it (names, images, DNS
  names, labels) is shown with control, bidi and invisible characters escaped visibly; plans that contain them in
  names, zones or images are refused outright. The push rendering below uses the same escaping and refusal rules, but
  it's only a summary (push services cap message size).
  The Rigging UI only shows the command to run. This is the only mode that meets "a compromised HomePort, SHIP or
  Rigging UI can't apply anything" without new infrastructure.
- **Interim, opt-in: TOTP plus a check code from an independent channel.** For approvals away from the host:
  1. The admin enrolls on the host: `rigging-agent approvers add alex` prints a QR code; the TOTP secret never leaves
     the host.
  2. The **agent** sends its own rendering of the plan and a random 4-character check code to a push service the host
     configures, which must **not** be reachable through or terminated by HomePort, Rigging or their proxies (for
     example Pushover, ntfy.sh, or email to an outside mailbox). The message is signed with the agent's key, and a
     future companion page or app can verify it.
  3. The admin types the TOTP code and the check code into Rigging. The agent accepts them only for that plan hash,
     once, within 10 minutes, and refuses a reused TOTP time step.

  Residual risk, said plainly: the push message is a summary, not the whole plan, and whoever controls that push
  service or the admin's phone could show a false one. So this mode is weaker than host approval, and that's why it's
  opt-in, per host, in `policy.yaml`.
- **Later, opt-in: SHIP's plan approval** (proposed for SHIP, not built yet). SHIP renders the plan from its canonical JSON on its own
  origin, asks for MFA, and returns a short-lived token with `authorization_details.plan_sha256` (RFC 9396), `acr=mfa`
  and the executor as audience. The agent, HomePort and SHIP's broker each verify it against SHIP's pinned broker key
  and use it once. This moves the trusted display to SHIP; a compromised SHIP portal could still mislead, which SHIP's
  design should address (for example a passkey-signed summary). So it's a per-host opt-in like the TOTP mode, and a
  host can still require CLI approval for "Change" plans (`approval.changeMode`, §5.4). Host approval stays the default.
- **HomePort's steps** (tab, gate rule) are approved by HomePort's own plan approval (proposed for HomePort's admin
  API, with a TOTP approval page). That protects HomePort from a compromised Rigging. A compromised HomePort can already change its
  own gate and tabs, with or without Rigging, so Rigging's guarantee is about the **agent's** steps: DNS, certificates,
  containers and networks. A plan that touches both shows two approvals. Read-only Rigging never needs either.
- When the host has a `notify` target (§5.4, recommended), the agent **pushes a signed note of every applied plan** to
  the admins itself, so a surprise is noticed even if every other part is compromised.

### 5.4 Host policy

`/state/policy.yaml`, written by a person on the host. The agent reads it; nothing remote can change it.

```yaml
stateDir: /path/to/rigging/agent          # required: host paths of the two protected folders (§5.4); NAS values,
                                          # the §3 defaults elsewhere
secretsRoot: /path/to/rigging/secrets
managedOnly: true                 # only adopted projects (agent state) or ones labelled io.rigging.managed=true
allowedRoots: [/path/to/docker, /path/to/photo]   # the agent's state and the secrets root can never be inside one
allowedZones: [example.com]
refuse: [privileged, hostNetwork, hostPid, dockerSocket, devices, capAdd]
exceptions:                       # per app, only here
  jellyfin: { hostNetwork: true }
images: { pinDigest: true, registries: [ghcr.io, docker.io, lscr.io] }
approval: { mode: host-cli, changeMode: host-cli }   # mode can also be totp-checkcode (with push:) or, later, ship (§5.3)
notify: { service: pushover, keyFile: /state/secrets/pushover }   # applied-plan notes; optional, recommended
```

Two folders are **protected**: the agent's state folder and the secrets root (§3). One test decides every mount, at
apply and again at every container start:

- **Protected folders.** Any mount at, inside or above a protected folder is refused, whatever `allowedRoots` or
  `exceptions` say. The one exception is an app's **own** secrets folder, read-only, for that app only.
- **Allowed roots.** Bind sources, and the `device` of bind-type `local` volumes, must be inside an allowed root or a
  policy exception. An app's own secrets folder (read-only) is allowed as well. Plain named volumes (Docker's own
  storage) don't need an allowed root.
- **Volumes.** A `local` volume is allowed only with no `driver_opts`, or with bind options (`o` contains `bind`) whose
  `device` passes the checks above. A `local` volume that mounts a disk, NFS or CIFS share (any other `type`) and any
  other volume driver are refused unless the policy names them, and even then can't reach a protected folder.
- **How paths are checked.** The agent container mounts the host's root read-only at `/host` (it already holds the
  Docker socket, so this adds no power) and its two protected folders at their host paths (the state folder also at
  `/state`, the path this document uses). It resolves every host path itself under `/host`, following symlinks the way
  the host would (absolute targets under `/host` too), then compares **file identity** (device and inode of the folder
  and each of its parents), not path strings. A host path it can't fully resolve is refused. On Docker Desktop "the
  host" is Docker's VM, and the same check runs there.
- **At agent start.** It checks that its own protected mounts have the same identity as the configured paths under
  `/host`, and that no protected folder overlaps an allowed root or exception in either direction. Otherwise it
  refuses to start.
- **At every container start.** Docker follows symlinks each time a container starts, so a folder swapped for a
  symlink after apply would slip through a one-time check. The agent re-runs the same test on every `start` event of a
  managed container and stops it, with an alert, if it fails. That still leaves a short window at start; the design
  says so rather than claiming more.

`rigging-agent lock` makes the agent read-only until someone on the host runs `unlock`.

## 6. Discovery (v0)

### 6.1 What the agent reports

| Reported | Never reported |
| --- | --- |
| Containers: id, name, state, health, restart policy, created, image reference and digest | Environment variables |
| Compose project, service, working folder, config files, config hash | Command and entrypoint arguments |
| Published ports (address, host port, container port, protocol), and exposed ports (port, protocol: the container's, or its image's when it lists none) | File contents, including compose files |
| Networks, the container's address and aliases on each; whether a container is on the default `bridge`. The host's Docker networks with their IPAM subnets (IPv4 and IPv6), not their options or labels | Values of labels not on the allow list |
| Mounts: type, destination, named volume (with its driver and, for `local` volumes with options, the `type` and device path), bind source path, read-only | Secrets, Docker secret contents |
| Label **keys**, and values only for named keys, each with its own check: `com.docker.compose.project`, `.service`, `.config-hash`, `.project.working_dir` and `.project.config_files` (paths), `.depends_on` (service names and Compose's conditions, to tell one-shot steps from stopped services) and `.oneoff` (True or False), `org.opencontainers.image.title` and `.version`, and Rigging's own `io.rigging.managed`, `.app` and `.plan` (fixed formats). A value that fails its check is dropped | Anything from inside a container; URLs with credentials (for example in `org.opencontainers.image.source`) |
| Risk flags: privileged, host network, socket mounted, devices, `cap_add` | |
| A container Docker lists but can't inspect, or one with a local volume Docker can't inspect: only its id, name, state, created time, image and labels (as above), plus its health in the volume case, marked **not inspected**, so its unknown ports, mounts, risk and (otherwise) health never read as safe | |

Names and labels are written by whoever made the container, so they're **untrusted text**: shown as text only, and
fenced in MCP results (§10).

### 6.2 "Wired" status per app

An **app** is a compose project, or a standalone container. For each, the control plane works out:

| Column | How it's found (v0) | Shown as |
| --- | --- | --- |
| Address | HomePort gate apps whose upstream matches one endpoint of this app exactly: host address and published port, or container name, alias or address on a network the edge shares, plus a published or exposed port. Anything ambiguous (two candidates) is shown as "unknown", never guessed. A container Docker couldn't inspect could be behind any route, so its app's address is "unknown" and so is every route it could be. The built-in index only suggests a name | `photos.example.com`, "none" or "unknown" |
| DNS | Public resolve of the address, compared with the expected public addresses when they're set (v1 adds an Azure DNS read through the agent, `dns.list`) | ✅ / ⚠️ wrong IP / ❌ |
| Certificate | TLS probe of the address: issuer, names, expiry | ✅ expires in 61 days / ⚠️ < 14 days / ❌ |
| Route and gate | HomePort `GET /api/admin/v1/gate/apps` | Gate rule summary ("Admins, and anyone on the LAN") |
| Tab | HomePort `GET /api/admin/v1/tabs` | Tab name and category |
| Sign-in | Two separate things: what the app **supports** (built-in index: OIDC, gate only, its own) and what's **configured**, which v0 can't see inside the app and shows as "unknown" (v1 learns it from Rigging's own wiring record) | "Supports OIDC; configured: unknown", "Sign-in: HomePort gate". Never "SSO" unless it's verified |
| Health | Docker health check, plus HomePort's gate health, or for an app HomePort doesn't list, Rigging's own HTTP check (C25, [contract-health.md](contract-health.md)) | ✅ / ❌ / "no check" |
| Backups | What Arcane recorded for the app's volumes and host folders (`arcane.backups`) | "Backed up 3 hours ago, with a copy off this host" / "No Arcane backup of pgdata". "unknown" when it can't be checked, never "no backup" |
| Exposure | Any published port bound to a non-loopback address (`0.0.0.0`, `::`, or a specific LAN or public address), on the default bridge, risk flags, any container Docker couldn't inspect, and a Docker network (other than `host` and `none`) whose subnet isn't private or special-use space (RFC 1918, RFC 6598, loopback, link-local, IPv6 ULA), with a free private range to use instead when Rigging can find one. A network no container is on is a note above the table. Report only: Rigging doesn't change networks | Warnings, e.g. "reachable from the LAN on port 8989, bypassing the gate" |

Recognition uses a small built-in index of image names to app names, icons, categories, a suggested address and a
sign-in hint (OIDC, gate only or the app's own) (icons loaded at run time
from homarr-labs/dashboard-icons, Apache-2.0, as HomePort does).

## 7. Adapters

Adapters are the one place Rigging uses interfaces, because each has several real implementations.

### 7.1 Catalogue

| Kind | First | Later | Notes |
| --- | --- | --- | --- |
| Runtime, direct | Docker Engine API over the local socket, with our own tiny client (a dozen endpoints), and the `docker compose` CLI for apply | Podman | No third-party Docker library in the tier-0 agent |
| Runtime, delegated | | Arcane (REST, BSD-3), Portainer, Komodo | For hosts where another tool holds the socket. Rigging's own steps still go through the agent's named operations and approvals |
| Socket gateway | | A policy-checking Docker endpoint for Arcane (proposed in the suite's container-manager notes) | After v1, off by default, see below |
| DNS | Azure DNS (ARM REST, a service principal scoped to the zone) | Cloudflare, Pi-hole | |
| Certificates | Watch an existing certificate (DSM's wildcard): file or TLS probe, report expiry | ACME DNS-01 with lego (MIT) as an external binary | One wildcard per zone preferred |
| Proxy | HomePort gate, through HomePort's API | Caddy (admin API on a Unix socket), Traefik (file provider), NPM | DSM: one wildcard rule to the edge, set up once by hand, never written by Rigging |
| Identity | | SHIP client registration by approved plan; authentik, Keycloak | |
| Backup | | restic | After v1 |

**The socket gateway is a different, weaker tier, and this design says so.** The suite's container-manager notes sketch a
Docker-compatible endpoint that lets Arcane start, stop, exec and read logs without approvals, refusing only dangerous
creates. That's a big improvement on giving Arcane the raw socket, but it **does not** meet Rigging's rules: operator
actions aren't approved plans, and inspect and logs can show secrets. So it's an explicit host opt-in in `policy.yaml`,
off by default, labelled in the UI as "Arcane has operator rights on this host", and Rigging's guarantees (§2) cover only
what goes through named operations. Its job is to shrink what a compromised manager UI can do, not to carry Rigging's
changes.

### 7.2 Ownership

Every adapter touches only what Rigging created, and checks before every write:

- Containers: adopted in the agent's state, or labelled `io.rigging.managed=true`, `io.rigging.app=<id>`,
  `io.rigging.plan=<hash>` (labels are added the first time an approved plan recreates them).
- Azure DNS record sets: metadata `rigging=<host-id>/<app-id>`.
- HomePort: gate apps and tabs with `owner: rigging` and `ownerRef: <app-id>` (needs HomePort, §11).
- Anything else found is shown, never changed. Changes made outside Rigging to things it owns are reported as drift,
  with an "Adopt this change" plan. Rigging never silently overwrites them.

## 8. Lessons from the Cosmos Cloud evaluation, fixed by design

From hands-on testing of Cosmos Cloud 0.24.2 (notes in our own words; no code read while writing Rigging).

| Cosmos problem | Rigging rule |
| --- | --- |
| OAuth `state` derived from the path, PKCE verifier deterministic | A random `state` (at least 128 bits) and a separate PKCE verifier of 32 random bytes, base64url without padding (43 characters, RFC 7636 §4.1), both per sign-in, single use and bound to the session |
| Any port other than 443 broke redirects and OIDC discovery | Every absolute URL is built from one configured public base URL, including its port. CI runs on a non-443 port |
| Backup export dumped every container's environment variables | The agent never reads environment variables. Exports are desired state with secret **names**. A canary test fails if a seeded secret appears in any response, plan, log or export |
| The market's "admin only" was silently ignored after a field rename | One access model; unknown fields are errors; recipe and plan schemas are versioned and tested end to end ("admin only" in a recipe must end as an Admin-only gate rule) |
| Hand-made apps left on the default bridge, so `X-Cosmos-User` could be spoofed | Wiring an app **isolates** it: its own network `rigging-<app>` shared only with the edge, published ports and other shared networks removed (a recreate, shown in the plan), then verified by probing from outside. If isolation can't be completed, the app shows "isolation incomplete", the gate rule says the app is reachable another way, and header-based identity is never turned on for it. Unwire restores the original exposure |
| Logout didn't end a 14-day session | Server-side sessions, revoked on sign-out, password change and "sign out everywhere" |
| Took over containers it didn't create, with one-click delete and auto-update | Read-only until adopted by an approved plan |
| Self auto-update on by default | Pull-only, pinned updates, opt-in, announced in the Logbook |
| Destructive actions without confirmation | "Change" plans are marked destructive and need an approval (§5.3) |
| Secrets and keys in a plaintext config file | Keys and secrets in owner-only files, never in the database the UI reads |

Ideas worth keeping from Cosmos (ideas only): recipes with a short install form that renders a reviewable result,
copyable invite links when there's no mail server, sudo-style re-authentication for admin actions, a socket proxy for
apps that want the socket, and alert rules whose destructive actions are off by default.

## 9. Recipes

A recipe is plain compose plus one `x-rigging` block, so it stays a valid compose file (the pattern CasaOS and Runtipi
use; our format and our own words).

```yaml
services:
  immich-server:
    image: ghcr.io/immich-app/immich-server:v2      # pinned to a digest when the plan is made
    volumes: [ "${DATA}/upload:/usr/src/app/upload" ]
    secrets: [ db_password ]
secrets:
  db_password: { file: "${SECRETS}/db_password" }   # generated on the host by the agent

x-rigging:
  recipe: 1
  id: immich
  name: Immich
  category: Photos
  match: { images: [ ghcr.io/immich-app/immich-server ] }     # for discovery
  questions:                                                   # 1 to 3, with good defaults
    - { id: DATA, label: "Where should photos live?", type: path, default: /path/to/docker/immich }
  http: { service: immich-server, port: 2283, health: /api/server/ping }
  address: { suggest: photos, modes: [subdomain] }
  access: { default: everyone-signed-in, adminPaths: [ /admin ] }
  identity: { oidc: { redirect: [ /auth/login, /user-settings, "app.immich:///oauth-callback" ] } }
  secrets: { db_password: { readers: { immich-server: 1000, database: 999 } } }   # example uids, after any privilege
      # drop; the agent writes one copy per reader and points each service's secret at its own copy
  backup: { volumes: [ upload ], preHook: { service: database, run: [ pg_dumpall, -U, postgres ] } }
  security: { privileged: false }                              # checked against the host policy
```

The install flow is the plan: answer the questions, see the **rendered result** (the compose that will run, the DNS
name, the route and who gets in, the tab, the health check) as one plan, approve, watch each step tick green. Discovery
("wire what's running") and recipes ("add a new app") produce the same kind of plan. Catalogs under Apache-2.0 or MIT
may be imported with notices; GPL, AGPL and unlicensed ones are only read at run time from a copy the user points at.

## 10. UI, API and MCP

- **UI:** Blazor with MudBlazor and the shared design tokens ([OwnWaters `docs/branding/tokens.md`](https://github.com/joshlove007/OwnWaters/blob/main/docs/branding/tokens.md)), like HomePort and
  SHIP. The tokens, theme, status chip, empty state and sign-in frame come from the shared library
  ([design](https://github.com/joshlove007/OwnWaters/blob/main/docs/design-common-library.md), C27), a git submodule. Pages: **Apps** (the wired-status table), **Hosts**, **Plans**, later **Recipes**. Works standalone at its own
  address.
- **Dock app** inside HomePort: `/.well-known/dock-app.json` with sections Apps, Hosts, Plans and Settings
  (`requires: admin`), and capabilities `theme`, `navigate`, `sections`, `badge` ("3 apps not wired", "1 plan
  waiting"), `search` (apps and hosts) and `shortcuts`. Pairing page per Dock §10. Sign-in and pairing approvals always
  open at the top level, never inside the frame; account, token and sign-in settings pages work docked, framable only
  by the docking list (decided 2026-12-31).
- **Sign-in to Rigging:** v0 has local admin accounts with TOTP, created with a CLI command (like HomePort's
  `create-admin`). A generic OIDC client (Entra, SHIP later) comes later (§13.3). Rigging never trusts identity headers from a
  proxy.
- **API** `/api/v1`, with HomePort's conventions: JSON, problem+json errors, ETags, `PUT` by natural key, cursor pages,
  write-only secrets, OpenAPI at `/openapi/v1.json`. Tokens are named and scoped (`read`, `plan`, `apply`). **No token
  can approve.**
- **MCP** at `/mcp`, stateless HTTP with a bearer token, using the official C# SDK: `rigging_overview`,
  `rigging_diagnose`, `rigging_get`, `rigging_schema`, `rigging_plan`, `rigging_apply`, `rigging_plan_status`.
  `rigging_apply` on an unapproved plan answers with a URL for the person to approve. Container names, labels and app
  text are returned as untrusted data, fenced, never as instructions.

## 11. What Rigging needs from HomePort and SHIP

**HomePort** (`/api/admin/v1`, being built now):

| Need | For | When |
| --- | --- | --- |
| A scoped API token kind Rigging can hold: `read` (tabs, categories, groups) and `gate:read` in v0; `config:plan` added in v1 | v0 status, v1 plans | v0 |
| `GET /gate/apps`, `GET /tabs`, `GET /categories`, `GET /groups`, gate health per app | v0 status | v0 |
| An `owner` (`homeport`, `rigging`, `external`) and `ownerRef` on gate apps and tabs; HomePort refuses Rigging-token **plans** that touch items Rigging doesn't own | Safe plans | v1 |
| Config plan and apply for gate apps and tabs. A plan made with a plan-only (Rigging) token always needs a person's approval in HomePort before it applies, **Normal-risk steps such as tabs included**, not only High changes (TOTP now, SHIP token later) | v1 wiring | v1 |
| Dock host v1, so Rigging can be docked | v0 UI | v0, or a plain framed tab until then |
| Logbook intake for signed CloudEvents | Events | Later |

**SHIP:** plan-approval tokens (proposed), and OIDC client registration from an approved plan with the client secret
sealed to the agent's key. Neither is needed for v0.

## 12. Milestones

### v0: read-only discovery

- **Agent:** pairing, the signed channel, `host.facts`, `inventory.list/get`, `cert.status` by TLS probe. GET-only
  Docker client. Image `joshlove007/rigging-agent`.
- **Control plane:** admin sign-in with TOTP, Hosts (pair, fingerprint, last seen), Apps (wired-status table, §6.2),
  a HomePort connection (token, read-only), JSON API, MCP read tools, Dock manifest.
- **Tests:** redaction canary (env vars, command args and label values seeded with markers must never appear; credentialed URLs and
  token-like strings seeded under the allowed keys, such as `org.opencontainers.image.title`, `.version`,
  `com.docker.compose.project.working_dir` and `io.rigging.app`, must be dropped by their field checks; and
  `org.opencontainers.image.source` is never reported at all), endpoint matching with
  duplicate ports and aliases (must say "unknown"), signed-message
  replay and tamper tests, pairing code reuse and expiry, status matching against a fake HomePort, a non-443 port run.
- **Where:** Docker Desktop on the owner's PC first, with a few test containers. The NAS only after the owner says so, following
  the homelab rules (back up first, read-only, agent alongside the existing socket proxy).
- **Done when:** every container on the test host shows up as an app with an honest wired status, the agent can't
  change anything, and nothing secret is visible anywhere.

### v1: wire one app end to end

"Wire this app" for an existing Immich: the DNS name checked (Azure DNS writes only in an isolated subzone), the existing wildcard certificate, a HomePort gate route and tab,
isolation on a private network (removing the published port, which recreates the container), health. The agent's
steps are approved on the host (host CLI in v1; TOTP plus check code later) and the gate route and tab in
HomePort: two approvals (a host that opts into SHIP's approval later can cover both with one). **Unwire** removes every trace and restores the
original exposure. Target: under 5 minutes, no file edited. SHIP sign-in client when SHIP's provider ships. Tests include a plan seeded
with ANSI and bidi sequences, which `plans approve` must refuse or show escaped. The detailed v1 proposal is
[design-v1.md](design-v1.md).

### After

Recipes and "add a new app", the Arcane adapter and socket gateway, backups with restore tests, Caddy and Traefik,
Cloudflare and Pi-hole, quarantine, multiple hosts.

## 13. Decide

1. **Approval in the interim:** host CLI approval by default, with TOTP plus a check code from an independent push
   service as a per-host opt-in (§5.3)? *Recommendation: yes. On your NAS, CLI approval over SSH for v1, and Pushover
   as the opt-in once you want approvals from the phone. SHIP's approval becomes a third approval mode later, also opt-in.*
2. **Agent on the NAS:** a container with the socket (alongside the socket proxy at first), or a DSM host service?
   *Recommendation: a container, `rigging-agent`, its `/state` folder at `/path/to/rigging/agent` and app secrets
   under `/path/to/rigging/secrets`, both owned by root and outside `/path/to/docker`, which stays the allowed root for
   your existing apps.*
3. **Rigging's own sign-in for v0:** local admins with TOTP plus generic OIDC (Entra), or only behind HomePort's gate?
   *Recommendation: local admins with TOTP, and behind the gate (Admin) as a second layer.*
4. **DNS:** per-app records, or a wildcard record with per-app routes?
   *Recommendation: per-app records owned by Rigging; a wildcard only if you prefer fewer DNS writes.*
5. **When may the agent hold the Azure DNS credential?** *Recommendation: not in v0; v1 on the NAS after the v0 review.*
6. **UI technology:** Blazor and MudBlazor like the siblings? *Recommendation: yes.*
