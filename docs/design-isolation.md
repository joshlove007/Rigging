# Rigging design: network isolation ("close the side door")

**Status: Approved, 2026-12-30.** It replaces the
isolation parts of [design-v1.md](design-v1.md) (D7, the direct-routing part of v1 §2.4, `stack.isolate` and
`stack.restore` in v1 §4.1, and the isolation half of v1 §7). The rest of v1 is unchanged. It follows today's
model as built ([security-model.md](security-model.md)): an admin asks, the change is audited, and there's no approval
step on the host.

## 1. The goal

Today **Rig** puts an app behind HomePort's gate, but the app's own port stays open. Immich is reachable at
`192.168.1.10:2283` by anyone on the LAN, without the gate's sign-in. Isolation closes that side door:

- **What it protects against:** a device on the home network (a guest phone, a hacked smart plug, a compromised PC)
  reaching an app directly, skipping the gate; and one compromised container reaching other apps' containers and
  databases. After the NAS compromise in December, that second one matters most.
- **What it doesn't:** bugs in the app itself (anyone the gate lets in can still attack it), a compromised gate
  (HomePort reaches every isolated app), anything with root or Docker access on the NAS, and the app's own outgoing
  traffic (it can still reach the internet and the LAN). It's one layer, not a sandbox.

An isolated app has **no published ports**, is on **its own stack's networks plus one network shared only with the
gate**, and nothing else.

## 2. Options

| | A. Per-app network shared with the gate (**recommended**) | B. One shared `rigged` network | C. Firewall rules only |
| --- | --- | --- | --- |
| How | Rigging makes `rg-<app>` (internal, its own /24 from the pool) and connects the gate and the app's web service to it. Published ports and networks shared with other stacks are removed | Every rigged app and the gate join one network. With Docker's `enable_icc=false` the gate can't reach the apps either (it blocks all traffic between containers on that bridge), so in practice it's ICC on | Ports stay published; a host rule drops LAN traffic to them except from the gate |
| Stops LAN side door | Yes (plus §4 on old engines) | Yes (plus §4) | Yes |
| Stops app to app | Yes | **No**: every rigged app reaches every other | No |
| Recreates the app | Once, to drop published ports | Once | No |
| Undo | Exact (§2.4) | Exact | Rigging never writes the host firewall (§4), so a person undoes it |
| One click | Yes | Yes | **No**: a manual root step per app |

**Recommendation: A.** It's the only option that also keeps a compromised app away from the others, and it's what the
Library already plans for new installs ("apps are born isolated", design-library L8), so both use one pool, one
naming rule and one firewall rule. Its cost is one network per app; the gate container ends up on one network per
isolated app, which is fine for the tens of apps a home server has.

### 2.1 How A works, in order

The order keeps the app reachable through the gate the whole time, apart from the recreate itself.

1. **Network (live).** Create `rg-<app>`: `internal`, a free /24 from the subnet pool, bridge name `rg-s<n>` (so the
   firewall rule of §4 never needs changing), labelled `io.rigging.app`. Connect the gate container and the app's web
   service, with the alias `rg-<app>`. No restart.
2. **Route.** Change the gate route's upstream from the host port (`http://192.168.1.10:2283`) to the alias and the
   container port (`http://rg-immich:2283`), with a `gate.app.update` plan op (HomePort's
   `PATCH /api/admin/v1/gate/apps/{id}`, which updates Rigging's own gate app in place). It sends `If-Match` with the
   version Rigging read; on `412` Rigging reads the app again and re-plans, never overwrites. HomePort refuses a change
   to another owner's app (`403 owner.not-yours`). Check the public name answers.
3. **Recreate (the one restart).** Add a Rigging-owned override to the app's compose project (2.2). For each changed
   service it sets `ports: !reset []` and `networks: !override` with the service's own stack networks plus
   `rg-<app>` (external, with the alias), so networks shared with other stacks drop out. Then `up` with
   `pullPolicy: "never"` and `forceRecreate: false`, so only the changed services restart.
4. **Verify.** From the agent's own reads: no published ports, networks exactly as planned, the same image ID as
   before, the public name works, and nothing outside the gate and the app's own stack can reach it (§4.3).

### 2.2 The compose change, and keeping the gate connected

**Additive override (chosen, when the project has no override yet).** Arcane gives a project exactly one override
file, `compose.override.yaml` (the project update takes one `overrideContent` and a `removeOverride` flag). When the
project has none, Rigging writes it and owns all of it, so the user's compose file is never edited. The plan shows the
override in full, it carries a `# rigging: isolated (Unrig removes this)` comment, and it's visible in Arcane.
Rigging keeps no copy of the user's compose text anywhere (it can hold secrets): the isolation record holds only the
hash of the user's file at isolation time, the override's hash, and Arcane's project revision id from before the
change.

**Unrig removes the override only if it's still Rigging's.** It sends `removeOverride` only when the live override's
hash equals the one Rigging recorded. If the owner edited it in Arcane since, Unrig uses the three-way merge below on the
override file instead, and stops with the difference shown on a conflict.

The reviewer checked that Arcane's compose-go (v2.18.0) accepts `!reset` and `!override` (only `!reset` can take
`ports:` away in an override). Stage 1 still confirms (§6) that Arcane loads the override for this project, which it
skips when the project sets `COMPOSE_FILE`, and that `pullPolicy: "never"` with `forceRecreate: false` recreates only
the changed services.

**Fallback: a three-way merge**, used when the project **already has its own override** (Rigging edits that file,
never the main one) or the override can't be used (a project that sets `COMPOSE_FILE`: Rigging edits the main file).
Rigging records only the file's hash and **Arcane's project revision id** from before the edit, never a copy. Unrig is
then a three-way merge of that revision (original), Rigging's edited text and the current file: the owner's later edits are
kept, Rigging's additions are removed **and** its deletions (`ports:`, shared networks) are put back, and the file is
written back as a whole, never with `removeOverride`. Any conflict stops Unrig with the difference shown; it never
writes a half-restored file. On the agent's own path (§3), which has no revisions, the original text goes into the
agent's encrypted secret store, never a plain file.

**The gate after a HomePort recreate.** The app's side is in its compose project, so a later redeploy keeps it
isolated. The gate's side is a live connect, so **every recreate of HomePort's container (each HomePort update, and
the mount step of #107) drops all its `rg-*` connections, and every isolated app fails through the gate until they're
back**; HomePort's once-a-minute health check marks them down in that window. To keep the window to seconds:

- The agent watches Docker's event stream and runs `isolation.repair` as soon as the recorded gate container's ID
  changes, instead of waiting for the 60 s inventory scan (`Rigging:Agents:InventoryInterval`), which stays as the
  backstop. `GET /events` is a long-lived stream, so the wollomatic proxy passes it only if its GET allowlist includes
  `^/v1\.\d+/events`; stage 2 adds that entry to the agent's install docs in configuration.md, and the agent shows
  "events stream not allowed" on the Host page when it's missing. The stream ends on every Docker daemon restart, so
  the agent reconnects with a backoff and **runs repair on every reconnect**, which catches an event missed while it
  was down.
- Every Rigging operation that recreates HomePort runs repair as its last step.
- Repair is audited and touches only the recorded gate and the recorded `rg-*` networks.

The cleaner fix is to put the `rg-*` networks into HomePort's own compose file, as #107's mount step edits it, so a
recreate keeps them. That changes HomePort's deployment, so it needs the HomePort chat's agreement (§6) and isn't
assumed here. The Rig page and §2.3 say plainly that a HomePort update can drop isolated apps for a few seconds.

**The writable-layer guard applies.** Before step 3 the agent runs `inventory.writable` on every container the plan
will recreate. If one keeps data in its writable layer, the plan stops there, as Redeploy does since #96, and offers
either **Isolate partly** (steps 1 and 2 only: the gate path moves, the port stays open, status says so) or the same
"discard and continue" confirmation Redeploy uses. Unrig checks the same thing before its own recreate.

**Pulling never happens.** The plan records the image ID each service runs. Before the recreate the agent checks the
tag still resolves locally to that image ID; if someone pulled a newer one, the plan refuses ("redeploy first") so
isolation never quietly upgrades an app. The `up` uses `pullPolicy: "never"`, not today's `missing`, so a tag removed
between that check and the `up` fails instead of pulling. Arcane's `redeploy` action always pulls, so isolation never
uses it.

### 2.3 What breaks, and what happens

The plan names each of these before the click, using the inventory Rigging already has.

| Setup | What happens |
| --- | --- |
| A database or cache in the same stack | Nothing: they stay on the stack's own network |
| Apps in other stacks that reach it over a shared network (say `proxy`) | They lose it. The plan lists them by name. Each shared network has a **Keep connected** switch; a kept network makes the status "partly isolated: still on `proxy`" |
| LAN clients using `192.168.1.10:2283` (a phone app, a script) | They need the public name. The plan says so |
| Something that reaches the app's container IP | Breaks; container IPs change on recreate anyway |
| Host-network, macvlan or ipvlan apps (Home Assistant) | Can't be isolated: they sit on the LAN directly. Shown as "can't isolate: host network", no button |
| Containers made with `docker run`, or stacks neither Arcane nor the agent's own operations manage (§3) | Steps 1 and 2 only ("partly isolated"), since there's no compose project to change. The UI says what would make full isolation possible |
| Rigging's control plane, Arcane, the socket proxy, HomePort, or anything the agent's or control plane's configured addresses point at (`Rigging:PublicUrl`, `RIGGING_ARCANE_URL`, the HomePort URL) | Can't isolate, no button, with the reason: agents reach the control plane and Arcane on their published ports, so isolating either cuts off the agent that would Unrig it, and HomePort is the gate itself. The plan builder checks this against the live configuration and the containers that serve those addresses, not a list of names |
| The project already has its own `compose.override.yaml` | Rigging edits that file instead of owning a new one; the plan shows the diff and says Unrig will merge rather than remove (2.2) |
| The owner edited Rigging's override in Arcane after isolating | Unrig sees the hash changed and merges instead of removing the file, so their edit isn't lost; a conflict stops Unrig with the difference shown |
| HomePort's container is recreated (an update, #107's mount step) | Isolated apps fail through the gate for a few seconds until repair reconnects it (2.2). Said on the Rig page |
| An edge that isn't a container (DSM's reverse proxy) | Can't use a Docker network. Later option: publish on `127.0.0.1` only, which is safe only on Engine 28 or later (older engines let LAN neighbours reach loopback-published ports) |
| A port Docker picks (`"2283"`, a range) | Unrig can't restore it exactly, so it's refused (same rule as v1) |

### 2.4 Unrig undoes it exactly

Unrig runs the steps backwards from the isolation record, never from guesses:

1. Remove Rigging's override if its hash still matches (otherwise, and on the fallback, write the three-way merge of 2.2) and `up` with
   `pullPolicy: "never"`. The user's own file, with any edits the owner made since, brings the ports and original networks
   back. Right after, the agent connects the app to `rg-<app>` again live, so the gate path still works.
2. Point the gate route back at the original upstream, with `gate.app.update` and `If-Match` as in 2.1 (on `412`,
   read again and re-plan).
3. Disconnect the gate and the app from `rg-<app>`, delete the network, release its /24.

Because the change is additive, the owner's later edits to their own file are never touched, and nothing Rigging took away
stays taken away. Afterwards the agent compares the inspect output with the record taken before isolation (ports,
networks, aliases, image ID). If the owner's file changed since, the expected result is their current file without the
override, and the plan says so before the click; any other difference is reported.

## 3. Who does the Docker writes

Isolation uses one of two write paths, behind one small adapter, and the steps are the same on both:

- **Arcane, when it's set up on the host** (the NAS). The agent's Docker client stays GET-only and the socket proxy
  stays as it is. The Arcane key is already "root on the host" (configuration.md), so this adds no new power, only new
  permissions on that key, named when missing as today.
- **The agent's own container write operations otherwise.** The owner decided today that the agent gets its own narrow,
  named write operations for projects Rigging made or adopted; that has its own design, coming separately. Isolation
  uses those operations and adds nothing raw. Without Arcane and for a project that isn't Rigging-made or adopted,
  only steps 1 and 2 are possible (2.3).

On the Arcane path (paths confirmed in Arcane's source; agent paths are `/api/agents/{env}/...`, as today):

| Arcane call | Permission | Used for |
| --- | --- | --- |
| `GET .../networks` | `networks:list`, `networks:read` | Plan and repair: find `rg-*` networks by label |
| `POST .../networks` (IPAM subnet, `internal`, labels, the bridge-name driver option) | `networks:create` | Step 1 |
| `POST .../networks/{networkId}?action=connect` and `?action=disconnect`, with `aliases` in the body | `networks:connect`, `networks:disconnect` | Step 1, Unrig, repair |
| `DELETE .../networks/{networkId}` | `networks:delete` | Unrig |
| `GET .../projects/{id}/compose` (built), the project update call, project revisions (fallback only) | `projects:read`, `projects:update` | Step 3, Unrig |
| `POST .../projects/{id}/deploy?action=up` with `pullPolicy: "never"`, `forceRecreate: false` (built, with `missing` today) | `projects:deploy` | Step 3, Unrig |

`networks:prune` is never needed and shouldn't be granted. On both paths the agent refuses any network not named
`rg-*` with its label, and any container other than the recorded gate and the plan's app.

**New named agent operations** (no pass-through):

| Operation | Kind | Does |
| --- | --- | --- |
| `isolation.plan` | Read | Builds the plan from live state: steps, the override, what breaks, writable-layer result, firewall status, and a basis (container, image, network IDs, compose hash) |
| `isolation.apply`, `isolation.undo` | Change | Runs the plan or its undo. Refuses if the basis moved since the plan was shown (`isolation.basis-moved`) |
| `isolation.repair` | Change | Reconnects the recorded gate to recorded `rg-*` networks. Nothing else |
| `firewall.plan`, `firewall.check` | Read | §4 |

The admin's click is the approval, bound to the plan's hash, as for every change today. There's no host step
(the owner's rule), so a compromised control plane could isolate or Unrig an app; that's a subset of what it can already do
with Redeploy, and security-model.md says so once built.

**Residual, said plainly:** v1 created containers without starting them, inspected, then started. Arcane's `up`
starts straight away (the agent's own operations may do better), so the agent's check of the new container comes after it starts. With `pullPolicy: "never"` and the image
ID checked first, what starts is the approved image with the approved compose; a mismatch found after start is undone
at once.

## 4. The host firewall helper

### 4.1 When it's needed

Removing published ports isn't enough on its own. Anyone on the LAN can add a route to `10.21.x.0/24` via the NAS
and talk to a container's address directly, on any port, unless the host drops it.

| Host | Needed? |
| --- | --- |
| Docker Engine 28 or later, defaults | No: Docker drops direct routes itself (raw `PREROUTING`). Rigging checks each network it relies on uses the default `nat` gateway mode and no `trusted_host_interfaces`. The daemon-wide `allow-direct-routing` setting isn't visible through Docker's API, so the status says "Docker's own protection, assumed" unless the optional evidence task (4.3) runs |
| Engine 28+ with `iptables: false`, `allow-direct-routing`, or a network in `nat-unprotected` or `routed` mode | Yes |
| Engine before 28, **including the NAS today** (Synology Container Manager ships Engine 24.0.2) | Yes. The generator goes by the version in `host.facts`, so a newer Container Manager moves the NAS to the rows above by itself |

On Synology there's a second reason: DSM's `DEFAULT_FORWARD` chain runs before Docker's own rules that keep bridges
apart, so without the rule a container on one network can reach another network's containers. Only the rule stops one
app reaching another app's database there.

### 4.2 What Rigging generates

`firewall.plan` builds a script from the live interfaces and networks, as v1 §2.4 describes (that part is kept): a
fresh chain in raw `PREROUTING` that lets through traffic to the host's own addresses and, for each Docker subnet,
traffic arriving from that subnet's own bridge, and drops the rest. The pool gets one line per /24 written once, so new
isolated apps never need the rule regenerated. Re-running it swaps chains with no gap. It refuses a subnet that
overlaps the LAN, a VPN or the default gateway, so it can't cut the NAS off.

- **iptables or nftables.** Synology uses legacy iptables, so the NAS gets `iptables -t raw`. Elsewhere the generator
  reads what the evidence file shows: `iptables-nft` hosts get the same iptables lines (they land in nftables
  anyway); a host using Docker's own nftables backend (experimental in Engine 29) gets an `nft` table
  `inet rigging` with a prerouting hook at raw priority instead.
- **Synology specifics.** A DSM boot-up task (root) re-applies the script, since DSM rebuilds its firewall on boot and
  on firewall changes. A second task writes the evidence every 5 minutes.

**As built (first step, narrower than the above).** The rule only stops what arrives from outside the host's Docker
networks: for each subnet it lets Docker's bridges in and drops the rest. It doesn't tie a range to its own bridge, so
it doesn't keep Docker networks apart (the second reason in 4.1 is not covered, and the UI says so), and it doesn't
cover the pool ahead of time. The check accepts exactly the rules the script writes. iptables only; nftables hosts
aren't covered yet. Per-network rules can come with Rigging's own networks, whose interface names don't change.

### 4.3 How it's explained and verified

The Host page shows, in plain words: why it's needed on this host, the exact script with a copy button, "back up
first", where to paste it in DSM (Task Scheduler, root, boot-up), and what will stop working (anything that reaches a
container by its address from outside its own network). Then two checks:

1. **Evidence.** The root task writes `iptables-save -t raw` (or `nft list table inet rigging`), the boot id and the
   time into a root-owned folder the agent reads. Missing, stale, from another boot, or not covering a subnet means
   "not protected".
2. **Probe.** The agent is on its own network, so it tries the isolated app's address on its port. It must fail. That
   proves the inter-bridge part live, every scan.

Until both pass on a host that needs the rule, **Isolate** still runs (it closes the published ports and keeps apps
apart where Docker can) but the status says "isolated, except from devices that route to it directly: run the host
step", never plain "isolated".

### 4.4 Why Rigging never writes it

Writing it needs root in the host's network namespace (`NET_ADMIN` and host networking), which would give the agent
power over every packet on the NAS. A wrong rule can cut off the NAS, and after December the NAS's firewall should
change only by the owner's own hand, after a backup. Rigging generates, explains and verifies; the owner applies it once per
host, plus again only if the pool changes. Which OwnWaters app owns host firewall rules long term stays with the
OwnWaters chat.

## 5. The UI

- **Rig page.** A switch, **Close the side door**, on by default where isolation is possible. Under it, in a few
  lines: "Removes port 2283 from the LAN; only HomePort's gate reaches Immich. Restarts Immich once (about 10 s).
  LAN apps using `192.168.1.10:2283` need `photos.example.com`. When HomePort updates, Immich may not answer
  through the gate for a few seconds." Already-rigged apps get an **Isolate** button on
  their page.
- **The plan** uses the existing step list: each step, Rigging's override in full (expandable), the containers that restart,
  the writable-layer result, what breaks (§2.3, with the Keep connected switches), the firewall status, and "Unrig
  puts it all back". One click runs it; progress shows live, as Rig does now.
- **Unsupported setups** show the button disabled with the reason and the fix: "host network: can't isolate",
  "not an Arcane or Rigging-managed project: partly only", "this is Rigging's own control plane: can't isolate",
  "Arcane key lacks `networks:create`: add it in Arcane", "this host needs the
  one-time firewall step" (with a link to it).
- **Status**, on Apps and the app page:

  | Badge | Means |
  | --- | --- |
  | Isolated | No published ports, only the gate and its own stack, firewall verified (or Docker's own) |
  | Isolated, host step missing | As above, but the host doesn't block direct routes yet |
  | Partly isolated | A kept shared network, or ports still published (named) |
  | Side door open | Not isolated: the port and who can reach it |
  | Drifted | Someone published a port or joined a network since; shows what changed, with **Re-isolate** |
  | Can't isolate | Host network, macvlan and the like |

  Drift is found by comparing each inventory scan with the isolation record. Only a disconnected gate is repaired by
  itself; everything else waits for a click.

## 6. Testing, rollout, questions, cost

### Testing

- **Unit:** the plan builder on inventory fixtures (database in the stack, a shared `proxy` network, host network,
  macvlan, default bridge, a `docker run` container, Docker-picked ports, and the control plane, Arcane, the socket
  proxy and HomePort found from live configuration); the override's content; Unrig after the owner edits their own file (an
  environment variable, say): the ports and shared networks come back and their edit stays; the fallback three-way
  merge, including a conflict that stops it; a project that already has an override (Unrig keeps the owner's settings);
  the owner editing Rigging's override in Arcane (no `removeOverride`, merge instead); the events stream reconnecting
  (repair runs); every agent refusal (wrong network name, wrong container, basis moved,
  image moved, writable layer); repair firing on a gate container ID change; the firewall
  generator on Synology-style and `br-*` interfaces, legacy iptables, iptables-nft and nftables, and its refusals.
- **CI integration** (Linux runner, never the owner's PC): Docker Engine 28 and an older engine, Arcane in a container, a
  `whoami` app with a database, a stand-in gate. Isolate, then check: the port is closed, the gate reaches the alias,
  a container on another network can't, the database still works. Unrig, then diff inspect output with the before
  record: identical.
- **NAS pilot, after a backup:** The owner applies the firewall step and Rigging shows it verified; then `whoami`, then
  Uptime Kuma, then Immich. Each time: probe from a LAN PC with a static route to the subnet (must fail), redeploy
  HomePort (gate repaired within seconds, measured), Unrig (back as before).

### Staged rollout

| Stage | What you get |
| --- | --- |
| 1 | Read only: the status badges from live inventory, the subnet pool setting (Settings > Container managers, stored in Rigging's database), `firewall.plan` and `firewall.check` on the Host page. Confirms the Arcane calls in §3 and the override checks of 2.2: override loading (and that a set `COMPOSE_FILE` skips it), `!reset` and `!override` in Arcane's compose-go, `pullPolicy: "never"` with `forceRecreate: false` |
| 2 | **Isolate** and **Unrig** for Arcane projects behind HomePort's gate, with the writable-layer guard, the refusals of 2.3 and event-driven repair (it can't wait: every HomePort update would break isolated apps) |
| 3 | Drift and Re-isolate; Keep connected switches; the agent's own write path once its design is built; partly isolated for other apps; Library installs born isolated with the same code |
| 4 | Standalone edge (Rigging's own proxy, when built) as the "gate" |

### Open questions for the owner

1. **The NAS firewall step.** It's a one-time root paste in DSM after a backup, and Rigging can't avoid it without
   holding root on the NAS. OK? *Recommended: yes. The alternative is apps that are "isolated, except from devices
   that route to them directly".*
2. **Writes through Arcane on the NAS**, adding exactly `networks:list`, `networks:read`, `networks:create`,
   `networks:delete`, `networks:connect`, `networks:disconnect` and `projects:update` to Rigging's Arcane key (not
   `networks:prune`)? Hosts without Arcane use the agent's own write operations (separate design).
   *Recommended: yes.*
3. **Rigging adds an override to the app's compose project** (shown in full, marked, visible in Arcane, removed on
   Unrig; your own file is never edited, except the fallback in 2.2). OK? *Recommended: yes.*
4. **Close the side door on by default** in Rig when it's possible? *Recommended: yes.*
5. **Shared networks between stacks:** detach by default, with a Keep connected switch per network? *Recommended: yes.*
6. **Subnet pool:** use the Library's pilot range `10.21.0.0/18` for both, so one firewall rule covers everything?
   *Recommended: yes.*

**For the HomePort chat, not the owner:** the gate's container gets connected to `rg-*` networks by Rigging; and whether Rigging may add the
`rg-*` networks to HomePort's own compose file, as #107's mount step does, so a HomePort recreate keeps them (2.2).

### Cost, in agent build time

| Stage | Estimate |
| --- | --- |
| 1 | 4 to 5 hours |
| 2 | 11 to 13 hours, with the CI integration job and repair |
| 3 | 5 to 7 hours |
| Review rounds and fixes | about 4 hours |
| **Total** | **about 24 to 29 hours** (stage 4 not included, it waits for the built-in proxy) |
