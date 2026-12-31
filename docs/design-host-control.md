# Rigging design: container writes without Arcane, and the optional host plugin

**Status: Approved, 2026-12-30.** It answers two decisions the owner made
after the feature-gap review (FEAT-001, FEAT-004, FEAT-012 to FEAT-014):

1. **Yes** to the agent's own narrow container writes (start, stop, restart, apply, remove), only for projects Rigging
   created or an admin adopted, images pinned by digest, with an alert whenever that power is used or changed. Rigging
   must work without Arcane.
2. **An optional host plugin**, off by default, with a **read-only** mode and an opt-in **full** mode.

It follows today's model as built ([security-model.md](security-model.md)): an admin's click is the approval, bound to
the plan's hash, and there's no approval step on the host. It stays consistent with the isolation design (PR #108,
`docs/design-isolation.md`): **Arcane does the writes when it's connected, the agent's own operations do them
otherwise.** Facts marked *(confirm)* weren't checked against a running system and are settled in stage 1.

---

## Part A: container writes in the agent

### A.1 The operations

All are named operations. The control plane sends a project name and the plan's hash; the agent finds the containers
itself, from its own registry (A.3). There's no Docker pass-through and no free-form compose from the control plane.

| Operation | Inputs | Does | Docker calls |
| --- | --- | --- | --- |
| `stack.start` | `project`, optional `service`, `plan` | Starts the project's stopped containers, in dependency order | `POST /containers/{id}/start` |
| `stack.stop` | `project`, optional `service`, `plan` | Stops them (Docker's default timeout, or the service's `stop_grace_period`) | `POST /containers/{id}/stop` |
| `stack.restart` | `project`, optional `service`, `plan` | Restarts them | `POST /containers/{id}/restart` |
| `stack.apply` | `project`, `plan` (which carries the rendered config hash and every image digest) | Pulls missing digests, then recreates only services whose config changed: create, inspect, start (v1 §4.1). Also how updates (A.6) and isolation without Arcane (#108) recreate | Pull: `POST /images/create`. Create through the bundled Compose: `up --no-start --no-deps --pull never --no-build`, which needs `POST /containers/create`, `POST /containers/{id}/rename`, `POST /containers/{id}/stop`, `DELETE /containers/{id}`, `POST /networks/create`, `POST /volumes/create` and reads *(confirm the exact set, A.2)*. Start: as `stack.start` |
| `stack.remove` | `project`, `plan` | Stops and deletes the containers and the networks the project made. **Keeps every volume** (`DELETE /containers/{id}` with no query, so Docker's defaults apply: `v=0`, so even anonymous volumes stay, and `force=0`). Bind-mounted files are never touched | `POST .../stop`, `DELETE /containers/{id}`, `DELETE /networks/{id}` |
| `stack.adopt`, `stack.release` | `project`, `plan` | A.5. No Docker writes | Reads only |
| `stack.rollback` | `project`, `plan` | `stack.apply` with the previous digests the registry kept (A.6) | As `stack.apply` |

`stack.start`, `stop`, `restart` and `remove` use the agent's own tiny client. Compose is used only for the create
step, so what runs is exactly what `docker compose` would make from the same files. The new client is a separate
class from today's GET-only `DockerClient`, and it knows only the paths in this table, as constants.

### A.2 The socket-proxy rules

The agent keeps reading Docker through `wollomatic/socket-proxy`. Turning writes on means adding these rules to the
proxy, on hosts where the agent is the executor. **On a host where Arcane does the writes, the proxy stays exactly as
it is today** (GET only, as on the NAS now). The proxy anchors each regex itself (`^...$`) and matches the path
only: it ignores the query string, so it can't check that a pull names a digest. `{ref}` below is today's
pattern `[a-zA-Z0-9][a-zA-Z0-9_.-]*`.

| Method | Path regex | For |
| --- | --- | --- |
| POST | `(/v[\d.]+)?/containers/{ref}/(start\|stop\|restart)` | start, stop, restart, and the stop before a recreate or remove |
| POST | `(/v[\d.]+)?/containers/create` | apply |
| POST | `(/v[\d.]+)?/containers/{ref}/rename` | Compose's recreate |
| DELETE | `(/v[\d.]+)?/containers/{ref}` | remove, and the old container after a recreate |
| POST | `(/v[\d.]+)?/images/create` | pull by digest |
| POST | `(/v[\d.]+)?/networks/create` | a Rigging-made project's own networks, and `rg-*` networks (#108) |
| POST | `(/v[\d.]+)?/networks/{ref}/(connect\|disconnect)` | isolation without Arcane (#108) only |
| DELETE | `(/v[\d.]+)?/networks/{ref}` | remove, Unrig |
| POST | `(/v[\d.]+)?/volumes/create` | a Rigging-made project's named volumes |
| GET | `(/v[\d.]+)?/images/[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*/json` | replaces today's sha256-only rule: Compose inspects images by name |
| GET | `(/v[\d.]+)?/networks/{ref}` | Compose's reads (it asks for volumes by name, which today's rules already allow) |

Plus **`-allowbindmountfrom=<the allowed app folders>`** (proxy 1.8 and later, hardened in 1.13; the NAS runs 1.14),
which refuses any create whose bind mounts, or `local` volumes with bind options, reach outside those folders. It must
never list the agent's state folder.

These lines are the one Rigging setting that lives in a compose file, on purpose: they're the outer fence, so they
must sit where Rigging can't change them. Nothing is hidden, though: the agent reports what its proxy allows, and
**Settings > Container managers** shows one command to run on the host when it doesn't allow enough. The command is a
short script, all of it in the paste (`allow-start-stop.sh`): it backs up the compose file, adds the two lines,
restarts only the proxy, puts the file back if anything fails, and does nothing the second time.

**New hosts** get the proxy from the start: the Add host command (and `deploy/agent.compose.yaml`) runs it beside the
agent, which never gets Docker's socket. A checkbox, **Let Rigging start and stop apps** (off unless ticked), decides
whether the two write lines are in it. Hosts added before that mount the socket into the agent, so only Rigging's own
switch and the agent's guards hold writes there.

**Never allowed:** exec, attach, logs, archive (copy in or out), commit, build, `containers/{id}/update`, kill,
pause, export, image push, tag, delete or prune, container, volume or network prune, volume delete, swarm, services,
secrets, configs, plugins, sessions.

How narrow this really is, said plainly:

- **The proxy ignores query strings.** It matches the path only. So with the `DELETE` rule, anything that can use the
  proxy can send `DELETE /containers/{ref}?force=1&v=1`, which kills any running container and deletes its anonymous
  volumes. The proxy can't prevent that. The agent never sends `force` or `v` (Docker's defaults refuse a running
  container and keep its volumes), and that is all that stands there.
- A path filter can't read bodies. `POST /containers/create` can ask for a privileged container, and
  `POST /images/create` can also import an image from a URL. The proxy stops exec, build and copy-in even if the agent
  has a bug. `allowbindmountfrom` covers only binds and `local` volumes with `bind` or `rbind` options: its README says
  other volume types (named volumes, NFS, CIFS, block devices, custom drivers) "are not treated as host bind mounts",
  and calls the flag a request filter, not a sandbox. With `volumes/create` allowed, a `local` volume of
  `type: ext4, device: /dev/sda1` would mount a whole disk, and the proxy wouldn't stop it. **The agent's own checks
  (A.3) are the real guard** against those volumes, privileged, host network, devices, added capabilities and the
  Docker socket (design §5.2 Exception class), and against pulls by tag.
- Container IDs in a path can't be tied to a project, so the proxy can't stop the agent from stopping any container.
  The registry (A.3) does that, inside the agent.
- **An agent with these rules is root-equivalent on its host**, as anything with `containers/create` is. Today's
  guarantee "the agent binary can't change anything" (design §4.3) ends on hosts where writes are on. security-model.md
  says so when this is built.

**The list is settled in CI** (A.10). The *Socket proxy rules* job runs the pinned proxy at DEBUG with the rules in
[tests/proxy-rules](../tests/proxy-rules): the agent's reads, its probe, and a Compose create, recreate, start, stop,
restart and remove. It fails if a call they need is refused, if a rule above is used by nothing (the connect and
disconnect rule for #108 isn't in it yet), or if a never-allowed call gets through (403, or 405 for a method with no
rules at all). The agent reports which write calls its Docker path allows (a probe on a random container name that
can't exist: the proxy's 403 means blocked, Docker's 404 means allowed), and the UI says "writes not available on this
host" instead of failing halfway.

### A.3 What the agent may touch, enforced on the agent

A compromised control plane can send any request. So the agent decides, from its own state, what it may act on:

- **The project registry** (`/state/projects.json`, owner-only). Each entry: project name, `source` (`created` or
  `adopted`), `executor` (`agent` or `arcane`), compose file hashes, the rendered config hash, the project's
  **folders** (below), and per service the image **repository**, the pinned digest, the previous digest and the
  container IDs it last created or adopted.
  The file carries an HMAC whose key is a **reserved secret-store entry** (`rigging/registry-hmac`), made by the agent;
  `connections.save` and every other op that receives sealed secrets refuse that name, so the control plane can't
  choose the key. **What it protects, honestly:** corruption, half-written files and casual edits. Not an attacker
  on the host: anything that can edit `/state` as the agent's user (or root) can also read `secret-store.key`, open the
  store and recompute the HMAC. The control plane can't reach the file at all; the registry changes only through the
  agent's ops.
- **A container is managed** only if its `com.docker.compose.project` label names a registry entry **and** its ID is
  one of that entry's recorded IDs. Labels alone are never trusted (anyone with Docker can set them).
  Containers the agent creates also carry `io.rigging.managed=true`, `io.rigging.project`, `io.rigging.host` and
  `io.rigging.plan`, so people and other tools can see whose they are.
- **Protected projects are refused by every write**, whatever the registry says: Rigging itself, its agent and
  socket proxy, Arcane, HomePort, SHIP and Vaultwarden (by image repository, as `AppActions.Protected` does today, plus
  a list the admin can add to in **Settings > Container managers**). Removing an entry from that list is a tier-0 change (A.4).
- **Digest and repository pinning.** `stack.apply` refuses any image not written `repo@sha256:<digest>` in the rendered
  config, pulls only those, checks each pulled image's `RepoDigests`, and after create checks the container's image ID
  against the plan before starting it. Tags are for display. `build:` is refused. Each service's **repository** is
  recorded at create or adopt, and an update may change only the digest within it. Changing a service's repository
  (`ghcr.io/immich-app/immich-server` to anything else) is a widening change (A.4): agent-timed cool-down, tier-0
  alert, step-up.
- **Each project gets only its own folders.** A Rigging-made project may bind only inside its own sub-folder,
  `<allowed folder>/<project>/`, which must **not exist yet**. An adopted project keeps exactly the bind sources found
  at adoption, recorded in the registry; a later apply can't add others. And any folder that **any** container on the
  host mounts (managed, protected or unmanaged, worked out from live `inspect` data at each create, not from a list) is
  refused for every other project, at, inside or above it. So a new project can't bind
  `/path/to/docker/vaultwarden`, HomePort's config, or `/path/to/docker/plex` used by an unmanaged Plex.
- **Who makes that folder.** The agent mounts the allowed folders read-only, and a folder Docker makes from a short
  bind is owned by root, so neither works. Instead the first step of a new project's apply is a one-shot **prepare
  container** that the agent builds itself, never from a plan: the agent's own running image by digest, user 0 with
  every capability dropped except `CHOWN`, no network, read-only root, binding only the one allowed folder. It runs the
  agent binary's `prepare-folder`, which `mkdir`s `<project>` (failing if it exists: exclusive), sets mode 0750, then
  `chown`s it to the uid and gid the recipe names for that service (default the agent's own, 1654). The folder is
  recorded in the registry; the agent checks the result with its read-only mount before going on. Only this built-in
  container may have `CHOWN`; any plan asking for a capability is still refused.
- **Volumes.** A new project may use only volumes the agent creates for it in that plan (named `<project>_<name>`,
  labelled `io.rigging.project`), recorded in the registry so later applies and rollbacks keep them. An adopted
  project keeps exactly the volumes found at adoption, recorded like its binds. **Any other existing volume is
  refused, whoever owns it**, `external: true` included: Vaultwarden's `vw-data` from a plain `docker run` carries no
  compose label, so ownership can't be read from labels. Also refused, top-level or inline: any volume driver other
  than `local`; any `driver_opts` on a volume the agent didn't create itself for this project (that's what stops NFS,
  CIFS and `type: ext4, device: /dev/...`); `volumes_from`; and `tmpfs` mounts over 1 GiB.
- **Policy checks** on the fully rendered config before create, as design §5.4: no privileged, host network, PID or
  IPC, devices, added capabilities, Docker socket, or mounts into the **protected folders** (the agent's state folder,
  the secrets root and the host plugin's folder, B.1, compared by file identity as design §5.4 does).
- **Rate limits** in the agent: at most 30 writes per 10 minutes per host, and one `stack.remove` per 10 minutes.
  Above that the agent refuses and alerts.

What a compromised control plane can still do on a host with writes on:

- adopt unprotected compose projects, then stop, restart, update or remove them (volumes kept);
- **roll an app to any published digest of its own repository**, an old vulnerable one included, which then runs
  with the app's volumes and could damage its data. The A.6 backup is the only remedy for that;
- **create a new project** (a Library install or, later, bring-your-own compose) that runs any image passing the
  policy checks, with only its own new folder and volumes, on the host's networks.

It can't touch containers that aren't in compose projects or are protected, run an unpinned or built image, point a
service at another repository without the 15-minute warning, mount another project's folders or volumes, mount disks
or network shares through volumes, or delete volumes itself. Each of those actions alerts (A.4).

### A.4 Plans, audit, alerts and step-up

- **Plans.** Every write is a step of a plan (design §5.1): canonical JSON, hashed, with a basis (container IDs, image
  IDs, config hash). The admin's click approves that hash, once. The agent re-checks the basis just before the step and
  refuses with `stack.basis-moved` if anything changed. Plans expire after 30 minutes.
- **Audit.** The agent journals each step's start and finish (`/state/journal/`, v1 §4.2: plan hash, op, project,
  before and after, result, never secret values) and sends it as a signed event. The control plane audits the request
  and the result.
- **Alerts, from the agent itself.** The agent sends them, signed, to the alert target saved in its secret store
  (ntfy, Pushover or email, FEAT-008), so a compromised control plane can't hide them. **Writes can't be turned on
  until an alert target works** (a test alert is sent and confirmed). Alerts go out:
  - **on change (tier 0):** writes turned on or off; the agent seeing its proxy allow more or fewer write calls than
    last time; the protected list, allowed folders or a service's repository changed; the alert target changed;
  - **on use:** each applied plan with writes, one alert per plan ("Rigging stopped immich on nas, plan 9c1e77ab,
    by admin"), and each refusal for rate limit, protected project or basis moved.
- **A 15-minute cool-down for widening, timed by the agent.** Widening changes are: turning writes on, removing a
  protected entry, adding an allowed folder, changing a service's repository, turning host full mode on (B.3), and
  **changing or removing the alert target**. The agent records when each was asked for (in its journal), alerts at
  once, and refuses to apply it until 15 minutes have passed on its own clock; the control plane can't shorten it.
  For an alert target change, the **old** target gets the warning and, 15 minutes later, a final "now in effect"
  message, and the new target must pass a test first. **Turn off** works at once. Daily actions (start, stop, an update
  within the same repository) have no cool-down.
- **Step-up** (a fresh second factor, the same as the secret store's, PR #102) for: turning writes on, `stack.remove`,
  an update without a recent backup, **Adopt all**, and any tier-0 change above. Step-up is the control plane's rule;
  the agent can't check it. The agent-side guards above don't depend on it.

### A.5 Adoption

`stack.adopt` brings an existing compose project under Rigging, one click per app, plus **Adopt all of this host's
compose projects** (step-up). It changes nothing in Docker (v1 §4.1): no relabel and no recreate until a later approved
plan does one.

- **Checks.** The compose files are on the host inside an allowed folder; every service passes the A.3 policy checks
  on the rendered config; the project isn't protected, and isn't an Arcane project while Arcane is connected (A.7).
  Projects that fail are listed with the reason and stay read-only.
- **What's recorded.** A registry entry (A.3) with the file hashes (HMAC'd, as v1), the config hash, each service's
  image repository, ID and digest, its bind sources, and the current container IDs. Two projects that already share a
  folder are shown as such and adopted as found; neither can add more shared folders later. An image without a registry digest (built locally) can be
  adopted for start, stop and restart, but apply and update are refused until it's pinned.
- **The compose file is never copied in plain text into `/state`.** The user's files stay where they are and are run
  from there (the agent mounts the allowed folders read-only at their host paths, v1 §4.2). A **snapshot** of the
  compose files and `.env`, for un-adopt, rollback and drift diffs, goes into the encrypted secret store as an entry of
  kind `compose-snapshot` (at most 256 KB per project *(confirm the store suits entries that size; otherwise a separate
  file under the same data key)*). Rigging's own additions (pinned digests, labels, isolation networks) live in an
  override file in `/state/overrides/<project>.yaml`, which holds no secret values.
- **Rigging-made projects** keep their compose in `/state/projects/<project>/compose.yaml` with secrets only as file
  references (v1 §3). Any `.env` values sit in the secret store and are written to the agent's tmpfs only for the
  Compose run, then deleted.
- **Drift.** If the user's files change after adoption, the next write refuses (`stack.basis-moved`) and the app page
  shows the diff (masked) with **Accept these changes** (a new adoption, plan) or **Leave it**.
- **Un-adopt** (`stack.release`) forgets the project: the registry entry, the snapshot and the override. If the
  override changed running containers (pinned digests, isolation), the plan first recreates them from the user's own
  files (or Unrig runs first, #108), so un-adopting leaves the app as the user's files describe it. Containers keep
  Rigging's labels until their next recreate; the agent ignores them, as labels alone grant nothing.

### A.6 Updates: backup first, health check after, rollback

An update is a plan: `backup check` (A.6 step 1), `stack.apply` with the new digests, `verify`, and the rollback it
would run. FEAT-003's update awareness proposes it; the admin clicks **Update**.

1. **Backup first.** The plan looks for a backup of the app's volumes and bind folders newer than 24 hours, from a
   source Rigging can read (Arcane's backups, a DSM snapshot or Hyper Backup task through the DSM connection, or
   later Rigging's own restic, FEAT-007). Found: the plan names it. None: the plan says "No recent backup" and needs
   **Update without a backup** (step-up). The agent itself never deletes data, so a backup is about the app's own data
   migrations, which no image rollback can undo.
2. **Apply** with the writable-layer guard (PR #96): refused if a container keeps data in its writable layer, unless the
   plan says "Update anyway".
3. **Health check** for up to 3 minutes: Docker's own health status where the image has one, otherwise the container
   staying up for 60 seconds and, if the app has a published port or a gate route, `probe.http` answering.
4. **Rollback.** The registry keeps the previous digest per service, and the old image is left in place (Rigging
   never prunes it; if something else did, rollback pulls the old digest again). If the health check fails, the agent
   rolls back at once with `stack.rollback` and alerts. If the recipe or the admin marked the app `migrates` (the new
   version changes its data), automatic rollback is off, because the old version could break on migrated data; the
   plan says so before the click and points to the backup instead.

### A.7 Arcane and the agent side by side

One rule: **each project has exactly one executor, recorded in the registry, and every write checks it.**

- **Arcane wins when it's connected.** An Arcane project (in `arcane.projects`) is written only through Arcane
  (`arcane.action`, Library installs, isolation per #108). The agent's own write ops refuse it
  (`stack.executor-is-arcane`). New Library installs go to Arcane when it's connected (design-library §4.2), and to the
  agent otherwise.
- **No Arcane: the agent.** Everything works the same way without Arcane, which is the point of FEAT-001.
- **No double editing.** The agent keeps its projects in `/state/projects`, outside Arcane's projects folder, so Arcane
  doesn't pick them up. Before every write the agent also reads Arcane's project list (when connected) and the
  containers' `com.docker.compose.project.config_files` label: if Arcane now lists the project, or the containers came
  from other files than the registry's, it refuses, flips the executor to "needs a look" and alerts. Nothing is
  overwritten either way.
- **Moving between them** (a **Hand over to Arcane** button, and back) is later, as a plan. Until then a project
  changes executor only through un-adopt and adopt.

### A.8 UI

- **Settings > Container managers > Start and stop apps**, per host. Where Arcane runs the apps it says in one line that
  their buttons already work, and folds the rest away. Elsewhere: the one command for the proxy when it blocks the
  writes, one switch (step-up, cool-down, needs a working alert target; off is immediate), then the compose folders and
  protected images once they matter, and the proxy's calls under **Technical details**.
- **App page**: Start, Stop, Restart, Update, Remove, Adopt and Un-adopt, each one click, each showing its plan in
  plain words first ("Stops immich-server and immich-db. Volumes stay."). Who executes it (Arcane or Rigging) is shown
  once per app.
- **Hosts page**: **Adopt all** with the list of what will and won't be adopted, and why.

---

## Part B: the optional host plugin

### B.1 What it is, and why it's not a container

The plugin is a small **host helper**, installed by a person with a single command, and removed the same way. It's
off by default, and the base agent stays unprivileged and unchanged without it.

It isn't a privileged container, because a container with the rights for full mode (host PID, `/` mounted, `SYS_ADMIN`)
is a root shell with extra steps, and its limits would live in a compose file Rigging could rewrite once it has
container writes. Instead:

Below, `<root>` is the plugin's folder: `/var/lib/rigging-host` on Debian and Ubuntu, `/volumeN/@rigging-host` on Synology
(B.5). It's root-owned, mode 0755, and is one of the agent's protected folders (A.3).

- **The collector** (both modes): a fixed root program on a timer (every 5 minutes) that takes no input and writes
  JSON facts to `<root>/facts/` (root-owned, files 0644).
- **The handler** (full mode only): a small root program that takes request files from `<root>/inbox/`, checks each
  against the **allow-list the installer wrote** (`/etc/rigging-host/allow.yaml` on Debian and Ubuntu,
  `<root>/etc/allow.yaml` on DSM; root-owned, 0644), runs one fixed action, and writes the result to `<root>/outbox/`.
  There's no shell, no command field and no script field in a request: each operation is a code path in the handler
  with typed inputs.
- **The agent** gets three extra mounts: `facts` read-only, and in full mode `spool` read-write and `outbox`
  read-only. It gains no capability and no host path beyond those folders.

**The inbox protocol.** A root program reading files an unprivileged user wrote, done exactly so:

1. `<root>/spool` is root-owned (0755) and is the agent's only writable mount. It holds `staging/` (owned by 1654,
   0700, never read by the handler) and `inbox/` (owned by root, group 1654, mode 1730: the agent can add files but
   can't list, rename or delete others', and can't replace the folder). The agent writes a request in `staging/`,
   `fsync`s it, then `rename(2)`s it into `inbox/<id>.json`. Both are in one mount, so the rename is atomic (across
   two bind mounts it would fail with EXDEV), and a file appears in the inbox only once it's complete. The agent clears
   leftovers in `staging/` when it starts. `<root>/processing`, `done`, `rejected` and `state` are root-only (0700), on
   the same filesystem as the inbox.
2. For **every** entry, whatever it is, the handler first `rename(2)`s it into `processing/` under a name it chooses.
   Nothing is ever left in the inbox, so a bad file can't re-trigger the handler (B.5). A name that isn't
   `<id>.json` is rejected.
3. It opens the moved file with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, then `fstat`s the open handle and requires a regular
   file owned by uid 1654 with `st_nlink == 1` (no hard links to root's files) and at most 64 KiB. It reads and parses
   the JSON from that handle only, never by path again.
4. A request carries a random 128-bit `id`, an `expires` time at most 5 minutes ahead, the operation, its typed inputs
   and the plan hash. Expired, malformed, unknown-operation, not-allowed or already-seen ids (recorded in `state/`,
   kept for a day after expiry) are refused, so a file left behind by a crash can't reboot the host hours later.
5. The handler then moves the file to `done/` or `rejected/` (pruned after 7 days) and writes the result to
   `<root>/outbox/<id>.json`: root-owned, 0644, readable by the agent and impossible for it to forge. Results and
   errors carry a code and a short fixed message, never the request's content.

**Install.** The Hosts page shows the command for this host's platform and the chosen mode, naming the plugin release
and its SHA-256 (published with each Rigging release and signed like the images *(confirm the signing tool with the
release workflow)*). It's run once with `sudo`. The installer is a POSIX shell script; the handler and collector are
one native binary (C#, Native AOT, linux-x64 and arm64), so the project stays one language. `--mode read-only` is the
default. `--mode full --allow <ops>` names which full-mode operations this host may ever run (B.4). Running the
installer again changes the ceiling; nothing remote can.

**Uninstall.** `sudo rigging-host uninstall` stops and removes the timers, units, user and files, and keeps a copy of
the host audit log in `/var/log/rigging-host/`. The UI then shows the plugin as gone.

**Two levels, said plainly.** The **ceiling** (which mode, which operations) is set on the host by the installer.
The **switch** (what's on right now) is one click in the UI, inside that ceiling. Rigging can never raise its own
ceiling: that's what makes the host-side allow-list mean something. Installing isn't an approval step; it's the one
moment a person grants Rigging new power on that host.

### B.2 Read-only mode

The base agent already gets, without the plugin (FEAT-012's `host.health`, from Docker's `/info` and `/system/df` and
the host-wide parts of `/proc`): memory, load and CPU, uptime, kernel version (`/proc/sys/kernel/osrelease`), Docker
and Compose versions, RAID state (`/proc/mdstat`) and clock skew against the control plane. The plugin adds what needs
root or host files:

| Fact | How the collector reads it | Debian, Ubuntu | DSM |
| --- | --- | --- | --- |
| Free space per data path | `statfs` on each data path the installer listed | Yes | Yes |
| Disk SMART | `smartctl --json -H -A` per disk, if smartmontools is installed | Yes | DSM's own (B.5) |
| OS updates available | `apt-get -s upgrade` (simulate only), counting security updates separately; the host's own `apt-daily.timer` keeps the lists fresh | Yes | DSM's own update check (B.5) |
| Reboot needed | `/var/run/reboot-required` if present, else newest installed kernel against the running one | Yes | Later |
| Time sync | `timedatectl show -p NTPSynchronized` | Yes | Later *(confirm DSM's tool)* |
| Temperatures | `/sys/class/hwmon` and `/sys/class/thermal` | Yes | Yes *(confirm on DS hardware)* |
| Failed services | `systemctl list-units --failed --output=json` | Yes | No (DSM's services aren't the user's to manage) |
| OS name and version | `/etc/os-release`; on DSM `/etc.defaults/VERSION` | Yes | Yes |

**Privileges.** The collector runs as root on the host because `smartctl` needs raw disk access, but it takes no
input from anyone: it's a fixed program on a timer whose only output is the facts folder. The agent gets
`/var/lib/rigging-host/facts` read-only and nothing else: no `/dev`, no `/`, no D-Bus socket, no new capability. (A
read-only bind mount doesn't stop connecting to a Unix socket inside it, which is why the agent never gets `/run` or
`/var/run`.) Facts carry no secrets: no environment, no file contents, no user names other than service names.

### B.3 Full mode: honest about the power

**Full mode means a compromised Rigging can do whatever the enabled operations can do on that host, and some of them
(updates, reboot, SSH keys) can be turned into owning it.** The design limits that rather than pretending otherwise:

- The ceiling is the installer's allow-list on the host (B.1). Operations not listed there don't exist for that host.
- Each request names one operation with typed inputs, checked by the handler against the allow-list (which units,
  which users, which subnets). No shell, no paths from the request, no arbitrary commands.
- **Rate limits live in the handler**, in its own root-owned state, so a compromised agent can't reset them.
- The handler keeps its own **append-only audit log** (`/var/log/rigging-host/audit.jsonl`) and writes to the system
  journal or syslog, and the installer can give it **its own alert target** (B.7), so the host itself reports what was
  done, even if Rigging and its agent are both compromised.
- **Turning full mode on**: a fresh step-up, the 15-minute cool-down with an alert at the start, then the agent sends
  an `arm` request, which the handler logs and alerts. **Off** (`disarm`) works at once. While disarmed the handler
  refuses everything. Each full-mode operation is a plan with its own step-up.

### B.4 Full-mode operations

| Operation | Inputs | Privilege | Blast radius | Safeguards |
| --- | --- | --- | --- | --- |
| `host.firewall.apply` | Structured data from #108's `firewall.plan`: the Docker subnets, their bridges, the host's addresses. Never script text | Root, iptables (raw table) or nft | Wrong rules can cut the host off the LAN or open a path | The handler renders the rules itself from a fixed template that can only drop direct-routed traffic to Docker subnets; refuses subnets that overlap the LAN, a VPN or the gateway, or are outside the pool; swaps chains with no gap. **Confirmed from outside, or undone:** the admin's browser shows "Keep these rules" with a 2-minute countdown, like a display-settings change; the agent's own outbound link proves nothing, as the rules always let replies to the host through. When the gate runs on that host (the NAS today), the click itself reaches the host through the gate and proves clients still get in. On any other host the confirm also needs a **probe from the control plane** to one of that host's published ports or its own address, which must answer; with no such target the one-click apply isn't offered there and #108's manual step stays. The confirmation records which proof was used. No click: the handler puts back the last confirmed rule set. The undo deadline is kept in the handler's root `state/` and run by its own timer (B.5), not through the inbox, so it survives the handler restarting. **The boot task re-applies only the last confirmed rule set**; a pending one is dropped. 3 per day. This is the one #108 leaves as a manual root paste: with full mode it becomes one click |
| `host.updates.apply` | `security` or `all` (the installer decides which are allowed) | Root, apt | A bad update can break the host; a Docker update restarts every container | `apt-get upgrade` only (never `dist-upgrade` or new packages); refuses while Docker packages are in the set unless the plan lists them; once a day; plan says it can't be undone |
| `host.reboot` | none | Root, `systemctl reboot` | The host and every app go down for minutes | Scheduled 1 minute out with a broadcast message; refused while an update runs; once per 6 hours; alert before and after |
| `host.service.restart` | A unit from the installer's list | Root, `systemctl restart` | That service; `docker` restarts every container | Only listed units (never `ssh`, `sshd` or `rigging-host` itself); 3 per hour per unit |
| `host.smart.test` | A disk from the collector's list | Root, `smartctl -t short` | A few minutes of extra disk load | Short test only; once per disk per day |
| `host.ssh.keys` | Add or remove one public key for a user the installer listed | Root, writes `authorized_keys` | **A key is a login to the host**: this one alone can own it | Only `ssh-ed25519` and `ecdsa` keys; only lines Rigging added (marked `rigging:<id>`) are ever removed; never `root`; off unless the installer named it. Recommended: not built in the first release (question 6) |
| `host.backup.schedule` | A schedule for paths the installer listed, to a repository it listed | Root, writes a timer for a pinned backup binary | Wrong schedule fills disk or misses backups; never deletes snapshots | Later, after FEAT-007 decides the backup tool. Not on DSM (Hyper Backup does this) |

### B.5 Platforms

- **Debian 12 and 13, Ubuntu 22.04 and 24.04: first.** The collector and handler are systemd units: a timer for the
  collector and a `.path` unit (`DirectoryNotEmpty=` on the inbox) that starts the handler when a request arrives, so
  nothing polls and nothing listens on a port. That trigger fires for as long as the inbox has anything in it, which
  is why the handler moves **every** entry out (B.1, step 2), refused or not; a file it can't even open is moved to
  `rejected/` too. If moving fails, the handler logs, alerts and sleeps 30 seconds before exiting, so systemd's start
  limit isn't hit. The firewall undo deadline has its own `rigging-host-undo.timer`. Everything in B.2 and B.4 is
  available.
- **Synology DSM 7: read-only first, full mode limited.** The rule is not to break DSM, so the plugin never installs
  packages, edits DSM's own files or replaces its services, and prefers DSM's tools:
  - The collector and handler run from **Task Scheduler** tasks (Control Panel > Task Scheduler, user-defined script,
    user root): a boot-up task that starts the handler loop, and a scheduled task for the collector *(confirm a
    long-running boot task isn't stopped by DSM; otherwise the handler runs every minute from a scheduled task)*.
    No Package Center package, since an unsigned one needs the trust level lowered. The undo deadline is checked by
    the same loop (or a once-a-minute task), from its root state.
  - **Everything lives on the volume.** DSM updates rewrite the system partition, and files under `/etc`,
    `/usr/local` or `/var/lib` aren't promised to survive one, while Task Scheduler entries and the data volume (`/volumeN`) are. So
    the binary, allow-list, state, audit log and folders all sit under `/volumeN/@rigging-host` on Synology (root-owned), and the
    boot task checks the allow-list's and the binary's hashes against the ones the installer recorded before starting
    the handler. A mismatch or a missing file means no handler, and an alert: never a handler without its ceiling.
  - SMART, pool health and DSM updates come from **DSM's own API** through the existing DSM connection, where its
    rights allow *(unverified: those APIs aren't publicly documented, and may need an admin account, FEAT-013)*.
  - Full mode on DSM offers only **`host.firewall.apply`** (re-applied by the boot task, as #108 already plans) and
    **`host.reboot`** *(confirm the right DSM command)*. DSM updates, services and SSH keys stay in DSM's own UI.
- **Later:** Fedora and RHEL (dnf, firewalld), Proxmox, Unraid, TrueNAS SCALE, Raspberry Pi OS (Debian, so likely
  early), Docker Desktop (no host to manage: not offered).

### B.6 UI

- **Hosts > (host) > Host plugin.** Not installed: what each mode gives, and the install command (copy button) for this
  host's platform. Installed: the mode the installer allowed, the list of allowed operations, the last collector run,
  and two switches: **Read host health** (one click) and **Let Rigging change this host** (full, only if the
  ceiling allows it: step-up, cool-down, shown in orange with "Rigging could take over this host if it were
  compromised").
- **Host page facts**: disks and SMART, space per data path, updates waiting (security first), reboot needed, time
  sync, temperatures, failed services. Each feeds an alert (FEAT-008).
- **Actions** (full mode): one button each, plan in plain words first ("Reboots nas in 1 minute. Every app is down
  for about 5 minutes."), step-up, then live result.
- **Turn off**: the switch (immediate disarm), or **Uninstall** with the command to run on the host.

### B.7 Alerts for the host plugin

Agent alerts (A.4) cover mode changes, `arm` and `disarm`, every operation and every refusal. The handler also alerts
on its own, if the installer gave it a target (`--alert ntfy:<topic>` or similar, kept in a root-only file): the agent
can't read or change that target, so a compromised Rigging can't silence it.

---

## Threat model

| Who is compromised | What they get | What they still can't do |
| --- | --- | --- |
| **Control plane** | With writes on: adopt, stop, restart, update and remove unprotected compose projects (volumes kept). Roll an app to any published digest of its own repository, an old vulnerable one included, which can then damage that app's data (the A.6 backup is the remedy). Create a new project with any image passing the policy checks, using only its own new folder and volumes. With full mode: the enabled host operations | Touch protected or non-compose containers, run unpinned or built images, mount a folder or volume that any other container uses (or an existing volume at all), mount disks or network shares through volume options, delete volumes itself, raise the host plugin's ceiling, reset the handler's rate limits, silence the handler's alerts, or, without a 15-minute warning to the current alert target timed by the agent: turn writes or full mode on, change a service's repository, add a folder, unprotect a project, or move the alert target |
| **Agent** | Root on that host through `containers/create`, once writes are on (it already was through the socket in the threat model). Can rewrite its own registry and recompute its HMAC (A.3). With full mode: also the handler's operations directly | Exec, build or copy files into containers through the proxy; bind outside the allowed folders through the proxy (other volume types aren't covered by the proxy); raise the ceiling; reset the handler's rate limits or replay its requests; silence the handler's own alerts |
| **Socket proxy config edited by someone on the host** | Whatever they allow | Nothing new: they already had host root |
| **An admin's session** | Everything the UI does, except steps that need a fresh second factor | Turn on writes or full mode, remove a project, or update without a backup |
| **A request file in the inbox from another local user** | Nothing: only group 1654 can add files there, and the handler refuses anything after the move that isn't a regular file owned by 1654 with one link (B.1) | Swap the file between check and read: the handler checks the open handle, not the path |
| **A malicious image (on update)** | What that app's container can do with that app's volumes and folder, including destroying them | Come from another repository without the cool-down; run privileged or with host mounts (refused at create); reach other projects' folders |
| **Arcane and the agent disagree** | Neither overwrites: the write refuses and alerts (A.7) | |

## Staged rollout

| Stage | What you get |
| --- | --- |
| 1 | Read only: the registry, `stack.adopt` and `stack.release`, the write-call probe and "writes not available" status, agent alerts (FEAT-008, needed first), the CI job that settles the proxy rules. Plugin read-only on Debian and Ubuntu |
| 2 | `stack.start`, `stop`, `restart`, then `remove`, on hosts without Arcane, with alerts, rate limits and the cool-down |
| 3 | `stack.apply` and updates with backup check, health check and rollback; Library installs on Arcane-less hosts; isolation without Arcane (#108 stage 3) |
| 4 | Plugin full mode on Debian and Ubuntu: `host.firewall.apply`, `host.reboot`, `host.service.restart`, `host.smart.test`, then `host.updates.apply` |
| 5 | DSM: plugin read-only, then `host.firewall.apply` and `host.reboot`; only after a backup and with the owner's OK for the NAS |
| Later | Hand over to Arcane, `host.backup.schedule`, `host.ssh.keys` (if wanted), other platforms |

## Testing

- **CI, proxy rules:** a job starts Docker, the pinned socket proxy with the A.2 rules at DEBUG, and the agent; runs
  every operation against test projects; records each call Compose made; fails if any call was refused that the ops
  need, or if the rules allow anything outside the never-allowed list (exec, build, archive and update are each tried
  and must get 403).
- **CI, hostile control plane:** a test double sends writes for unadopted, protected and non-compose containers,
  tag-only and built images, an update to another repository, privileged and host-mount configs, `local` volumes with
  `type`/`device` options, NFS and CIFS volumes, other volume drivers, `volumes_from`, oversized `tmpfs`, a new project
  binding another project's folder or an unmanaged container's folder, an existing project folder, an external volume
  of an unmanaged container, a reused volume of another project, an attempt to overwrite the registry HMAC entry, a widening
  change applied before its 15 minutes, stale bases, replayed plans and bursts over the rate limit. Every one must
  refuse, journal and alert; nothing may change.
- **CI, updates:** an image whose health fails rolls back to the previous digest; a `migrates` app doesn't.
- **CI, host plugin:** the installer, collector, handler and uninstaller on the GitHub runner (Ubuntu, systemd, sudo)
  and in Debian VMs *(confirm runner support for nested VMs; otherwise containers with systemd)*: forged requests
  (a request still being written in `staging/`, a name that isn't `<id>.json`, unknown op, symlinks, hard links to root files, wrong owner, oversize, a FIFO, a file the handler can't open,
  expired and replayed ids, unlisted unit or user), every refused file moved out of the inbox with the `.path` unit
  still active afterwards, rate limits surviving a restart, firewall undo after 2 minutes without "Keep these rules"
  (also across a handler restart), a reboot inside the window keeping only the last confirmed rules, and uninstall
  leaving nothing but the audit copy.
- **DSM:** only on the owner's NAS, after a backup, read-only first, and the firewall op checked against the manual rule
  #108 produces.
- Unit tests for every guard, in the style of today's agent tests.

## Open questions for the owner

1. **Require a working alert target before writes can be turned on?** *Recommended: yes. It's what makes "alert
   whenever that power is used" true even when the control plane is compromised.*
2. **A 15-minute cool-down for widening**, timed by the agent (writes on, full mode on, a protected entry removed, a
   folder added, a service's repository changed, the alert target changed), with **Turn off** immediate? *Recommended: yes. Daily actions stay instant.*
3. **Default protected list**: Rigging, its proxy, Arcane, HomePort, SHIP, Vaultwarden. Add-only from the UI, removal
   with the cool-down? *Recommended: yes.*
4. **On the NAS**, keep the proxy GET-only and Arcane as the executor, and turn on the agent's writes only when a
   project there isn't in Arcane? *Recommended: yes. It keeps the NAS as it is while Arcane-less hosts get the full
   path.*
5. **Updates with no recent backup**: allowed with "Update without a backup" and step-up, or refused? *Recommended:
   allowed with the explicit choice.*
6. **SSH key management in full mode**: build it? *Recommended: not now. It alone turns Rigging into a way onto the
   host, and the NAS never gets it.*
7. **DSM full mode**: only the firewall rule and reboot? *Recommended: yes. Everything else stays in DSM.*
8. **The host handler's own alert target**, set at install: offered and recommended in the install command?
   *Recommended: yes, an ntfy topic separate from the agent's.*

## Cost, in agent build time

| Work | Estimate |
| --- | --- |
| Agent alerts (FEAT-008, needed by both parts) | 4 to 6 hours |
| A stage 1: registry (reserved HMAC entry), adopt and release, encrypted snapshot, write-call probe, CI proxy job | 9 to 11 hours |
| A stage 2: start, stop, restart, remove, guards, rate limits, agent-timed cool-down, UI | 9 to 11 hours |
| A stage 3: apply, per-project folders and volume rules, digest and repository pinning, updates with backup check, health and rollback | 13 to 16 hours |
| Bundling Docker Compose in the agent image, pinned, checksum checked, kept updated | 2 to 3 hours |
| A: Arcane coexistence checks | 2 to 3 hours |
| B: installer, collector and read-only facts on Debian and Ubuntu, UI | 8 to 10 hours |
| B: handler, the inbox protocol and the five full-mode operations, firewall confirm and undo timer, rate limits, host audit and alerts | 15 to 18 hours |
| B: release signing and checksums for the host binary; systemd-capable CI set-up | 3 to 5 hours |
| B: DSM read-only and its two operations, everything on the volume with boot-time hash checks | 6 to 8 hours |
| Review rounds and fixes | about 8 hours |
| **Total** | **about 80 to 100 hours** (`host.ssh.keys` and `host.backup.schedule` not included) |
