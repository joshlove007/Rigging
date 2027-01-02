# Security model (v0)

This is the plain-words version of [design.md](design.md) §2, §4 and §5.4, as built so far. **Rigging is read-only,
with four opt-in exceptions:** [DNS records](#dns-writes-optional), [Library installs and app actions](#library-installs-and-app-actions-optional),
[the agent's own start, stop, restart and remove](#the-project-registry-and-container-writes-optional) and **wiring**. Every change is made when an admin asks for it and is audited; there's no approval on the host. Full
wiring plans (design §5) come in v1.

## The parts

- **Control plane** (`joshlove007/rigging`): the web UI and the database. It runs as a non-root user, has **no Docker
  socket and no infrastructure credentials**, and only knows what agents tell it.
- **Agent** (`joshlove007/rigging-agent`): one per host. It reaches that host's Docker through a socket proxy and answers
  the control plane's questions. It never opens a port: it connects **out** to the control plane and keeps that connection open.
- **HomePort** (optional): Rigging reads its gate routes and tabs with its token, to show where each app is
  published. A read-only token is enough for that.

## The rules v0 follows

1. **The agent only reads from Docker unless you turn its own changes on.** Its inventory client can only send `GET`
   requests. Changes to containers go through Arcane
   ([Library installs and app actions](#library-installs-and-app-actions-optional)), or, on a host where an admin
   turned it on, through a second small client that can only start, stop, restart and delete an
   [adopted project's](#the-project-registry-and-container-writes-optional) containers and networks. A host with
   [updates](#updating-adopted-apps-optional) also turned on can pull images by digest and recreate those containers
   with the bundled Docker Compose.
2. **Named operations only.** The agent reads (`host.facts`, `inventory.list`, `inventory.get`, `inventory.writable`,
   `cert.status`, `compose.check`, `dns.list`, `dns.follow.list`, `settings.get`, `settings.test`, `connections.list`, `connections.test`, `job.status`,
   `arcane.projects`, `arcane.backups`, `router.overview`, `images.updates`, `stack.export`, `vpn.status`, `probe.http`) and changes only through `dns.upsert`, `dns.delete`, `dns.txt`, `cert.issue`, `dns.follow`, `dns.keep`, `library.deploy`,
   `compose.deploy`, `tunnel.deploy`, `arcane.action`, `vpn.restart`, `arcane.backup`, `settings.set`, `connections.save`, `connections.delete`, `azure.create`, `proxy.save`,
   `proxy.delete`, `edge.deploy`, `edge.remove`, `router.forward.save`, `router.forward.delete`, `store.recovery`, the `alerts.*` ops of its own
   alert target (below), and `stack.adopt`, `stack.release`, `stack.start`, `stack.stop`, `stack.restart`, `stack.remove`,
   `stack.settings`, `stack.apply` and `stack.rollback` (below); it reads reverse proxy rules
   with `proxy.rules`, its own Caddy with `edge.status`, its alert target with `alerts.get` and its project registry with `stack.status`.
   It never passes Docker's, Arcane's or a router's API through. Signing in to Azure (`azure.signin`, `azure.status`,
   `azure.cancel`) keeps the account's tokens in the agent's memory only.
3. **Redacted by construction.** The agent reports names, states, images, ports, networks, mounts, label keys and risk
   flags. Its inventory never reads environment variables, commands, file contents or secrets. Label values are reported only for
   a short allow list, and only if they pass a check for their format (no URLs with credentials, nothing token-shaped).
   There's simply no field for the rest. With the host's facts it reports the host's own LAN address when it can see it;
   Rigging takes only private IPv4 addresses from that. It doesn't use a found address that another host also reported
   or has typed. So a report can't move an address to another host, but two reports of one address leave neither using
   it until it's typed (each host's page says why). A found address is also where Rig points the gate or proxy, and one
   that nothing else reports or has typed is taken on the agent's word; typing a host's address settles it. A container
   Docker can't inspect is marked "not inspected", so its risk shows as unknown, not as safe. The one exception is an app's page: with Arcane set up, the agent reads that project's
   compose file and `.env` through Arcane (`arcane.app`) and masks secret-looking values before sending them. Masking
   is a safeguard, not a guarantee: it can't recognise every secret.
   The [disaster recovery export](configuration.md#disaster-recovery-export) is the other exception: `stack.export`
   sends the compose files of one adopted or Arcane-managed project, blanked on the host. It parses the file and
   writes it out again with every literal environment value and build argument, inline config and recognisable secret
   replaced, and gives only the names from `.env`; a file it can't parse with certainty isn't sent. A secret typed
   into a command or label with nothing to mark it gets through, which is why the export is encrypted with a
   passphrase before it's handed out, needs a fresh second factor, and is audited.
   When an adopted project's files change, its app page shows what changed (`stack.adopt`, asked for its plan). The
   agent compares the copy it kept with the files now and blanks both the same way first, so a value never shows; for
   environment files only the variable names are compared and sent. It needs no second factor, and the same limit holds:
   a secret typed into a command or label with nothing to mark it shows if that line changed or sits next to one that did.
4. **Untrusted text stays text.** Container names, labels and image names are written by whoever made the container.
   Rigging shows them as text and never acts on them.
5. **No secret values leave where they're kept.** The HomePort token is stored encrypted and is write-only in the UI.
   Secrets for a host (Azure, Arcane, DuckDNS, UniFi, DSM) typed in the UI are encrypted to the agent's sealing key
   (X25519, AES-256-GCM, bound to the host and setting), kept only in the agent's
   [encrypted secret store](#the-agents-secret-store), and never stored, logged or returned by Rigging. A saved secret
   is only sent to the address it was entered for. No secret appears in an API answer, a log line or an error message;
   the agent reports what its store holds by name only.

## Pairing and the channel

Pairing works like SSH's first connection, with a check you do by eye:

1. **Hosts > Add host** makes a one-time code, valid 10 minutes and single use. It's a public id and a secret, shown as
   `<id>-<secret>` (for example `7KQ2-K7QX-M2PD`), both random. Rigging keeps only the id and a hash of the secret. A
   wrong secret counts against that one code, which is burned after 5; a code with an unknown id burns nothing, so
   junk can't use up live codes. Pairing is also rate-limited per address.
2. On the host, `rigging-agent pair` makes the agent's keys and trades its public keys and the code for the control
   plane's public key and a host id.
3. Both sides show the same **6 words**. They're a fingerprint of the control plane's key, the agent's signing key, the
   agent's sealing key and the host id. If the words match, nobody swapped a key in between. From then on both keys
   are pinned.

After pairing, every message on the channel is **signed** (ECDSA P-256 with SHA-256) and carries the host id, a
timestamp and a random nonce. A message older than 2 minutes, seen before, for another host or with a bad signature is
dropped. So a proxy in the middle, even one that ends TLS, can't forge or replay a request. It can **read** the traffic,
which is acceptable because secrets on the channel are sealed to the agent's key.

## Least privilege on the host

- The agent runs as a non-root user (uid 1654). On a host added by **Add host** or `agent.compose.yaml` it never gets
  Docker's socket: a socket proxy with no network holds it and lets through only the calls its rules name. Those only
  read, unless the admin ticked **Let Rigging start and stop apps** or added the two rules later. The rules are on the
  host, where Rigging can't change them; a later change is a script shown in the UI, which a person reads and runs
  there. A host added before this gave the agent the socket itself, through its group.
- **Anything that can talk to Docker is root on that host**, and the proxy holds the socket, so the agent is kept small, has one third-party package (YamlDotNet, to read compose files), and only
  reads from Docker unless you turn its own changes on (rule 1 above).
- The agent's keys live in its state folder (`/state`), in files only its own user can read.
- Its secrets are in its encrypted [secret store](#the-agents-secret-store) there too.
- The host policy file (`policy.yaml`, design §5.4) isn't used yet. The read-only mount of the host's root
  (`/:/host:ro`) is also left out until a version needs it.

## The agent's secret store

Every secret an agent keeps is in one store in its state folder, never in scripts, Compose files or plain files.

- **Encrypted at rest.** The secrets and their metadata are one AES-256-GCM payload in `secrets/store.json`, under a
  random 256-bit data key. The file holds that key only wrapped (AES-256-GCM): once by the machine key in
  `secret-store.key`, a separate owner-only file, and once by the recovery key. Each encrypted part is bound to the
  store's id and to its place in the file, so parts can't be swapped around or between stores.
- **Tampering is caught.** A file that was changed, or a key that doesn't fit, makes the store fail to open: the agent
  reports it as locked or damaged, uses none of its secrets, and never writes over it. The payload's tag also covers
  the wrapped recovery key, so a damaged copy of it shows up when the store opens, not on the day it's needed.
- **Tight permissions.** The agent makes the state folder owner-only (700) and creates the store's folder and files
  owner-only (700 and 600). Before it starts, `run` refuses any of them that's a link, owned by another user, or
  writable by group or others.
- **What Rigging sees.** With `inventory.list` the agent reports each secret's name, kind, when it was created and
  changed, when it expires (read from the certificate itself for certificates) and which connection uses it. There's
  no field for a value. Each secret is also bound to the address it was entered for, inside the store, so a save that
  only half happened can't send it anywhere else.
- **The recovery key** is made with the store: 52 random characters (260 bits). It waits, encrypted inside the store,
  until an admin opens the host's page and clicks **Show recovery key**. The agent then seals it to an X25519 key the
  control plane makes for that one answer, so a proxy reading the channel can't see it; Rigging shows it and never
  stores, logs or audits it (the audit says only that it was shown). Once the admin clicks **I've saved it**, the agent
  forgets it for good. With the recovery key and a backup of the state folder, **Unlock** on the host's page (which
  seals the typed key to the agent's key, like any secret) or `rigging-agent store restore` gives the store a new
  machine key on another machine. **Replace recovery key** makes a new one in place of the old one, which stops
  working at once, and shows it the same way. It changes the data key too, so the old recovery key can't open the
  store as it is now, even with a copy of its wrap from an older backup. That older backup itself still opens with the
  old key, with the secrets as they were then.
- **Confirm it's you first.** Show, Unlock and Replace are in the Recovery group of
  [Confirm it's you](configuration.md#confirm-its-you): by default a second factor entered in the last 8 hours, at
  sign-in or since. The setting, or the group, can ask every time. An admin with Rigging's authenticator enters a new
  code, wherever they signed in from: it's checked like a sign-in code, with the same limit on wrong codes, and a code
  works once; a recovery code works too. An admin whose second factor comes from their provider can sign in there again
  instead (and has only that without Rigging's authenticator), in a small window
  (`prompt=login`, `max_age=0`, PKCE, a state and nonce for that one confirm). The server redeems the code and takes the
  answer only if it's the same linked person, signed in since the confirm was asked for, with the second factor the
  provider's rule asks for, and with everything a new sign-in would need (SSO on, still granted by the group mapping, not
  deprovisioned). Nothing about the result passes through the browser. When a session last confirmed is kept with the
  session, so it ends with it. Each confirmation, and each failed one, is audited; codes and keys never are. The agent
  doesn't check this itself: it's the control plane's rule, like sign-in.
- **Moving older agents' secrets.** An agent from before the store moves the secrets from its old owner-only files
  into it at start, after copying those files to `secrets-backup/`. The copy is deleted once the settings and
  connections read back exactly as before; if they don't, the old files are put back and used as before.

What it doesn't protect against: the agent must open its store without anyone typing a password, so anything that runs
as the agent's user, or as root on the host, can read the machine key and every secret, as it could before. And by
the machine key sits in the state folder, so a backup of the whole folder can open the store on its own. Leave
`secret-store.key` out of backups kept elsewhere, and keep the recovery key.

## The agent's own alerts

Each agent can keep its own alert target (ntfy, Pushover or email) and send alerts to it itself, so a compromised
control plane can't hide what's done on a host (FEAT-008, [design-host-control.md](design-host-control.md) A.4).

- The target, its secrets included, lives in the agent's secret store under the reserved prefix `rigging/`. Only the
  agent writes those entries: `connections.save` and every other op that takes a name or a sealed secret refuses them,
  and the store itself refuses them from any other caller.
- A target counts as working only once a test alert reached a person: the test carries a code the admin types back
  (five tries, 30 minutes). Container writes need a working target.
- Moving or removing a working target is a widening change: the agent records the time on its own clock, warns the
  current target at once, and puts the change in effect only 15 minutes after that warning was delivered, telling the
  old target again then. A new target must also have passed its test. Cancelling a waiting change works at once.
- A warning that can't be delivered is sent again every half hour. Only after 24 hours without it does the change
  happen, so a dead target can be replaced; a control plane that blocks or rate-limits the warning gains nothing for
  that day. A warning not yet delivered when the agent stops is sent again when it starts.
- **The first target is trusted as set up.** On a host with no working target yet, whoever controls the control plane
  can save their own, confirm it and widen 15 minutes later with nobody else told. So set the alert target up yourself
  when you pair a host, and check where it goes before you turn container changes on.
- Saving or removing a target from the UI needs a fresh step-up. Testing, typing the code and cancelling don't.
- What the agent sends goes only to https addresses (ntfy, Pushover) or the mail server given, never to loopback,
  link-local or metadata addresses, and to LAN addresses only when the target allows it. Messages hold no secrets.

## The project registry and container writes (optional)

[design-host-control.md](design-host-control.md): the agent keeps its own record of which compose projects it may act
on, and on a host where an admin turned it on it can start, stop, restart and remove them without Arcane.

- `/state/projects.json` is owner-only and carries an HMAC keyed by the reserved secret-store entry
  `rigging/registry-hmac`, which the agent makes itself. It catches corruption and casual edits, not someone who can
  already read the state folder. A file that doesn't check out is reported as damaged and never written over.
- `stack.adopt` records a project only if its compose files are inside a folder allowed in Settings > Container managers and
  readable by the agent, no container is privileged, on the host network, or shares the host's or another container's
  PID namespace, the host's IPC, user or cgroup namespace, the network or IPC of a container outside the project, is
  given devices, added capabilities or the Docker socket, or turns off a security profile (seccomp, AppArmor, SELinux,
  masked and read-only system paths), no volume uses another driver or
  mount options, no image is protected, and Arcane (when set up) doesn't list it. It's a plan: the agent shows the
  steps and a hash, and the click with that hash does it only if nothing moved (`stack.basis-moved`).
- Every file that shapes the project is hashed into the registry and the plan, and copied encrypted into the secret
  store as `compose-snapshot` (at most 256 KB together): the compose files, the `.env` in the project folder (watched
  even while there's none), each `env_file`, and the override and compose file names Compose would pick up by itself
  (watched while absent too). A file that's there but can't be read is never taken as absent. Nothing is copied in
  plain text. A compose file that uses `include`,
  `extends` from another file or `label_file`, or a project started with `--env-file`, isn't adopted, since Rigging
  wouldn't see those files change. `stack.release` forgets the entry and the copy. Neither op changes Docker.
- Adding an allowed folder or removing a protected image you added needs a working alert target, warns it at once and
  waits 15 minutes on the agent's clock. It only takes effect if that warning was delivered; a warning lost in a
  restart is sent again and the wait starts over. Removing a folder or adding a protected image applies at once. The
  built-in protected images (Rigging, its agent and socket proxy, Arcane, HomePort, SHIP, Vaultwarden) can't be
  removed.
- The agent probes which write calls its Docker path lets through, on a random name. It first asks Docker that no
  container or network has it, and sends no write otherwise. The proxy's 403 means blocked, Docker's 404 means
  allowed, and a change is alerted. A proxy with only the read rules shows the one command that adds the other two.
- **Turning changes on** (Settings > Container managers, one switch per host) takes a step-up in the UI, and on the agent a
  working alert target, a warning delivered there and 15 minutes. Turning it off applies at once and stops a running
  plan before its next step.
- **Start, stop and restart** are plans. The agent answers with the steps in plain words and a hash; the hash is
  accepted once, within 30 minutes, for that action on that project, and only if nothing it was made from has moved.
  Before doing it the agent checks, from its own state: changes are on and the alert target works; the project is in
  the registry and its containers and files are as adopted (anything else is refused until **Accept these changes**,
  shown under what changed);
  no image in it is protected; and Arcane, when set up, can be asked and doesn't list it (if it does, the project is
  marked "needs a look"). Services go in dependency order, waiting for the health or one-shot steps Compose's labels
  ask for. One-off (`compose run`) containers are left alone.
- **Remove** also needs a fresh step-up in the UI, and is allowed once in 10 minutes per host. It stops the project,
  deletes its containers, and deletes the networks Compose made for it that nothing else is on. It never deletes a
  volume or a file: the deletes carry no query, so Docker's defaults apply (`v=0`, `force=0`). The plan says what a
  container keeps outside its volumes, which goes with it, and names every unnamed volume with its container and path,
  since a new start won't reattach those; the journal and the alert keep the same list. The agent then
  forgets the project.
- Stopping, restarting or removing a container that one outside the project joins (`network_mode: container:`) says so
  in the plan, and is refused when that outsider is protected.
- At most 30 container changes in any 10 minutes per host. Each write is journalled in `/state/journal/stacks.log`
  before and after, each applied plan is told to the alert target, and so is a refused one (at most once per reason
  and project in 10 minutes).
- **What a compromised control plane can do** on a host with changes on and updates off: adopt unprotected compose projects, then
  stop, start, restart and remove them (volumes kept; the step-up for remove is the control plane's own rule, so it
  doesn't hold back a compromised one), up to the rate limits, with each plan reaching your alert target. It can't run
  anything, create a container, delete a volume, touch protected or non-compose containers, or turn changes on without the
  warning and the wait.
- **What the proxy rules can't do:** the socket proxy checks paths only. It can't tell which container an id is, so
  with the write rules added it would let the agent stop or delete any container, and it ignores query strings, so the
  delete rule also lets through `force` and `v`, which kill a running container and delete its anonymous volumes. The
  proxy can't enforce that volumes are kept: only the agent's own code does. A compromised agent (or its image) isn't
  held back.

## Updating adopted apps (optional)

[design-host-control.md](design-host-control.md): the agent can recreate an adopted project's services on another
digest of the same image. It has a switch of its own, off unless it's turned on as well as container changes: the same
working alert target, warning and 15 minutes, and turning container changes off turns it off too. The UI doesn't offer
it yet, and the proxy rules Rigging ships don't let an update's Docker calls through.

- The control plane names a project and perhaps a service. It never sends a digest, an image or a file. The agent takes
  the digest the registry gives for the tag in the compose file, or the one it kept from before for a roll back.
- The agent has the bundled Docker Compose render a private copy of exactly the adopted bytes, checks the result
  against a list of what a service may use, and gives Compose that result and nothing else. Binds and volumes must be
  ones the project had when adopted, with the same read-only setting; no named volume or network is created. A new
  image that declares a `VOLUME` still gets an unnamed one from Docker.
- **What a compromised control plane can do** on a host with updates on, and an agent whose Docker access allows it:
  everything above, and recreate adopted projects' containers from their adopted compose files on the image their tag
  or the kept earlier digest names. That creates containers, which run what that image holds. It can ask for updates
  to be turned on, which takes the warning and the wait.
- An agent that talks to Docker's socket itself, with no proxy in between, is not held back by any rules: there the
  updates switch and the agent's own checks are what stands.

## DNS writes (optional)

An agent with Azure DNS set up can write A and CNAME records in the zones it was given
([configuration.md](configuration.md#dns-records-azure-dns)), when an admin asks in Rigging. It refuses names outside
those zones, a zone's own name, wildcard and underscore names, and any record whose `rigging` mark doesn't match what
Rigging wrote, so it never overwrites or deletes someone else's.

For a DuckDNS name the admin added, the agent sets its address (an app being rigged only fills in an empty one) or its
TXT record, and never clears its addresses.

### Certificate challenge records (approved by Josh on 2026-12-31)

Getting a certificate from Let's Encrypt (contract C26) needs a DNS-01 challenge: a TXT value at
`_acme-challenge.<name>`. This is the one exception to "no underscore names", and it's kept narrow:

- **Only inside an order.** The records are written only by the agent's ACME client while it issues a certificate,
  never by an operation of their own, and each one is removed as soon as the order ends, whether it worked or not.
  The control plane audits the operation that issues; the agent's log says each record it set and removed.
- **Only `_acme-challenge.<name>`, only TXT.** `<name>` must be the zone's own name or a plain host name inside one of
  the agent's zones: no wildcard, no other underscore label. Every other write path still refuses underscore names and
  TXT records, and the Azure client checks the name again before any TXT write.
- **Only Rigging's value.** A challenge set someone else made keeps its own values; Rigging adds its value and takes
  only that value away again. A set it made goes when its last value does.
- **DuckDNS** keeps one TXT value per name, shared by every name under it. So a certificate for a DuckDNS name and its
  wildcard (or two names under it) can't be issued in one order. The agent refuses with `dns.duckdns-one-txt` rather
  than overwrite a value an order is still using.
- **Checked before validation.** The agent asks the zone's authoritative name servers directly, without recursion,
  until each one has the value, and only then asks the CA to validate.

The ACME account key is an ES256 key kept in the agent's secret store, one per CA directory. The certificate's private
key never reaches the agent's ACME client: it only sees the CSR. Requests go only to the directory's https addresses,
and no contact address is sent. Let's Encrypt's production directory is the default; test mode (Settings > Portals) orders from its staging service.

## Library installs and app actions (optional)

An agent with an Arcane key can install a built-in app as a new Arcane project, deploy an admin's own compose
file as one (below), and start, stop, restart or redeploy the apps on its host
([configuration.md](configuration.md#arcane)). For a recipe the agent takes only its exact built-in text, so the control
plane chooses no more than the recipe, the project name and the port (a password the recipe needs is made by the agent and only goes to Arcane); for actions it
names an app, and the agent finds that app's containers itself. It refuses to stop Rigging or Arcane, and to redeploy
an app whose containers keep data in their writable layers (which a recreate loses) unless the admin chose "Redeploy
anyway" ([design.md §4.3](design.md#43-operations)). Arcane, and any
key that can deploy through it, are as powerful as root on that host.

**VPN containers** ([configuration.md](configuration.md#vpn-containers)) keep private keys in their environment, which
the agent never reads. `vpn.status` sends only `GET` requests to gluetun's control server (at the address saved for that
container, or port 8000 where the inventory says it can be reached, without a key) and to the address services; a saved
key only goes to the address it was saved for, with no redirects followed. It needs nothing new from Docker or the socket
proxy. `vpn.restart` names a VPN container only: the agent checks it is one, finds its apps itself and restarts them
through Arcane, never Rigging or Arcane itself.

**Health checks** ([configuration.md](configuration.md#health-rigging-checks-itself)). `probe.http` names a container, a
port and a path, never an address or a URL. The agent asks only when that container is running and Docker publishes that
TCP port for it on every address or on the host's own LAN address, and it dials the LAN address it found itself (or the
one the pairing command passed in). When it knows neither, it dials the gateway of a Docker `bridge` network its own
container is on, which is the host, and only for ports published on every address; that address comes from Docker's
answer about the agent's container, never from the control plane, and a gateway that may not be the host is never used: macvlan or ipvlan (where it's the router), a bridge set to
`inhibit_ipv4`, or one whose containers Docker sends somewhere other than the bridge's own address (`default-gateway`). It writes the request on the socket: `GET`, the path, `Host` and
`Connection: close`, with no cookie, credential, other header or proxy. It reads the status line (past interim 1xx
responses, 8 KB of them at most) and closes, so a redirect is just a number and no body is read. Over HTTPS any certificate is accepted (nothing secret is sent) and
nothing the certificate points at is fetched. A request names at most 64 targets, 16 are asked at once, one request runs
at a time, and each target gets 5 seconds and the whole request 10. A control plane that was taken over chooses the
path, query included, so it could send a bare `GET` of its choosing to a port a host already publishes to its LAN (and an
app that lets anyone on the LAN act with a `GET` would act on it), and learn only the status code. A passed-in address
that has gone stale would send that to whatever has the address now.

### Your own compose file

This is the one place the control plane sends a compose file, so the agent is the guard
([design-host-control.md](design-host-control.md) A.3):

- **A list of what's allowed, checked on the agent.** Anything else is refused: privileged, host namespaces, devices,
  added capabilities, weakened security options, the Docker socket, builds, file-based secrets and configs, other files,
  external or specially configured volumes and networks, and every setting the agent doesn't know. There's no "install it
  anyway" for these.
- **Folders and volumes are the app's own.** A folder must be inside `<allowed folder>/<project>`, which the agent has to
  see, with no files or links in it yet and no other container using it. No mounted folder may sit inside another that
  the file lets an app write, or that app could swap it for a link to anywhere. Volumes and networks, the default one
  too, get a random ending: Compose takes over one that already has the name, so none is ever reused or joined.
- **What runs is what was checked.** The agent resolves every variable from the pasted `.env` itself, checks the result,
  and writes a new compose file from it; the pasted text never reaches Arcane. After the start it checks the containers
  in Docker, and alerts if one has more access than was checked.
- **Secrets.** The file and `.env` are sealed to the agent's key on the channel. The control plane holds them only while
  the page is open, and never stores, logs or audits them. No `.env` value goes into the agent's log, its alerts or any
  answer; Arcane's progress and error text for these deploys is dropped, not logged. Arcane keeps the `.env`, as it does
  for any project.
- **Never silent.** Each deploy sends the agent's own alert, when the host has a target.

What a compromised control plane gains: it can run any published image on the host that passes these checks, with its
own new volumes, on a network of its own and with published ports, as the host control design accepts. It can't reach
the host, other apps' folders, volumes or networks this way. These checks trust Arcane to run the file it was given.
Arcane adds its own global variables to every project's containers, these included, so don't keep secrets there.

### Cloudflare Tunnel

A tunnel is a way in that the router never sees, so installing one needs a fresh step-up, is audited, and alerts as a
tier-0 credential change. The agent refuses to install one unless this host's own alerts work, and sends one. The agent writes the compose file itself (Cloudflare's image,
pinned by digest, no ports); the control plane sends only the name and the token, sealed to the agent's key. The token
is never logged, audited or shown back. Whoever controls the tunnel's Cloudflare account can publish anything this host
can reach, on its network too.

A pasted compose file that runs a tunnel or remote-access client (cloudflared, Tailscale, ngrok, frp and the like) gets
the same step-up, audit entry and alerts. **These are recognised by the image's name only**: a renamed or copied image,
or a general image told to run a tunnel, isn't caught: it deploys like any other compose file, alerting only if the host
has a target. The step-up is the control plane's check, so a compromised control plane could skip it; the agent's
alert, which these need to have working, is what says so.

## Router (optional)

An agent with a UniFi API key can add, change and delete port forwards on that console
([configuration.md](configuration.md#router-unifi)), when an admin asks in Rigging. It changes only forwards it made
unless the admin confirms, refuses one that overlaps a port already forwarded, and writes nothing else on the router.
A forward exposes something to the internet, and the key is as powerful as the UniFi admin who made it.

## Signing in to Rigging

Admins are created on the server with `admin create`, never over the web. Signing in needs the password and a TOTP
code, and a code can't be used twice. Setting up the authenticator the first time also needs a one-time enrollment code
that an admin hands over, so a stolen password alone can't enroll someone else's authenticator. Sessions are kept on
the server. They end after 12 hours idle or 7 days at most, on sign-out and "sign out everywhere", and when an admin's
password or two-factor sign-in is reset or the admin is disabled (which also revokes their API tokens). Local admins
work only from `Rigging:SignIn:LocalNetworks`, on every request of their sessions and tokens. Rigging never trusts
identity headers from a proxy, and only believes `X-Forwarded-*` headers from proxies listed in
`Rigging:TrustedProxies`, read once per request from the right so a client can't put an address of its choosing in
front.

Admins can also sign in with a provider (Entra ID, or another OpenID Connect provider; see
[configuration.md](configuration.md#signing-in-with-a-provider-oidc)). Rigging uses the authorization code flow with
PKCE, `state` and `nonce`; a `state` works once. It checks each ID token against the OwnWaters sign-in profile (one
issuer, its own audience, RS256 with a key from the provider's JWKS or a pinned one, fresh times) and, for Entra, the
tenant. Someone becomes an admin only through a mapped app role or group, or a link made with `admin link`. A new
account is active straight away only when the provider proved a second factor; otherwise it waits for
`admin approve`, and then signs in with Rigging's own authenticator code as well. An external admin's sessions and API
tokens stop when their authorization runs out (`RecheckHours`, at most 8), so someone removed at the provider is out
of Rigging within that time.

### Guessing is throttled

Only failed attempts count. An "address" is an IPv4 address or an IPv6 /64.

| What | Limit per window |
| --- | --- |
| Wrong passwords from one address for one user name | 5 |
| Wrong passwords from one address, all names together | 50 |
| Wrong passwords for one user name, from everywhere | 200 |
| Wrong codes for one user name (only someone with the password gets this far) | 6 |

- **Fixed windows.** Each count's window lasts 15 minutes from its first failure, then starts again. So in the worst
  case a limit allows about twice its number in any 15 minutes (a few at the start of one window, the rest just after
  the next one starts).
- **Real and made-up names look the same.** The throttle isn't told whether a name is a real account, so it treats
  every name the same way: the same limits, the same answers, the same tables. That keeps it from telling an attacker
  which accounts exist, even one willing to fill its tables.
- **Bounded tables.** The per-name limit lives in a fixed set of hashed slots that are never dropped (two names that
  share a slot just reach the limit together). The address table holds 50,000 entries and the (address, name) table
  10,000. When one is full it drops expired entries, then the oldest one still under its limit. Entries at the limit
  stay until they expire, so a flood can't grow memory or reset a count that's already throttled.
- **No lockout from one place.** One address, or a guesser going after one user name, can't lock an admin out. Once a
  name hits its limit, an address with no recent failures for that name may still try once every 30 seconds. The same
  goes for every name if every address entry is at its limit, and those attempts may then use 1,000 extra address keys.

What dropping entries costs: someone with many addresses can push an (address, name) entry that's still under 5 out
of the table by failing about 10,000 times for other names first, and then try that name again from the same address.
If every entry is at its limit (about 50,000 failures), new pairs are counted only against their address and name, so
one address can spend all 50 of its tries on one name. The address limit can be reset the same way, but only by
failing from about 50,000 other addresses. None of this lifts the per-name limit: a user name still gets at most 200
wrong passwords per window, plus one try every 30 seconds per address with no recent failures for it.

Whether an address has recent failures for a name is kept in a separate list of the last 50,000 (address, name) pairs
that failed, not read from the (address, name) counts, so a dropped or unstored count doesn't make an address look
clean. An address that failed gets no 30-second try at that name until its window ends, or until 50,000 newer pairs
have failed, which takes at least 1,000 addresses' whole allowance.

What it can't stop: when every address entry is at its limit (about 2.5 million failures from 50,000 addresses or /64s
within one window), a new address only gets the 30-second attempts, for any name, and the 1,000-key reserve for those
can be used up too, from 1,000 more addresses. Then a sign-in from a new address is refused while the flood lasts, and
for up to about 15 minutes after it stops. The attacker doesn't need to know the admin's user name for this, but each
of those failures costs a full password check on the server, so such a flood is a denial of service in its own right.
Putting Rigging behind HomePort's gate or a VPN avoids it.

## Limits on agent connections

From one address: 10 pairing attempts and 30 agent connections a minute, and at most 4 connections that haven't said
hello yet (256 from everyone together). A new connection has 3 seconds to send its signed hello, or it's closed, and
10 seconds for the whole handshake, including the checks and database writes after the hello (`HandshakeTimeout`).
The defaults can be changed (see [configuration.md](configuration.md)).

Once connected, an agent runs at most 8 requests at a time and answers any more with "busy", so a misbehaving control
plane can't pile work onto a host. When Rigging gives up on a request (after `CallTimeout`, 30 seconds by default), it
sends the agent a signed cancel event and the agent stops that request instead of finishing work nobody will read.
On the host, `pair` holds a lock file (`pair.lock`) in the state folder, so two pair commands can't overwrite each
other's keys.

## If a part is compromised

| Part | What the attacker gets | What they still can't do |
| --- | --- | --- |
| **Control plane** | The redacted inventory of every host, admin password hashes, the HomePort token. Through agents: A and CNAME records Rigging made (or new ones) in the configured zone, installs of the built-in recipes and of compose files that pass the agent's checks, start, stop, restart and redeploy of the host's apps (through Arcane, or the agent's own start, stop, restart and remove where turned on), and settings (it can point Arcane at another address, but a saved key never follows it there). A host's secret-store recovery key, if no admin has saved it yet, or a new one by replacing it. | Run anything else on a host, touch records Rigging didn't create, or read the secrets in an agent's store. A recovery key opens nothing without a copy of that host's state folder. |
| **A backup of an agent's state folder** | With `secret-store.key` in it, every secret that agent keeps. | Without that key file: read any secret, unless they also have the recovery key. |
| **Agent, or its image** | Root on that one host, the same as anything holding the Docker socket. | Reach other hosts through Rigging. Each host has its own keys. |
| **Network or reverse proxy** | Can read the redacted traffic between agent and control plane, and can cut it. | Forge, change or replay a message, or pose as either side after pairing. |
| **HomePort** | Can feed Rigging false routes and tabs, so the status shown is wrong. | Reach agents, or change anything through Rigging. |
| **An admin's session** | Everything the UI shows. Can add and remove hosts and change the HomePort settings and the expected public addresses. | Pair a host without running the command on it, change a container, or see, replace or use a secret-store recovery key without the admin's second factor. |
| **A pairing code** | If used first, pairs a fake agent under that host name (or, for a re-pair code, replaces that host's keys). The real pair command then fails, so you'd notice. | Use it a second time, or after its 10 minutes. |

## What's honest to say about v0

- Pairing trusts the control plane at that moment. The 6-word check is what makes that safe, so do it.
- TLS is what keeps the channel private. Put Rigging behind HTTPS when agents connect over a network you don't own.
- `dns.follow` (dynamic DNS) rewrites one A record from one IPv4 address to another. The agent refuses it unless both
  addresses are public unicast IPv4 (not local, private, CGNAT, multicast, reserved, documentation or 6to4 relay),
  the new address is this network's own as the agent reads it itself (below), a record that isn't Rigging's is on an
  address the agent has read as this network's before (so one pointed elsewhere since isn't pulled back),
  the record holds exactly the first address (checked with the record's ETag, never a CNAME), and the record is either
  Rigging's own (its mark checks out) or on the agent's own follow list. The apex and wildcards are allowed. The TTL
  and any other metadata on the record set are kept, and a record that isn't Rigging's stays without Rigging's mark.
  DuckDNS names move only when they are names the agent manages.
- `dns.keep` asks for a record Rigging didn't make to go on that follow list, or takes it off. The agent stores the
  list in its state directory (`dns-follow.json`) and only takes a single-address A record on this network's own public
  address, in one of its Azure zones. The web side asks for a step-up and audits the tick, but the checks that count are
  the agent's. A new keep also needs a working target for the host's own alerts (`AgentAlerts`), is alerted there at
  once, and only takes effect 15 minutes later on the agent's clock (the time asked is stored, so restarting the agent
  doesn't shorten the wait), with a second alert when it does. Until then, unticking it (or pressing Cancel on the card)
  drops it at once. Removing a name is always immediate. Those alerts are a warning for the admin, not the guard: the
  alert target is one of the host's settings, which Rigging can change. Reading the list (`dns.follow.list`) is
  read-only. The control plane asks for moves only after reading the same new address twice, at most once an hour, and
  every move is a tier-0 alert.
- **This network's address**, for `dns.follow` and `dns.keep`: the agent asks `api.ipify.org`, `checkip.amazonaws.com`
  and `ipv4.icanhazip.com` itself (HTTPS, no redirects, never a local address), and two have to give the same public
  IPv4 address. Nothing Rigging sends counts, neither an address service's URL nor a router connection. When the agent
  can't confirm the address, it refuses and says why. While records are on the follow list it also reads the address
  every hour and keeps the last 50 it saw, in `dns-follow.json`.
- `images.updates` has the agent ask the registries of its own containers' images which digest each tag points at:
  a manifest `HEAD` over HTTPS, with an anonymous pull token where the registry asks for one (from the token address
  the registry names, HTTPS only, and refused when it's on another host that resolves to a loopback, private, link-local, ULA, CGNAT or multicast address, checked on the address actually dialled). It keeps no cookies, and the control plane can't name a registry or image: the
  agent takes them from its own inventory. A registry learns that the host looked at the tag, as it does on a pull.
  It's anonymous unless someone saved a sign-in for that registry (Settings > Image registries). That password is sealed
  to the agent, kept in its secret store bound to the registry's address, never sent back, and used only after the
  registry asks: over HTTPS, to the registry's own host or its token service (`auth.docker.io` for Docker Hub,
  `gitlab.com` for `registry.gitlab.com`), never anywhere else a registry points and never after a redirect.
- `stats.app` reads CPU and memory of one app's running containers from Docker's stats, which hold numbers only: no
  environment variables, commands or output. The socket proxy lets it through by a container's full id only. The proxy
  ignores query strings, so the rule also allows a stream of the same numbers; the agent never asks for one.
- `disk.usage` reads Docker's `/system/df` for images, volumes and build cache. That answer also holds volume paths,
  options and labels and the build cache's Dockerfile commands, which can have secrets in them; the agent sends none of
  those, only names, sizes, counts and a volume's compose project. `disk.cleanup` removes nothing itself: it asks Arcane
  to prune images or build cache, never volumes, containers or networks. The Arcane key itself can do more: the optional
  `system:prune` (only for clearing the build cache) also lets its holder remove volumes in Arcane.
- The agent's `cert.status` can probe any address it can reach. That's how it checks certificates, and it only reports
  what the TLS handshake shows. The expiry list (**Settings > Expiring**) asks a connected agent for each app's web
  address and Rigging's own every hour, also while nobody is looking, and reads only the end date of the sign-in
  certificate Rigging already holds. Dates set by hand for connection secrets are metadata (a date, the item's name and
  kind); no secret value is read for them.
