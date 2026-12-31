# Running Rigging

Rigging v0 is a discovery preview. It shows what each app on a host is wired to. When you set them up (in the UI,
under Connections), it can also write [Azure DNS records](../docs/configuration.md#dns-records-azure-dns) and
[install through Arcane](../docs/configuration.md#arcane), at once and audited. Two parts run here:

- **The control plane** (`joshlove007/rigging`, [`compose.yaml`](compose.yaml)): the web UI. It has no Docker socket
  and no infrastructure credentials.
- **The agent** (`joshlove007/rigging-agent`, [`agent.compose.yaml`](agent.compose.yaml)): one per host. It reads the
  host's Docker socket and connects out to the control plane. It never opens a port.

Every setting is listed in [docs/configuration.md](../docs/configuration.md). What each part can do, and what happens
if one is compromised, is in [docs/security-model.md](../docs/security-model.md).

## First run

1. **Start the control plane.** In `compose.yaml`, set `Rigging__PublicUrl` to the address people and agents use to
   reach Rigging. It can't be `localhost`, because the agent runs in its own container, unless you give agents their
   own address with `Rigging__Agents__PublicUrl` (as on [Docker Desktop](#docker-desktop)). Then:

   ```sh
   docker compose up -d
   ```

2. **Create the first admin.** The password is read from the terminal (twice, not shown) or from stdin, never from the
   command line:

   ```sh
   docker exec -it rigging dotnet Rigging.Web.dll admin create alex
   ```

   From a script, pipe it in instead (`read -rs PASSWORD` keeps it out of your shell history):

   ```sh
   printf '%s\n' "$PASSWORD" | docker exec -i rigging dotnet Rigging.Web.dll admin create alex
   ```

   It prints a one-time enrollment code like `K7QXM-2PD4R`. Keep it: you need it the first time you sign in. It works
   once, for 24 hours; `admin reset-totp <name>` makes a new one.

   Other admin commands: `admin list`, `admin reset-password <name>`, `admin reset-totp <name>`, `admin disable <name>`
   and `admin enable <name>`.

3. **Sign in and set up two-factor sign-in.** Open the public URL and sign in. The first time, Rigging asks for the
   enrollment code from step 2, then shows a QR code: scan it with an authenticator app and enter the 6-digit code.

4. **Add a host.** Go to **Hosts > Add host**, give the host a name, and pick **Linux or a NAS**, or
   **Docker Desktop** on Windows or a Mac. Rigging shows one command with a one-time code like `7KQ2-K7QX-M2PD`: a public id, then the secret. The
   code works once, for 10 minutes.

5. **Run it on the host.** On Linux it looks like this:

   ```sh
   sudo install -d -o 1654 -m 700 /var/lib/rigging-agent && sudo docker pull joshlove007/rigging-agent && composed=$(sudo docker ps -aq --filter 'name=^/rigging-agent$' --filter label=com.docker.compose.project) && if [ -n "$composed" ]; then echo 'Nothing was changed: Docker Compose runs the rigging-agent here. In its Compose folder run: docker compose run --rm rigging-agent pair --url https://rigging.example.com --code 7KQ2-K7QX-M2PD   and then: docker compose restart rigging-agent'; else sudo docker rm -f rigging-agent >/dev/null 2>&1; sudo docker run -d --name rigging-agent --restart unless-stopped --group-add "$(stat -c %g /var/run/docker.sock)" -v /var/run/docker.sock:/var/run/docker.sock:ro -v /var/lib/rigging-agent:/state -e RIGGING_HOST_ADDRESS="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')" joshlove007/rigging-agent run --url 'https://rigging.example.com' --code 7KQ2-K7QX-M2PD && sudo docker logs -f rigging-agent; fi
   ```

   It creates the agent's state folder, private to the agent's user (uid 1654), starts the agent for good with the
   Docker socket's group (so it reads the socket without being root) and the host's LAN address, and shows its log.
   Running it again replaces the container and keeps the state folder, and nothing is removed if the download fails.
   An agent run by Docker Compose is left alone: the command prints how to pair that one instead. Signed in as root
   without `sudo`, leave `sudo` out. If you built the image yourself, leave out the `docker pull`.

6. **Compare the words.** The log shows 6 words. **Check they're the same 6 words Rigging shows for the host.** They
   cover both sides' keys, so if they differ, something swapped a key: remove the host in Rigging and remove the
   container. Press Ctrl+C to stop following the log; the agent keeps running, and its apps appear under **Apps**
   within a minute.

   Prefer Compose? [`agent.compose.yaml`](agent.compose.yaml) runs the same agent. Pair first with
   `docker run --rm -v /var/lib/rigging-agent:/state joshlove007/rigging-agent pair --url … --code …` (after creating
   the folder as above), set `group_add` to the number `stat -c %g /var/run/docker.sock` prints (`"0"` on Docker
   Desktop), then `docker compose -f agent.compose.yaml up -d`.

7. **Optional: connect HomePort.** Under **Connections**, enter HomePort's address and a service token with only the `read`
   and `gate:read` scopes ([how to make one](../docs/configuration.md#homeport-connection)), then **Test**. Rigging then
   shows each app's web address, gate route, health from the gate and HomePort tab. Without it, those say "unknown".

8. **Check how each host is reached.** Rigging finds a host's LAN address where it can, and can't know which host runs
   HomePort. Open the host under **Hosts**, under **Network**, and set what's missing or wrong:

   - **This host's IP address:** the IP addresses or host names HomePort's gate routes use to reach this host's
     published ports, separated by commas (for example `192.168.0.10, nas.lan`). Leave it empty to use the address
     Rigging found, which the field shows. This unlocks **IP matching**: a
     route to `http://192.168.0.10:8989` matches the app that publishes port 8989 on that address. Without it, such
     routes match no app.
   - **HomePort runs on this host** (its edge, the gate): turn this on for the one host where HomePort runs. This unlocks
     **container-name matching via the edge**: a route to `http://sonarr:8989` matches the container with that name
     or alias on a network HomePort's container shares. Routes to `localhost` or `host.docker.internal` also need
     it. Without it, those routes show as "unknown". Certificates are checked from this host too.

     In v0 a container-name route is confirmed when the container **publishes or exposes** the route's port over TCP
     (here, container port 8989, either mapped to a host port or only exposed by the container or its image). A route
     to the container's own address on a network HomePort's container shares (for example
     `http://10.20.80.11:8080`) is matched the same way.
   - **Edge container (optional):** HomePort's container name or id on this host. Leave it empty and Rigging finds
     HomePort's container by its image, which works when there's exactly one.

   Click **Save**. The Hosts table then shows the edge and addresses for each host. Once a route matches an app
   exactly, the app also gets the **gate's health check** and its **HomePort tab**, which only attach through a
   matched route. Every change here is audited. More detail is in
   [docs/configuration.md](../docs/configuration.md#hosts-homeports-edge-and-each-hosts-addresses).

## Docker Desktop

Docker Desktop runs Docker in a small Linux VM, which changes a few things:

- **Addresses:** publish Rigging on this PC only and give the browser and the agent each the address that works for
  them. In `compose.yaml`:

  ```yaml
  ports:
    - "127.0.0.1:8080:8080"
  environment:
    Rigging__PublicUrl: "http://localhost:8080"                        # what you open in the browser
    Rigging__Agents__PublicUrl: "http://host.docker.internal:8080"     # what the agent container uses
  ```

  Then browse to `http://localhost:8080`. The pair command uses the agent's address. (`host.docker.internal` works for
  the browser too only if the port is published on every interface, `8080:8080`, and on Windows it then points at
  your LAN address, which puts Rigging on your network over plain HTTP.)
- **Data folder:** the `rigging-data` volume in `compose.yaml` just works. If you mount a Windows folder at `/data`
  instead, Rigging stops at startup with "Rigging can't make /data private", because the folder must belong to its
  user (uid 1654) and Windows has no `chown`. Fix the owner with a throwaway container, then start Rigging again:

  ```sh
  docker run --rm -v "$PWD/data:/data" alpine sh -c "chown -R 1654 /data && chmod 700 /data"
  ```
- **Adding this PC as a host:** pick **Docker Desktop on Windows** (paste into PowerShell) or **on a Mac** (paste
  into Terminal) on *Hosts > Add host*. It needs no `sudo`, keeps the agent's state in the `rigging-agent-state` volume, gives the agent
  root's group (the socket belongs to it) and, when Rigging's address is `localhost`, points the agent at
  `host.docker.internal`.
- **Socket path:** from PowerShell or Git Bash, write the socket as `//var/run/docker.sock`, for example
  `-v //var/run/docker.sock:/var/run/docker.sock:ro`. Compose usually accepts the plain path too.
- **Paired before this:** an agent whose state is in the VM's `/var/lib/rigging-agent` keeps working. Running the new
  command for it starts a fresh volume, so enter its connections again afterwards.

## Building the images yourself

The compose files and the pair command use `joshlove007/rigging` and `joshlove007/rigging-agent` from Docker Hub.
Those are published from `main` by CI once it has the Docker Hub credentials; until then, or to run your own changes,
build them from the repository root. The control plane uses the shared OwnWaters library, a git submodule, so fetch it
first:

```sh
git submodule update --init
docker build -f docker/Dockerfile -t rigging:local .
docker build -f docker/agent.Dockerfile -t rigging-agent:local .
```

Then use your tags in three places: `image:` in `compose.yaml`, `image:` in `agent.compose.yaml`, and
`Rigging__Agents__AgentImage: "rigging-agent:local"` in `compose.yaml`'s `environment`, so the pair command and the
compose snippet on **Hosts** name your agent image.

## Finding the socket's group on Linux

```sh
stat -c %g /var/run/docker.sock
```

This prints a number such as `999` or `998`. That's what `group_add` (or `--group-add`) needs. Don't run the agent
as root instead: the group gives it the socket and nothing else.

## Checking the agent by hand

The agent image also has read-only commands, handy for seeing what Rigging will see:

```sh
docker run --rm --group-add "$(stat -c %g /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro joshlove007/rigging-agent inventory
```

`facts` shows the host's details, `cert <host> [port]` checks a TLS certificate, and `--version` prints the version.
If it says it can't read from Docker, the group is wrong.

## Behind a reverse proxy

- Set `Rigging__PublicUrl` to the proxy's address, with its port.
- Set `Rigging__TrustedProxies` to the proxy's address or range, so Rigging believes its `X-Forwarded-*` headers.
  Without it, a proxy that ends TLS makes every request look like plain HTTP.
- The proxy must pass WebSockets on `/agent/v1`; that's how agents connect.
- To show Rigging as a HomePort tab, see below.

## Showing Rigging in HomePort

HomePort can show Rigging as a tab in a frame (docking). Three things make it work:

- Set `Rigging__FrameAncestors` to HomePort's origin, for example `https://homeport.example.com`.
- Put Rigging and HomePort on the **same site**, for example `rigging.example.com` and `homeport.example.com`.
  Rigging's session cookie is `SameSite=Strict`, so on different sites the frame always looks signed out. HomePort
  asks you to confirm this when you dock Rigging.
- Dock Rigging by a **direct host name**. HomePort refuses to dock an app on its own host name or on one its gate
  serves, so if Rigging is reached through HomePort's gate, give it a direct host name instead and dock that.

Signing in always happens in a top-level tab, never inside the frame. The details are in
[docs/configuration.md](../docs/configuration.md#showing-rigging-inside-homeport).
