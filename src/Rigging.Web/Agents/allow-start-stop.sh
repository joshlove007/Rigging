# Lets Rigging start, stop, restart and remove containers on this computer. It adds two rules to the Docker socket
# proxy that Rigging's agent uses and restarts only that proxy. A compose file is backed up first and put back if
# anything goes wrong. Running it again changes nothing more.
# All of it is in functions, so the shell has read the whole paste before it does any of it.

say() { printf '%s\n' "$*"; }
nothing() { say "Nothing was changed: $*" >&2; exit 1; }
has() { printf '%s\n' "$1" | grep -qF -- "$2"; }
both() { has "$1" "$post" && has "$1" "$delete"; }
arguments() { docker inspect -f '{{range .Config.Cmd}}{{println .}}{{end}}' "$1"; }
label() { docker inspect -f "{{index .Config.Labels \"$1\"}}" "$proxy"; }
exists() { [ -n "$(docker ps -aq --filter "name=^/$1\$")" ]; }

# Up, not restarting, after a few seconds: a proxy that refuses its rules exits at once.
running() {
  sleep 5
  [ -n "$1" ] && [ "$(docker inspect -f '{{.State.Running}} {{.State.Restarting}} {{.RestartCount}}' "$1")" = "true false 0" ]
}

# Docker Compose, with the files and project this proxy was started with.
dc() {
  (
    set -f
    IFS=,
    first=$#
    set -- "$@" -p "$project" --project-directory "$workdir"
    for f in $files; do set -- "$@" -f "$f"; done
    for f in $envfiles; do set -- "$@" --env-file "$f"; done
    while [ "$first" -gt 0 ]; do set -- "$@" "$1"; shift; first=$((first - 1)); done
    unset IFS
    $compose "$@"
  )
}

# What Compose makes of the service, with JSON's and YAML's doubled backslashes made single.
effective() { dc config "$service" 2>/dev/null | sed 's|\\\\|\\|g'; }

# Reads a compose file and finds the service's "command:" list. Exit 0: found it, and printed the file with the lines
# in ADD after its last item. Exit 2: the service sets no command in this file. Exit 3: it isn't a plain list.
edit() {
  SERVICE="$service" ADD="$1" awk '
    function indent(s) { match(s, /^ */); return RLENGTH }
    function skip(s) { return s ~ /^[ \t]*(#.*)?$/ }
    function text(s) { sub(/^ */, "", s); sub(/[ \t]+#.*$/, "", s); sub(/[ \t]+$/, "", s); return s }
    { raw[NR] = $0; line[NR] = $0; sub(/\r$/, "", line[NR]); if (NR == 1) sub(/^\357\273\277/, "", line[NR]) }
    END {
      want = ENVIRON["SERVICE"]
      for (i = 1; i <= NR; i++) if (line[i] ~ /^services:[ \t]*(#.*)?$/) break
      for (j = i + 1; j <= NR; j++) {
        if (skip(line[j])) continue
        if (indent(line[j]) == 0) { j = NR + 1; break }
        if (!depth) depth = indent(line[j])
        t = text(line[j])
        if (indent(line[j]) == depth && (t == want ":" || t == "\"" want "\":" || t == "\047" want "\047:")) break
      }
      for (k = j + 1; k <= NR; k++) {
        if (skip(line[k])) continue
        if (indent(line[k]) <= depth) { k = NR + 1; break }
        if (!key) key = indent(line[k])
        if (indent(line[k]) == key && text(line[k]) ~ /^command:/) break
      }
      if (k > NR) exit 2
      if (text(line[k]) != "command:") exit 3
      for (m = k + 1; m <= NR; m++) {
        if (skip(line[m])) continue
        n = indent(line[m])
        if (n >= key && text(line[m]) ~ /^-([ \t]|$)/ && (!last || n == item)) { item = n; last = m }
        else if (last && n > item) last = m
        else break
      }
      if (!last) exit 3
      end = raw[last] ~ /\r$/ ? "\r" : ""
      for (s = 0; s < item; s++) pad = pad " "
      count = split(ENVIRON["ADD"], add, "\n")
      for (i = 1; i <= NR; i++) {
        print raw[i]
        if (i == last) for (a = 1; a <= count; a++) print pad add[a] end
      }
    }
  ' "$2"
}

compose_way() {
  service=$(label com.docker.compose.service)
  workdir=$(label com.docker.compose.project.working_dir)
  files=$(label com.docker.compose.project.config_files)
  envfiles=$(label com.docker.compose.project.environment_file)
  if docker compose version >/dev/null 2>&1; then compose='docker compose'
  elif command -v docker-compose >/dev/null 2>&1; then compose=docker-compose
  else nothing "Docker Compose isn't installed here."; fi

  by_hand="Add these to the $service service's command: yourself, in whatever manages it, then restart it:
- '$post'
- '$delete'"

  file=
  set -f
  IFS=,
  for f in $files; do
    [ -f "$f" ] || nothing "$f isn't a file on this computer. $by_hand"
  done
  unset IFS
  set +f
  dc config "$service" >/dev/null || nothing "Docker Compose can't read the proxy's compose files (see above)."

  # Only what the files don't already have.
  now=$(effective)
  lines=
  has "$now" "$post" || lines="- '$post'"
  has "$now" "$delete" || lines="${lines:+$lines
}- '$delete'"

  if [ -z "$lines" ]; then
    say "The compose file already has the rules; restarting the proxy with them."
  else
    set -f
    IFS=,
    for f in $files; do
      code=0
      edit "$lines" "$f" >/dev/null || code=$?
      # A later file's command replaces an earlier one's.
      [ "$code" = 2 ] || file=$f
    done
    unset IFS
    set +f
    [ -n "$file" ] || nothing "no compose file sets the proxy's command. $by_hand"

    new=$(mktemp)
    trap 'rm -f "$new"' EXIT
    edit "$lines" "$file" >"$new" || nothing "the command: in $file isn't a plain list. $by_hand"
    backup="$file.rigging-backup-$(date +%Y%m%d-%H%M%S)"
    cp -p "$file" "$backup" || nothing "$file couldn't be backed up."
    # Written into the same file, so its owner and permissions stay.
    if ! cat "$new" >"$file" || ! both "$(effective)"; then
      cat "$backup" >"$file"
      nothing "editing $file didn't work, so it's as it was. $by_hand"
    fi
    say "Added the rules to $file. The old one is saved as $backup"
  fi

  if ! dc up -d --no-deps "$service" ||
    ! running "$(docker ps -aq --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$service" | head -n 1)"; then
    if [ -n "$file" ]; then
      cat "$backup" >"$file"
      dc up -d --no-deps "$service" || true
      say "The proxy didn't start with the new rules, so $file is as it was and the proxy was started from it." >&2
    else
      say "The proxy didn't start. See: docker logs $name" >&2
    fi
    exit 1
  fi
}

# A proxy the Add host command made: the same container again, with the two rules added.
docker_way() {
  [ "$(label io.rigging.proxy)" = 1 ] || nothing "$name wasn't made by Docker Compose or by Rigging. Add these to its command yourself:
$post
$delete"
  image=$(docker inspect -f '{{.Config.Image}}' "$proxy")
  volume=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/proxy"}}{{.Name}}{{end}}{{end}}' "$proxy")
  [ -n "$volume" ] || nothing "$name doesn't keep its socket where Rigging put it."
  set --
  while IFS= read -r argument; do
    [ -z "$argument" ] || set -- "$@" "$argument"
  done <<EOF
$before
EOF
  has "$before" "$post" || set -- "$@" "$post"
  has "$before" "$delete" || set -- "$@" "$delete"

  docker rename "$proxy" "$name-before" || nothing "$name couldn't be set aside."
  docker stop "$name-before" >/dev/null || true
  if docker run -d --name "$name" --restart unless-stopped --user 0:0 --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --label io.rigging.proxy=1 -v /var/run/docker.sock:/var/run/docker.sock:ro \
    -v "$volume":/proxy "$image" "$@" >/dev/null && running "$name"; then
    docker rm -f "$name-before" >/dev/null
  else
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker rename "$name-before" "$name"
    docker start "$name" >/dev/null
    nothing "the proxy didn't start with the new rules, so the old one is back."
  fi
}

main() {
  set -eu
  # Where Synology keeps docker, which sudo can leave out.
  PATH="$PATH:/usr/local/bin"
  post='-allowPOST=(/v[\d.]+)?/containers/[a-zA-Z0-9][a-zA-Z0-9_.-]*/(start|stop|restart)'
  delete='-allowDELETE=(/v[\d.]+)?/(containers|networks)/[a-zA-Z0-9][a-zA-Z0-9_.-]*'

  docker info >/dev/null 2>&1 || nothing "Docker can't be reached. Run this on the host, with sudo."
  # A run that was cut off may have left the proxy set aside under another name.
  if exists rigging-docker-proxy-before; then
    # The new one is only kept if it's up.
    if exists rigging-docker-proxy && running rigging-docker-proxy; then
      docker rm -f rigging-docker-proxy-before >/dev/null
    else
      docker rm -f rigging-docker-proxy >/dev/null 2>&1 || true
      docker rename rigging-docker-proxy-before rigging-docker-proxy
      docker start rigging-docker-proxy >/dev/null
    fi
  fi

  agent=$(docker ps -aq --filter 'name=^/rigging-agent$')
  [ -n "$agent" ] || nothing "there's no rigging-agent container here. Run this on the host it's for."
  socket=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$agent" | sed -n 's|^DOCKER_HOST=unix://||p')
  if [ -z "$socket" ]; then
    say "This agent talks to Docker directly, with no proxy in between, so there's nothing to add."
    return 0
  fi

  # The proxy is the container that shares the folder the agent reaches its socket through.
  shared=$(docker inspect -f '{{range .Mounts}}{{.Destination}}|{{.Source}}{{println}}{{end}}' "$agent" |
    FOLDER="${socket%/*}" awk -F'|' '$1 == ENVIRON["FOLDER"] { print $2 }')
  [ -n "$shared" ] || nothing "the folder the agent reaches its proxy through isn't mounted."
  proxy=
  for id in $(docker ps -aq); do
    [ "$id" != "$agent" ] || continue
    docker inspect -f '{{range .Mounts}}{{println .Source}}{{end}}' "$id" | grep -qxF -- "$shared" || continue
    arguments "$id" | grep -q '^-proxysocketendpoint=' || continue
    [ -z "$proxy" ] || nothing "more than one socket proxy serves this agent."
    proxy=$id
  done
  [ -n "$proxy" ] || nothing "the socket proxy the agent uses wasn't found."
  name=$(docker inspect -f '{{.Name}}' "$proxy")
  name=${name#/}

  before=$(arguments "$proxy")
  if both "$before"; then
    say "Already allowed: the proxy has both rules. Nothing was changed."
    return 0
  fi

  project=$(label com.docker.compose.project)
  if [ -n "$project" ]; then compose_way; else docker_way; fi
  say "Done. In Rigging, press Check again."
}

main </dev/null
