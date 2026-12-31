#!/usr/bin/env bash
# Runs the commands Settings shows for a host already added (src/Rigging.Web/Agents/allow-start-stop.sh, and .ps1 for
# Docker Desktop on Windows) against real containers: the agent's compose file, the Add host command's proxy, and files
# they must refuse to touch. For CI: it needs Docker, Compose, curl, sudo and pwsh, and it creates and removes the
# rigging-agent and rigging-docker-proxy containers, so never run it where Rigging runs.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
scripts="$root/src/Rigging.Web/Agents/allow-start-stop"
image='alpine:3.22'
work=$(mktemp -d)
failed=0
if docker ps -aq --filter 'name=^/rigging-agent$' --filter 'name=^/rigging-docker-proxy$' | grep -q .; then
  echo "Rigging's containers are already here; not touching them."
  exit 1
fi

cleanup() {
  docker rm -f rigging-agent rigging-docker-proxy rigging-docker-proxy-before rg-target >/dev/null 2>&1 || true
  docker volume rm rigging-docker-proxy rigging-agent_proxy-socket >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() { echo "::error::$*"; failed=1; }

# The status of a start through the proxy whose socket is in <volume>, once it answers.
start_status() {
  local folder got=000
  folder=$(docker volume inspect -f '{{.Mountpoint}}' "$1")
  for _ in $(seq 1 30); do
    got=$(sudo curl -s -o /dev/null -w '%{http_code}' --max-time 30 -X POST --unix-socket "$folder/docker.sock" \
      http://docker/containers/rg-target/start || true)
    [ "$got" = 000 ] || break
    sleep 0.5
  done
  echo "$got"
}

# expect_start <volume> <statuses> <what>
expect_start() {
  local got
  got=$(start_status "$1")
  [[ $got =~ ^($2)$ ]] || fail "$3: a start got $got, expected $2"
}

# allow <expected exit> <text it must say>. The PowerShell script is pasted into a window, so it never exits with one.
allow() {
  local out code=0
  if [ "$shell" = sh ]; then
    out=$(sh <"$scripts.sh" 2>&1) || code=$?
    [ "$code" = "$1" ] || fail "Expected exit $1, got $code"
  else
    out=$(pwsh -NoProfile -File "$scripts.ps1" 2>&1) || fail "pwsh failed"
  fi
  printf '%s\n' "$out"
  grep -qF -- "$2" <<<"$out" || fail "$shell didn't say: $2"
}

backups() { find "$work" -name '*.rigging-backup-*' | wc -l; }

docker pull -q "$image"
docker run -d --name rg-target "$image" sleep 900 >/dev/null

for shell in sh pwsh; do
echo "######## $shell"
rm -rf "$work"/compose.yaml*

echo "== Compose: deploy/agent.compose.yaml, with a stand-in for the agent from a second file"
cp "$root/deploy/agent.compose.yaml" "$work/compose.yaml"
cat >"$work/stand-in.yaml" <<EOF
services:
  rigging-agent:
    image: $image
    command: !override ["sleep", "600"]
    volumes: !override
      - proxy-socket:/proxy:ro
EOF
docker compose -f "$work/compose.yaml" -f "$work/stand-in.yaml" up -d --quiet-pull
expect_start rigging-agent_proxy-socket '403|405' "Before"
cp "$work/compose.yaml" "$work/before.yaml"
allow 0 "Done."
expect_start rigging-agent_proxy-socket '204|304' "After"
[ "$(backups)" = 1 ] || fail "Expected one backup, found $(backups)"
cmp -s "$work/before.yaml" "$work"/compose.yaml.rigging-backup-* || fail "The backup isn't the file as it was"
added=$(diff "$work/before.yaml" "$work/compose.yaml" | grep -c '^>' || true)
removed=$(diff "$work/before.yaml" "$work/compose.yaml" | grep -c '^<' || true)
[ "$added/$removed" = 2/0 ] || fail "Expected two lines added and none removed, got $added added and $removed removed"
diff "$work/before.yaml" "$work/compose.yaml" || true

echo "== Again: nothing changes"
cp "$work/compose.yaml" "$work/after.yaml"
allow 0 "Already allowed"
cmp -s "$work/after.yaml" "$work/compose.yaml" || fail "The second run changed the file"
[ "$(backups)" = 1 ] || fail "The second run made another backup"

echo "== The file has the rules but the proxy was never restarted"
cp "$work/before.yaml" "$work/compose.yaml"
docker compose -f "$work/compose.yaml" -f "$work/stand-in.yaml" up -d
cp "$work/after.yaml" "$work/compose.yaml"
allow 0 "already has the rules"
expect_start rigging-agent_proxy-socket '204|304' "After only restarting"
[ "$(backups)" = 1 ] || fail "Restarting made another backup"

echo "== A command written some other way is left alone"
# The same rules as a one-line list, which the script doesn't edit.
awk '
  /^    command:$/ && in_proxy { flags = ""; taking = 1; next }
  taking && /^      #/ { next }
  taking && /^      - / { item = $0; sub(/^      - /, "", item); flags = flags (flags == "" ? "" : ", ") item; next }
  taking { print "    command: [" flags "]"; taking = 0 }
  /^  rigging-docker-proxy:$/ { in_proxy = 1 }
  { print }
' "$work/before.yaml" >"$work/compose.yaml"
docker compose -f "$work/compose.yaml" -f "$work/stand-in.yaml" up -d
cp "$work/compose.yaml" "$work/oneline.yaml"
allow 1 "isn't a plain list"
cmp -s "$work/oneline.yaml" "$work/compose.yaml" || fail "A refused file was changed"
expect_start rigging-agent_proxy-socket '403|405' "After refusing"
docker compose -f "$work/compose.yaml" -f "$work/stand-in.yaml" down -v

echo "== The Add host command's proxy, without Compose"
sh "$here/add-host-proxy.sh" >/dev/null
docker run -d --name rigging-agent -v rigging-docker-proxy:/proxy:ro -e DOCKER_HOST=unix:///proxy/docker.sock \
  "$image" sleep 600 >/dev/null
expect_start rigging-docker-proxy '403|405' "Before"
allow 0 "Done."
expect_start rigging-docker-proxy '204|304' "After"
[ "$(docker inspect -f '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.RestartPolicy.Name}}' rigging-docker-proxy)" = \
  "none true unless-stopped" ] || fail "The replaced proxy lost its limits"
docker ps -aq --filter 'name=^/rigging-docker-proxy-before$' | grep -q . && fail "The old proxy was left behind"
made=$(docker inspect -f '{{.Id}}' rigging-docker-proxy)
allow 0 "Already allowed"
[ "$(docker inspect -f '{{.Id}}' rigging-docker-proxy)" = "$made" ] || fail "The second run replaced the proxy"

echo "== A run cut off while the proxy was set aside"
docker rename rigging-docker-proxy rigging-docker-proxy-before
allow 0 "Already allowed"
[ "$(docker inspect -f '{{.Id}}' rigging-docker-proxy)" = "$made" ] || fail "The proxy set aside wasn't put back"
expect_start rigging-docker-proxy '204|304' "After putting it back"

docker rm -f rigging-agent rigging-docker-proxy >/dev/null
docker volume rm rigging-docker-proxy >/dev/null
done

exit "$failed"
