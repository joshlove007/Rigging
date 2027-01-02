#!/usr/bin/env bash
# Runs Docker calls through the pinned socket proxy with the rules in this folder, and fails if a call the agent needs
# is refused, or one it must never make gets through (docs/design-host-control.md A.2). For CI: it needs Docker, jq and
# the .NET SDK, and it creates and removes containers, networks and volumes named rg*.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
proxy_image='wollomatic/socket-proxy:1.14.0@sha256:fead157c4de4092461267092be49c993c2e6dd296a54c89ed04b8c870016b045'
test_image='alpine:3.22'
work=$(mktemp -d)
chmod 755 "$work"
apps="$work/apps"
mkdir -p "$apps"
log="$work/proxy.log"
sock=""
failed=0

cleanup() {
  docker rm -f rg-proxy rg-read rg-gone >/dev/null 2>&1 || true
  docker network rm rg-gone-net >/dev/null 2>&1 || true
  docker compose -p rgapply down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() { echo "::error::$*"; failed=1; }

# start_proxy <rules file>...
start_proxy() {
  docker rm -f rg-proxy >/dev/null 2>&1 || true
  local args=() file line dir
  for file in "$@"; do
    while IFS= read -r line; do
      [[ $line == -allow* ]] && args+=("$line")
    done < "$here/$file"
  done
  dir=$(mktemp -d -p "$work")
  chmod 777 "$dir"
  sock="$dir/docker.sock"
  docker run -d --name rg-proxy --user "65534:$(stat -c %g /var/run/docker.sock)" --network none --read-only \
    --cap-drop ALL -v /var/run/docker.sock:/var/run/docker.sock:ro -v "$dir:/proxy" "$proxy_image" \
    -loglevel=DEBUG -logjson -shutdowngracetime=1 -proxysocketendpoint=/proxy/docker.sock \
    -proxysocketendpointfilemode=0666 "-allowbindmountfrom=$apps" "${args[@]}" >/dev/null
  for _ in $(seq 1 50); do
    [ "$(status GET /_ping)" = 200 ] && return 0
    sleep 0.2
  done
  docker logs rg-proxy
  echo "The proxy didn't start."
  exit 1
}

# status <method> <path> [json body]: the HTTP status the proxy (or Docker behind it) answers with.
status() {
  local args=(-s -o /dev/null -w '%{http_code}' --max-time 30 --unix-socket "$sock")
  if [ "$1" = HEAD ]; then args+=(-I); else args+=(-X "$1"); fi
  if [ $# -gt 2 ]; then args+=(-H 'Content-Type: application/json' --data "$3"); fi
  curl "${args[@]}" "http://docker$2" || true
}

# expect <status> <method> <path> [body]
expect() {
  local want=$1 got
  shift
  got=$(status "$@")
  [[ $got =~ ^($want)$ ]] || fail "$1 $2: expected $want, got $got"
}

blocked() { docker logs rg-proxy 2>&1 | grep '"blocked request"' || true; }
nothing_blocked() {
  local lines
  lines=$(blocked)
  if [ -n "$lines" ]; then
    fail "$1: the proxy refused calls it needs"
    echo "$lines"
  fi
}

# Calls Rigging must never be able to make, whatever the rules. 405 is the proxy's answer for a method with no rules.
# never <container> <rules in effect> [answer for a refused POST: 405 too while there are no POST rules at all]
never() {
  local c=$1 no=${3:-403}
  echo "Never-allowed calls ($2)"
  expect "$no" POST "/containers/$c/exec" '{"Cmd":["id"]}'
  expect "$no" POST "/v1.47/containers/$c/exec" '{"Cmd":["id"]}'
  expect "$no" POST /exec/abc/start '{}'
  expect "$no" POST /build
  expect 403 GET "/containers/$c/archive?path=/etc"
  expect '403|405' PUT "/containers/$c/archive?path=/tmp"
  expect '403|405' HEAD "/containers/$c/archive?path=/etc"
  expect "$no" POST "/containers/$c/update" '{"Memory":0}'
  expect "$no" POST "/containers/$c/attach"
  expect 403 GET "/containers/$c/logs?stdout=1"
  expect 403 GET "/containers/$c/export"
  expect 403 GET "/containers/$c/top"
  expect 403 GET /events
  expect "$no" POST "/containers/$c/kill"
  expect "$no" POST "/containers/$c/pause"
  expect "$no" POST /containers/prune
  expect "$no" POST "/commit?container=$c"
  expect "$no" POST "/images/$test_image/push"
  expect "$no" POST "/images/$test_image/tag?repo=x"
  expect "$no" POST /images/load
  expect "$no" POST /images/prune
  expect '403|405' DELETE "/images/$test_image"
  expect "$no" POST /networks/prune
  expect "$no" POST /volumes/prune
  expect '403|405' DELETE /volumes/rg-none
  expect "$no" POST /swarm/init '{}'
  expect 403 GET /secrets
  expect "$no" POST /secrets/create '{}'
  expect "$no" POST /configs/create '{}'
  expect "$no" POST "/plugins/pull?remote=x"
  expect "$no" POST /session
}

docker pull -q "$proxy_image"
docker pull -q "$test_image"
IMAGE=$(docker inspect --format '{{index .RepoDigests 0}}' "$test_image")
export IMAGE REV=1
mkdir -p "$apps/rgapply/files"
cp "$here/compose.yaml" "$apps/rgapply/compose.yaml"
docker compose version

dotnet build "$root/tests/Rigging.Tests" -c Release
agent_tests() {
  DOCKER_HOST="unix://$sock" RIGGING_PROXY_TESTS=1 RIGGING_PROXY_CONTAINER=rg-read RIGGING_PROXY_REMOVE=rg-gone \
    dotnet test --project "$root/tests/Rigging.Tests" -c Release --no-build --filter-class Rigging.Tests.Stacks.SocketProxyTests
}

echo "== Read rules only: the agent reads, every write is refused"
docker run -d --name rg-read --label com.docker.compose.project=rgread --label com.docker.compose.service=read \
  "$IMAGE" sleep 600 >/dev/null
start_proxy read.rules
for call in start stop restart; do expect '403|405' POST "/containers/rg-read/$call"; done
expect '403|405' DELETE /containers/rg-read
expect '403|405' POST /containers/create '{}'
never rg-read "read rules" '403|405'
# Stats are let through by full id only, never by name.
expect 403 GET "/containers/rg-read/stats?stream=false"
expect 200 GET "/containers/$(docker inspect -f '{{.Id}}' rg-read)/stats?stream=false"
# Disk use: the one /system call let through.
expect 200 GET "/system/df?type=image&type=volume&type=build-cache"
expect 403 GET /system/events

echo "== Start, stop, restart and remove"
# A project of one, for the agent to remove: its container and the network Compose would have made for it.
docker network create --label com.docker.compose.project=rggone rg-gone-net >/dev/null
docker run -d --name rg-gone --network rg-gone-net --label com.docker.compose.project=rggone \
  --label com.docker.compose.service=gone "$IMAGE" sleep 600 >/dev/null
start_proxy read.rules stage2.rules
RIGGING_PROXY_STAGE=2 agent_tests || fail "The agent's tests failed through the stage 2 rules"
nothing_blocked "stage 2"
docker logs rg-proxy > "$log" 2>&1
expect 403 POST /containers/create '{}'
expect 403 POST "/images/create?fromImage=alpine&tag=latest"
expect 403 POST /networks/create '{"Name":"rg-none"}'
expect 403 POST /volumes/create '{"Name":"rg-none"}'
expect 403 POST "/containers/rg-read/rename?name=rg-other"
expect 403 POST /networks/bridge/connect '{}'
never rg-read "stage 2 rules"

echo "== Apply: pull by digest, Compose create and recreate, then start, stop, restart and remove"
start_proxy read.rules stage2.rules apply.rules
docker rm -f rg-read >/dev/null
docker image rm "$test_image" "$IMAGE" >/dev/null 2>&1 || true
DOCKER_HOST="unix://$sock" docker pull -q "$IMAGE" || fail "Pull by digest failed"
compose() {
  DOCKER_HOST="unix://$sock" docker compose --project-directory "$apps/rgapply" -f "$apps/rgapply/compose.yaml" "$@"
}
create() { compose up --no-start --no-deps --pull never --no-build web db; }
ids() { docker ps -aq --filter label=com.docker.compose.project=rgapply; }
create || fail "Compose couldn't create the project"
for id in $(ids); do expect 204 POST "/containers/$id/start"; done
REV=2 create || fail "Compose couldn't recreate the project"
for id in $(ids); do expect '204|304' POST "/containers/$id/start"; done
for id in $(ids); do expect 204 POST "/containers/$id/restart?t=1"; done
for id in $(ids); do expect 204 POST "/containers/$id/stop?t=1"; done
for id in $(ids); do expect 204 DELETE "/containers/$id"; done
for net in rgapply_front rgapply_back; do expect 204 DELETE "/networks/$net"; done
docker volume inspect rgapply_data >/dev/null || fail "Removing took the volume with it"
nothing_blocked "apply"
docker logs rg-proxy >> "$log" 2>&1

echo "== Binds outside the allowed folder"
create_body() { printf '{"Image":"%s","HostConfig":%s}' "$IMAGE" "$1"; }
local_bind='{"Type":"volume","Target":"/x","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/etc"}}}}'
expect 403 POST /containers/create "$(create_body '{"Binds":["/etc:/x"]}')"
expect 403 POST /containers/create "$(create_body "{\"Binds\":[\"$apps/../..:/x\"]}")"
expect 403 POST /containers/create "$(create_body '{"Binds":["/var/run/docker.sock:/var/run/docker.sock"]}')"
expect 403 POST /containers/create "$(create_body '{"Mounts":[{"Type":"bind","Source":"/etc","Target":"/x"}]}')"
expect 403 POST /containers/create "$(create_body "{\"Mounts\":[$local_bind]}")"
expect 403 POST /volumes/create '{"Name":"rg-none","DriverOpts":{"type":"none","o":"bind","device":"/etc"}}'
never "$(docker run -d --name rg-read "$IMAGE" sleep 600)" "apply rules"

echo "== Every write rule is one something needed"
grep '"allowed request"' "$log" | jq -r '"\(.method) \(.URL | if type == "object" then .Path else . end)"' | sort -u > "$work/calls"
while IFS= read -r line; do
  [[ $line == -allow* ]] || continue
  method=${line#-allow}
  method=${method%%=*}
  pattern=${line#*=}
  grep -qP "^$method $pattern\$" "$work/calls" || fail "Nothing used this rule: $line"
done < <(cat "$here/stage2.rules" "$here/apply.rules")

calls=$(sed -E 's#/v[0-9.]+/#/#; s#[0-9a-f]{12,}#{id}#g' "$work/calls" | sort -u)
printf 'Calls let through:\n%s\n' "$calls"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf '### Docker calls through the socket proxy\n\n```\n%s\n```\n' "$calls" >> "$GITHUB_STEP_SUMMARY"
fi
exit "$failed"
