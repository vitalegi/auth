#!/usr/bin/env bash
# Starts the container through docker-compose.yml (so with the production hardening)
# and checks that it is healthy, behaves as expected and respects the constraints.
# Usage: scripts/smoke-test.sh [image]   (default: auth:latest, must already be built)
set -euo pipefail
cd "$(dirname "$0")/.."

export AUTH_IMAGE="${1:-auth:latest}"
PROJECT=auth-smoke
compose() { docker compose -p "$PROJECT" -f docker-compose.yml "$@"; }
fail() { echo "FAIL: $*" >&2; compose logs --no-color auth >&2 || true; exit 1; }
cleanup() { compose down -v --remove-orphans >/dev/null 2>&1 || true; }
CONFIG_DIR=$(mktemp -d)
trap 'cleanup; rm -rf "$CONFIG_DIR"' EXIT

# The configuration is mounted as in production (README, "Deploy"): owned by someone else, readable only through
# the container's group (gid 10001, mode 640)
cp config/config.example.json "$CONFIG_DIR/config.json"
docker run --rm --user 0 --entrypoint sh -v "$CONFIG_DIR:/w" "$AUTH_IMAGE" \
  -c 'chown 0:10001 /w/config.json && chmod 640 /w/config.json'
export AUTH_CONFIG_FILE="$CONFIG_DIR/config.json"

compose up -d --no-build auth
CID=$(compose ps -q auth)

echo "waiting for healthy..."
for _ in $(seq 1 60); do
  STATUS=$(docker inspect -f '{{.State.Health.Status}}' "$CID")
  [ "$STATUS" = healthy ] && break
  [ "$STATUS" = unhealthy ] && fail "container is unhealthy"
  sleep 1
done
[ "$STATUS" = healthy ] || fail "container not healthy after 60s (status: $STATUS)"

# wget inside the container: the service is not published on the host
http() { docker exec "$CID" wget -q -S -O - --header "Host: $1" "http://127.0.0.1:8080$2" 2>&1 || true; }

echo "checking endpoints..."
http pathfinder.example.com /api/auth/config | grep -q '"client_id":"pathfinder-client-id"' || fail "/config"
http unknown.example.com /api/auth/config | grep -q '404' || fail "unknown host must be 404"
LOGOUT=$(http pathfinder.example.com /api/auth/logout)
echo "$LOGOUT" | grep -q '302' || fail "logout must redirect"
echo "$LOGOUT" | grep -qi 'Location: https://login.example.com/logout?client_id=pathfinder-client-id' || fail "logout location"

echo "checking hardening..."
[ "$(docker exec "$CID" id -u):$(docker exec "$CID" id -g)" = 10001:10001 ] || fail "must run as uid/gid 10001"
docker exec "$CID" sh -c 'touch /app/x' 2>/dev/null && fail "root filesystem must be read-only"
docker exec "$CID" sh -c 'touch /tmp/x' || fail "/tmp must be writable"
[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$CID")" = true ] || fail "read_only"
docker inspect -f '{{.HostConfig.CapDrop}}' "$CID" | grep -q ALL || fail "cap_drop ALL"
docker inspect -f '{{.HostConfig.SecurityOpt}}' "$CID" | grep -q 'no-new-privileges' || fail "no-new-privileges"
[ "$(docker inspect -f '{{.HostConfig.Memory}}' "$CID")" -gt 0 ] || fail "mem_limit"
[ "$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$CID")" = unless-stopped ] || fail "restart policy"

MEM=$(docker stats --no-stream --format '{{.MemUsage}}' "$CID")
echo "memory usage: $MEM"
echo "checking that a bad configuration stops the process..."
cleanup
AUTH_CONFIG_FILE="$PWD/README.md" compose up -d --no-build auth
CID=$(compose ps -aq auth)
for _ in $(seq 1 30); do
  [ "$(docker inspect -f '{{.RestartCount}}' "$CID")" -gt 0 ] && break
  sleep 1
done
[ "$(docker inspect -f '{{.RestartCount}}' "$CID")" -gt 0 ] || fail "startup failure must exit the process so that docker restarts it"

echo "OK"
