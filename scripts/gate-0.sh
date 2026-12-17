#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# The server container runs as the invoking user so it can read the mode-600 key files.
export HUSH_UID="${HUSH_UID:-$(id -u)}" HUSH_GID="${HUSH_GID:-$(id -g)}"
C="docker compose -f deploy/docker-compose.yml"
$C --profile test down -v --remove-orphans >/dev/null 2>&1 || true
HUSH_RESET_REVOCATIONS=1 scripts/gen-keys.sh
go build ./...
go vet ./...
$C build
$C up -d --wait
for s in mysql hushsql; do
  id=$($C ps -q "$s")
  [ -n "$id" ] || { echo "$s not running"; exit 1; }
  st=$(docker inspect -f '{{.State.Status}} {{.State.Health.Status}}' "$id")
  [ "$st" = "running healthy" ] || { echo "$s: $st"; exit 1; }
done
echo "GATE 0 PASS"
