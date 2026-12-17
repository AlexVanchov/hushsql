#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# The server container runs as the invoking user so it can read the mode-600 key files.
export HUSH_UID="${HUSH_UID:-$(id -u)}" HUSH_GID="${HUSH_GID:-$(id -g)}"
export PATH="$HOME/sdk/go/bin:$PATH"
C="docker compose -f deploy/docker-compose.yml"

scripts/gen-keys.sh
go build ./...
go vet ./...
go test ./internal/... ./cmd/...
$C up -d --build --wait
$C exec -T mysql mysql -uroot -phush-test-root -e "CREATE DATABASE IF NOT EXISTS hushlaravel" 2>/dev/null
$C --profile test build -q compat-go compat-php compat-node compat-laravel >/dev/null
for s in compat-go compat-php compat-node compat-laravel; do
  $C --profile test run --rm --no-deps "$s" || { echo "GATE 1 FAIL ($s)"; exit 1; }
done
echo "GATE 1 PASS"
