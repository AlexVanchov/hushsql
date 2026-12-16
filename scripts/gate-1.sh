#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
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
