#!/usr/bin/env bash
# Gate 2: sensitive columns. Assumes gate 1 ran (stack up). Black-box tests + byte search of the backing MySQL.
set -euo pipefail
cd "$(dirname "$0")/.."
# The server container runs as the invoking user so it can read the mode-600 key files.
export HUSH_UID="${HUSH_UID:-$(id -u)}" HUSH_GID="${HUSH_GID:-$(id -g)}"
C="docker compose -f deploy/docker-compose.yml"
ROOT_PW=hush-test-root
MARKERS=/tmp/hush-markers.txt
CANARY=/tmp/hush-canary.txt

fail() { echo "GATE 2 FAIL ($1)"; exit 1; }

mysql_root() { $C exec -T mysql mysql -uroot -p"$ROOT_PW" "$@" 2>/dev/null; }

$C --profile test build -q security-m2 sens-go sens-php sens-node >/dev/null

# Start from a clean backing store: plaintext left by an earlier failed run would linger in the binary log.
mysql_root -e "DROP TABLE IF EXISTS hushtest.customers; RESET BINARY LOGS AND GTIDS" || fail "reset backing store"

run_svc() {
  local svc=$1 out rc=0
  out=$($C --profile test run --rm --no-deps -T "$svc" 2>&1) || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "$out" | grep -v '^PASS ' | head -40
    fail "$svc"
  fi
  echo "$svc: $(echo "$out" | grep -c '^PASS ') passed"
}

run_svc security-m2
run_svc sens-go
run_svc sens-php
run_svc sens-node

# --- byte search over the backing store ---
list=$($C --profile test run --rm --no-deps -T security-m2 -markers 2>/dev/null | tr -d '\r' | awk 'NF') || fail "marker list"
n=$(printf '%s\n' "$list" | awk 'NF' | wc -l)
[ "$n" -gt 0 ] || fail "marker list is empty"

put() { $C exec -T mysql sh -c "cat > $1"; }
printf '%s\n' "$list" | put "$MARKERS"
printf '%s\n' "zq7m-canary-ctl@hushmark-ctl.test" | put "$CANARY"

# search_dump FILE / search_datadir FILE: print matching files/lines count; return 0 if something matched.
search_dump() {
  $C exec -T mysql sh -c "mysqldump -uroot -p$ROOT_PW --all-databases --single-transaction --hex-blob=false > /tmp/hush-dump.sql 2>/tmp/hush-dump.err" || fail "mysqldump"
  local rc=0
  $C exec -T mysql grep -aFq -f "$1" /tmp/hush-dump.sql >/dev/null 2>&1 || rc=$?
  $C exec -T mysql rm -f /tmp/hush-dump.sql /tmp/hush-dump.err
  return $rc
}
search_datadir() {
  local rc=0
  $C exec -T mysql grep -rFaq -f "$1" /var/lib/mysql >/dev/null 2>&1 || rc=$?
  return $rc
}
# expect_found/expect_clean map grep's exit codes: 0 match, 1 none, >=2 error (always a failure).
expect() { # $1=want(found|clean) $2=label $3...=command
  local want=$1 label=$2 rc=0; shift 2
  "$@" || rc=$?
  if [ "$rc" -ge 2 ]; then fail "$label: search error"; fi
  if [ "$want" = found ] && [ "$rc" -ne 0 ]; then fail "$label: control marker not found, the byte search is blind"; fi
  if [ "$want" = clean ] && [ "$rc" -eq 0 ]; then fail "$label: marker plaintext found in the backing store"; fi
}

# Positive control: a plaintext written straight to MySQL must be seen by both searches.
mysql_root -e "CREATE DATABASE IF NOT EXISTS gate2_canary; DROP TABLE IF EXISTS gate2_canary.t; CREATE TABLE gate2_canary.t (v VARCHAR(100)); INSERT INTO gate2_canary.t VALUES ('zq7m-canary-ctl@hushmark-ctl.test')"
mysql_root -e "FLUSH TABLES"
expect found "control (dump)" search_dump "$CANARY"
expect found "control (data dir)" search_datadir "$CANARY"
mysql_root -e "DROP DATABASE gate2_canary"

mysql_root -e "FLUSH TABLES"
expect clean "mysqldump" search_dump "$MARKERS"
echo "byte search: $n patterns, mysqldump clean"
expect clean "data dir" search_datadir "$MARKERS"
echo "byte search: data dir clean (control found in both)"
$C exec -T mysql rm -f "$MARKERS" "$CANARY"

echo "GATE 2 PASS"
