#!/usr/bin/env bash
# Gate 4: SEND_MAIL with role check. Assumes gate 3 ran (stack up, learn mode); talks only to `hushsql`.
set -euo pipefail
cd "$(dirname "$0")/.."
# The server container runs as the invoking user so it can read the mode-600 key files.
export HUSH_UID="${HUSH_UID:-$(id -u)}" HUSH_GID="${HUSH_GID:-$(id -g)}"
C="docker compose -f deploy/docker-compose.yml"
ROOT_PW=hush-test-root
AUDIT=/var/lib/hushsql/audit.jsonl
AUDIT_KEY=/etc/hushsql/secrets/audit.key
MARKERS=/tmp/hush-m4-markers.txt

fail() { echo "GATE 4 FAIL ($1)"; exit 1; }

$C --profile test build -q security-m4 >/dev/null || fail "build security-m4"
$C up -d --no-deps --wait mailsink >/dev/null 2>&1 || fail "start mailsink"
echo "mailsink: healthy"

rc=0
out=$($C --profile test run --rm --no-deps -T security-m4 2>&1) || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "$out" | grep -v '^PASS ' | head -40
  fail "security-m4"
fi
echo "security-m4: $(echo "$out" | grep -c '^PASS ') passed"

$C exec -T hushsql hushsql audit verify -key "$AUDIT_KEY" "$AUDIT" >/dev/null || fail "audit verify"
echo "audit verify: ok"

list=$($C --profile test run --rm --no-deps -T security-m4 -markers 2>/dev/null | tr -d '\r' | awk 'NF') || fail "marker list"
[ -n "$list" ] || fail "marker list is empty"
printf '%s\n' "$list" | $C exec -T mysql sh -c "cat > $MARKERS"
$C exec -T mysql mysql -uroot -p"$ROOT_PW" -e "FLUSH TABLES" 2>/dev/null
$C exec -T mysql sh -c "mysqldump -uroot -p$ROOT_PW --all-databases --single-transaction > /tmp/hush-m4-dump.sql 2>/dev/null" || fail "mysqldump"
$C exec -T mysql grep -aq 'INSERT INTO `customers`' /tmp/hush-m4-dump.sql || fail "byte search control (dump has no customers rows)"
rc=0; $C exec -T mysql grep -aFiq -f "$MARKERS" /tmp/hush-m4-dump.sql || rc=$?
$C exec -T mysql rm -f "$MARKERS" /tmp/hush-m4-dump.sql
[ "$rc" -eq 1 ] || fail "marker plaintext in mysqldump (grep rc=$rc)"
echo "byte search: mysqldump clean"

# --- final review (SPEC §10): bypass probes, typing, write paths, actions, enforce mode, resources ---
$C --profile test build -q security-review >/dev/null || fail "build security-review"
run_review() { # phase [extra docker args...]
  local phase=$1 out rc=0; shift
  out=$($C --profile test run --rm --no-deps -T "$@" security-review "$phase" 2>&1) || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "$out" | grep -v '^PASS ' | head -60
    fail "security-review $phase"
  fi
  echo "$out" | grep '^INFO ' || true
  echo "security-review $phase: $(echo "$out" | grep -c '^PASS ') passed"
}
run_review main
run_review learn
# The shape registry is read at start-up: restart the enforce server to load the learned shapes.
$C --profile test up -d --force-recreate --no-deps --wait hushsql-enforce >/dev/null 2>&1 || fail "start hushsql-enforce"
run_review enforce -e HUSH_HOST=hushsql-enforce
for f in "$AUDIT" /var/lib/hushsql/audit-enforce.jsonl; do
  $C exec -T hushsql hushsql audit verify -key "$AUDIT_KEY" "$f" >/dev/null || fail "audit verify $f after review"
done
echo "audit verify after review: ok"

echo "GATE 4 PASS"
