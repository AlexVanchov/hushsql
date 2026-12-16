#!/usr/bin/env bash
# Gate 3: presence tokens, budgets, shapes, audit. Assumes gate 2 ran (stack up, learn mode).
set -euo pipefail
cd "$(dirname "$0")/.."
C="docker compose -f deploy/docker-compose.yml"
ROOT_PW=hush-test-root
AUDIT=/var/lib/hushsql/audit.jsonl
AUDIT_ENF=/var/lib/hushsql/audit-enforce.jsonl
MARKERS=/tmp/hush-m3-markers.txt

fail() { echo "GATE 3 FAIL ($1)"; exit 1; }

run_m3() { # phase [extra docker args...]
  local phase=$1 out rc=0; shift
  out=$($C --profile test run --rm --no-deps -T "$@" security-m3 "$phase" 2>&1) || rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "$out" | grep -v '^PASS ' | head -40
    fail "security-m3 $phase"
  fi
  echo "security-m3 $phase: $(echo "$out" | grep -c '^PASS ') passed"
}

$C --profile test build -q security-m3 hushsql-enforce >/dev/null || fail "build security-m3"

# Learn mode: the main phase also records its own statements; the learn phase records the endpoint's shape.
run_m3 main
run_m3 learn

# The shape registry is read at start-up, so (re)start the enforce server only now.
$C --profile test up -d --force-recreate --no-deps --wait hushsql-enforce >/dev/null 2>&1 || fail "start hushsql-enforce"
run_m3 enforce -e HUSH_HOST=hushsql-enforce

# --- audit chain ---
for f in "$AUDIT" "$AUDIT_ENF"; do
  $C exec -T hushsql hushsql audit verify "$f" >/dev/null || fail "audit verify $f"
done
echo "audit verify: $AUDIT, $AUDIT_ENF ok"

$C exec -T hushsql sh -c '
  set -e
  f='"$AUDIT"'; t=/tmp/audit-tampered.jsonl
  n=$(wc -l < "$f"); [ "$n" -ge 3 ]
  mid=$((n / 2 + 1))
  cp "$f" "$t"
  sed -i "${mid}s/\"outcome\":\"./\"outcome\":\"X/" "$t"
  ! cmp -s "$f" "$t"
  if hushsql audit verify "$t" >/dev/null 2>&1; then rm -f "$t"; exit 3; fi
  rm -f "$t"' || fail "tampered audit copy still verifies (or could not be built)"
echo "audit verify: edited middle line rejected"

# --- byte search for the M3 plaintexts: audit logs, shape registry, backing store ---
list=$($C --profile test run --rm --no-deps -T security-m3 -markers 2>/dev/null | tr -d '\r' | awk 'NF') || fail "marker list"
[ -n "$list" ] || fail "marker list is empty"
printf '%s\n' "$list" | $C exec -T hushsql sh -c "cat > $MARKERS"
$C exec -T hushsql grep -aq '"table":"customers"' "$AUDIT" || fail "byte search control (audit log has no customers entries)"
rc=0; $C exec -T hushsql grep -aFiq -f "$MARKERS" "$AUDIT" "$AUDIT_ENF" /var/lib/hushsql/shapes.json || rc=$?
$C exec -T hushsql rm -f "$MARKERS"
[ "$rc" -eq 1 ] || fail "marker plaintext in audit logs or shape registry (grep rc=$rc)"
echo "byte search: audit logs and shape registry clean"

printf '%s\n' "$list" | $C exec -T mysql sh -c "cat > $MARKERS"
$C exec -T mysql mysql -uroot -p"$ROOT_PW" -e "FLUSH TABLES" 2>/dev/null
$C exec -T mysql sh -c "mysqldump -uroot -p$ROOT_PW --all-databases --single-transaction > /tmp/hush-m3-dump.sql 2>/dev/null" || fail "mysqldump"
$C exec -T mysql grep -aq 'INSERT INTO `customers`' /tmp/hush-m3-dump.sql || fail "byte search control (dump has no customers rows)"
rc=0; $C exec -T mysql grep -aFiq -f "$MARKERS" /tmp/hush-m3-dump.sql || rc=$?
$C exec -T mysql rm -f "$MARKERS" /tmp/hush-m3-dump.sql
[ "$rc" -eq 1 ] || fail "marker plaintext in mysqldump (grep rc=$rc)"
echo "byte search: mysqldump clean"

echo "GATE 3 PASS"
