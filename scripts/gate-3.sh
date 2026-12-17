#!/usr/bin/env bash
# Gate 3: presence tokens, budgets, shapes, audit. Assumes gate 2 ran (stack up, learn mode).
set -euo pipefail
cd "$(dirname "$0")/.."
# The server container runs as the invoking user so it can read the mode-600 key files.
export HUSH_UID="${HUSH_UID:-$(id -u)}" HUSH_GID="${HUSH_GID:-$(id -g)}"
C="docker compose -f deploy/docker-compose.yml"
ROOT_PW=hush-test-root
AUDIT=/var/lib/hushsql/audit.jsonl
AUDIT_ENF=/var/lib/hushsql/audit-enforce.jsonl
AUDIT_KEY=/etc/hushsql/secrets/audit.key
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
# The chain is keyed: verify always gets the key.
averify() { $C exec -T hushsql hushsql audit verify -key "$AUDIT_KEY" "$@"; }
for f in "$AUDIT" "$AUDIT_ENF"; do
  averify "$f" >/dev/null || fail "audit verify $f"
done
echo "audit verify: $AUDIT, $AUDIT_ENF ok"

# The server image has no shell: build the copies on the data volume from the tool container.
COPY=/var/lib/hushsql/audit-copy.jsonl
TAMPERED=/var/lib/hushsql/audit-tampered.jsonl
DT="$C --profile test run --rm --no-deps -T datatool"
$DT '
  set -e
  f='"$AUDIT"'; c='"$COPY"'; t='"$TAMPERED"'
  # Head before log: a copy may be longer than its head, never shorter.
  cp "$f.head" "$c.head"; cp "$f" "$c"
  cp "$c.head" "$t.head"
  n=$(wc -l < "$c"); [ "$n" -ge 3 ]
  mid=$((n / 2 + 1))
  sed "${mid}s/\"outcome\":\"./\"outcome\":\"X/" "$c" > "$t"
  [ "$(sha256sum < "$c")" != "$(sha256sum < "$t")" ]' || fail "could not build the audit copies"
# Control: the same copy without the edit verifies, so the failure below is the edit.
rc_copy=0; averify "$COPY" >/dev/null 2>&1 || rc_copy=$?
rc=0; out=$(averify "$TAMPERED" 2>&1) || rc=$?
$DT "rm -f $COPY $COPY.head $TAMPERED $TAMPERED.head" || fail "remove the audit copies"
[ "$rc_copy" -eq 0 ] || fail "an untampered audit copy does not verify"
[ "$rc" -ne 0 ] || fail "tampered audit copy still verifies"
echo "$out" | grep -q 'hash mismatch (line was modified)' || { echo "$out" | tail -2; fail "tampered audit copy fails for another reason than the edit"; }
echo "audit verify: untampered copy accepted, edited middle line rejected"

# --- byte search for the M3 plaintexts: audit logs, shape registry, backing store ---
list=$($C --profile test run --rm --no-deps -T security-m3 -markers 2>/dev/null | tr -d '\r' | awk 'NF') || fail "marker list"
[ -n "$list" ] || fail "marker list is empty"
# Exit codes of the search: 10 control missing, 20 + grep's code otherwise (21 is clean).
rc=0
printf '%s\n' "$list" | $DT '
  cat > '"$MARKERS"'
  grep -aq "\"table\":\"customers\"" '"$AUDIT"' || exit 10
  rc=0; grep -aFiq -f '"$MARKERS"' '"$AUDIT"' '"$AUDIT_ENF"' /var/lib/hushsql/shapes.json || rc=$?
  exit $((20 + rc))' || rc=$?
[ "$rc" -ne 10 ] || fail "byte search control (audit log has no customers entries)"
[ "$rc" -eq 21 ] || fail "marker plaintext in audit logs or shape registry (search rc=$rc)"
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
