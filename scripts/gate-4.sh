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
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

$C --profile test build -q security-m4 >/dev/null || fail "build security-m4"
$C up -d --no-deps --wait mailsink >/dev/null 2>&1 || fail "start mailsink"
# The sink itself refuses mail before STARTTLS and without the login: the suite below can only pass over TLS.
id=$($C ps -q mailsink)
docker inspect -f '{{join .Args " "}}' "$id" | grep -q -- '--smtp-require-starttls .*--smtp-auth-file' || fail "mailsink does not require STARTTLS and a login"
echo "mailsink: healthy (STARTTLS required, certificate from the test CA, login required)"

rc=0
out=$($C --profile test run --rm --no-deps -T security-m4 2>&1) || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "$out" | grep -v '^PASS ' | head -40
  fail "security-m4"
fi
echo "security-m4: $(echo "$out" | grep -c '^PASS ') passed"

$C exec -T hushsql hushsql audit verify -key "$AUDIT_KEY" "$AUDIT" >/dev/null || fail "audit verify"
echo "audit verify: ok"

# --- mail transport: no downgrade, no unverified relay ---
CT="$C --profile test"
$CT build -q hushsql-mailneg >/dev/null || fail "build hushsql-mailneg"
$CT up -d --no-deps --wait mailsink-plain >/dev/null 2>&1 || fail "start mailsink-plain"
$CT run --rm --no-deps -T security-m4 -markers 2>/dev/null | tr -d '\r' | awk 'NF' >"$TMP/markers.txt"
[ -s "$TMP/markers.txt" ] || fail "marker list is empty"
refused_relay() { # case, relay, CA file in the server container, sink that must stay empty, expected step
  local out rc=0 id
  HUSH_MAILNEG_RELAY=$2 HUSH_MAILNEG_CA=$3 $CT up -d --force-recreate --no-deps --wait hushsql-mailneg >/dev/null 2>&1 ||
    { docker logs "$($CT ps -aq hushsql-mailneg)" 2>&1 | tail -5; fail "start hushsql-mailneg ($1)"; }
  out=$($CT run --rm --no-deps -T -e HUSH_HOST=hushsql-mailneg -e "SINK_URL=$4" \
    -e HUSH_AUDIT_PATH=/var/lib/hushsql/audit-mailneg.jsonl security-m4 -transport "$1" 2>/dev/null) || rc=$?
  if [ "$rc" -ne 0 ] || ! echo "$out" | grep -q "^PASS transport_$1\$"; then echo "$out" | tail -5; fail "mail transport: $1"; fi
  id=$($CT ps -aq hushsql-mailneg)
  docker logs "$id" >"$TMP/mailneg.log" 2>&1
  grep -q "\"msg\":\"mail not sent\",\"step\":\"$5\"" "$TMP/mailneg.log" || { tail -3 "$TMP/mailneg.log"; fail "mail transport: $1: the log names no step $5"; }
  rc=0; grep -qFi -f "$TMP/markers.txt" "$TMP/mailneg.log" || rc=$?
  [ "$rc" -eq 1 ] || fail "mail transport: $1: a test plaintext appears in the server log (grep rc=$rc)"
  $CT exec -T hushsql-mailneg hushsql audit verify -key "$AUDIT_KEY" /var/lib/hushsql/audit-mailneg.jsonl >/dev/null || fail "audit verify (mail transport: $1)"
}
refused_relay no-starttls mailsink-plain:1025 /etc/hushsql/secrets/ca.pem http://mailsink-plain:8025 starttls-not-offered
refused_relay wrong-ca mailsink:1025 /etc/hushsql/secrets/wrong-ca.pem http://mailsink:8025 tls
$CT rm -sf hushsql-mailneg mailsink-plain >/dev/null 2>&1 || true
echo "mail transport: relay without STARTTLS and relay with a certificate from another CA: SEND_MAIL failed, nothing reached either sink, audit outcome failed, log clean"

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
