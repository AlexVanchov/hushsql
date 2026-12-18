#!/usr/bin/env bash
# Gate 6: master-key rotation end to end against MySQL, the documented migration of a plaintext table,
# and static checks of deploy/production.
# Assumes gate 5 ran (stack up). Works in its own schema (hushrotate), with its own server instance,
# policy files (deploy/rotate/), shape registry and audit log, so gates 0-5 are not disturbed.
set -euo pipefail
cd "$(dirname "$0")/.."
# The server container runs as the invoking user so it can read the mode-600 key files.
export HUSH_UID="${HUSH_UID:-$(id -u)}" HUSH_GID="${HUSH_GID:-$(id -g)}"
export PATH="$HOME/sdk/go/bin:$PATH"
C="docker compose -f deploy/docker-compose.yml"
CT="$C --profile test"
ROOT_PW=hush-test-root
DB=hushrotate
AUDIT=/var/lib/hushsql/audit-rotate.jsonl
AUDIT_KEY=/etc/hushsql/secrets/audit.key
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT

fail() { echo "GATE 6 FAIL ($1)"; exit 1; }

# Standard output only, here and below: compose writes its progress lines to standard error.
mysql_root() { $C exec -T mysql mysql -uroot -p"$ROOT_PW" -N -B "$@" 2>/dev/null; }
DT="$CT run --rm --no-deps -T datatool"

keep_log() { # the log of the instance that is about to be replaced
  local id
  id=$($CT ps -aq hushsql-rotate)
  [ -z "$id" ] || docker logs "$id" >>"$OUT/server.log" 2>&1 || true
}
start() { # key configuration (file in deploy/rotate), shapes mode
  keep_log
  HUSH_ROTATE_CONFIG=$1 HUSH_ROTATE_SHAPES=$2 $CT up -d --force-recreate --no-deps --wait hushsql-rotate >/dev/null 2>&1 ||
    { docker logs "$($CT ps -aq hushsql-rotate)" 2>&1 | tail -5; fail "start hushsql-rotate ($1, $2)"; }
}
phase() {
  local out rc=0
  out=$($CT run --rm --no-deps -T security-rotate "$1" 2>/dev/null) || rc=$?
  printf '%s\n' "$out" >>"$OUT/driver.log"
  echo "$out" | grep '^INFO ' || true
  if [ "$rc" -ne 0 ] || ! echo "$out" | grep -q "^PASS $1\$"; then
    echo "$out" | tail -5
    fail "security-rotate $1"
  fi
}
# rotate <name> <args...>: output in $OUT/rotate-<name>.out and .err; returns the tool's exit code.
rotate() {
  local name=$1; shift
  $CT run --rm --no-deps -T hushsql-rotate rotate -config /etc/hushsql/rotate/ring.yaml -database "$DB" "$@" \
    >"$OUT/rotate-$name.out" 2>"$OUT/rotate-$name.err"
}
show() { sed 's/^/  /' "$OUT/rotate-$1.out" | tail -"${2:-12}"; grep -v -e '^ Container ' -e '^ Network ' "$OUT/rotate-$1.err" | tail -3 || true; }
has() { grep -qF -- "$2" "$OUT/rotate-$1.out" || { show "$1"; fail "rotate $1: no line '$2'"; }; }
checksum() { mysql_root -e "CHECKSUM TABLE $DB.rot_customers, $DB.rot_members" | awk '{print $2}' | tr '\n' ' '; }

[ "$(mysql_root -e "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='$DB'")" = "1" ] ||
  fail "schema $DB is missing (deploy/mysql-init runs on an empty volume: start from gate 0)"
$CT build -q security-rotate hushsql-rotate >/dev/null || fail "build"
# A rerun without gate 0 starts its own files again; the schema is rebuilt by the seed phase.
$CT rm -sf hushsql-rotate >/dev/null 2>&1 || true
$DT "rm -f /var/lib/hushsql/shapes-rotate.json $AUDIT $AUDIT.head $AUDIT.rotate $AUDIT.rotate.head $AUDIT.rotate.lock" || fail "reset the gate's files"

# --- 1. one key: learn shapes, write rows ---
start single learn
phase seed
echo "step 1: single key; 40 + 3 rows written through the proxy (unique column, string subjects, NULLs), shapes learned"

# --- 2. key ring, key 2 current, enforce mode ---
start ring enforce
phase ring
echo "step 2: ring {1, 2}, current 2, enforce mode: old rows decrypt and are found (= and IN, text and prepared), new rows carry key id 2"

# --- 3. status and dry run ---
start ring learn
rotate status -status || { show status; fail "rotate -status"; }
has status "current key id 2, key ring [1 2]"
has status "$DB.rot_customers.email: key 1: 40, key 2: 1"
has status "$DB.rot_customers.phone: key 1: 32, key 2: 1"
has status "$DB.rot_members.email: key 1: 3, key 2: 1"
has status "key ids still in use besides the current one: [1] (75 values)"
sum1=$(checksum)
rotate dry -dry-run -batch 2 || { show dry; fail "rotate -dry-run"; }
has dry "$DB.rot_customers.email: scanned 40, would rotate 40, superseded 0, failed 0"
has dry "dry run: nothing was written"
[ -n "$sum1" ] && [ "$(checksum)" = "$sum1" ] || fail "rotate -dry-run changed a table"
$DT "[ ! -e $AUDIT.rotate ]" || fail "rotate -status or -dry-run wrote an audit entry"
echo "step 3: rotate -status counts 75 values under key 1; -dry-run would rotate them and changed nothing (table checksums equal)"

# --- 4. rotation with a duplicate, a damaged value and a concurrent proxy write ---
phase damage
mysql_root -e "DELETE FROM $DB.rot_control"
$CT run --rm --no-deps -T security-rotate churn >"$OUT/churn.out" 2>/dev/null &
churn_pid=$!
for _ in $(seq 1 120); do grep -q -e '^READY' -e '^FAIL' "$OUT/churn.out" && break; sleep 0.5; done
grep -q '^READY' "$OUT/churn.out" || { cat "$OUT/churn.out"; fail "the concurrent writer did not start"; }
rc=0; rotate run1 -batch 2 || rc=$?
wait "$churn_pid" || { cat "$OUT/churn.out"; fail "concurrent proxy write"; }
grep -q '^PASS churn$' "$OUT/churn.out" || { cat "$OUT/churn.out"; fail "concurrent proxy write"; }
[ "$rc" -eq 1 ] || { show run1; fail "rotate with two bad rows: exit code $rc, want 1"; }
has run1 "FAILED $DB.rot_customers.email subject=\"7\" reason=duplicate-in-unique-index"
has run1 "FAILED $DB.rot_customers.email subject=\"9\" reason=undecryptable"
[ "$(grep -c '^FAILED ' "$OUT/rotate-run1.out")" = "2" ] || { show run1; fail "rotate: not exactly two FAILED lines"; }
has run1 "rotation incomplete: 2 rows failed and were left untouched"
has run1 "$DB.rot_customers.email: key 1: 2, key 2: 40"
has run1 "$DB.rot_customers.phone: key 2: 33"
has run1 "$DB.rot_members.email: key 2: 4"
superseded=$(grep "^$DB.rot_customers.email: scanned" "$OUT/rotate-run1.out" | tail -1 | sed 's/.*superseded \([0-9]*\),.*/\1/')
phase partial
echo "step 4: rotate -batch 2 exit 1, FAILED subject 7 (duplicate-in-unique-index) and 9 (undecryptable), every other value under key 2;"
echo "        proxy write on a row the tool was rotating kept (tool counted $superseded superseded)"

# --- removing key 1 too early: what is still under it is masked and not found ---
start new-only learn
phase removed
echo "key 1 removed before the rotation finished: its two rows are fully masked, a lookup finds only the row under key 2"

# --- 5. fix the two rows through the proxy, run again ---
start ring learn
phase fix
rotate run2 -batch 2 || { show run2; fail "second rotate run: exit code $?"; }
has run2 "rotation complete"
if grep -q '^FAILED ' "$OUT/rotate-run2.out"; then show run2; fail "second rotate run reports a failed row"; fi
rotate status2 -status || fail "rotate -status after the rotation"
has status2 "every value is under key id 2: other key ids hold no rows in the tables listed"
if grep -q 'key 1:' "$OUT/rotate-status2.out"; then show status2; fail "values are left under key 1"; fi
echo "step 5: duplicate removed and damaged value rewritten through the proxy; rotate exit 0, rotation complete, nothing under key 1"

# --- the rotation code on rows a proxy would not write ---
phase edge

# --- the tool's own audit chain: start and finish entries with counts ---
out=$($CT exec -T hushsql-rotate hushsql audit verify -key "$AUDIT_KEY" "$AUDIT.rotate" 2>&1) || { echo "$out" | tail -2; fail "audit verify of the rotate log"; }
echo "$out" | grep -q '^OK 4 entries' || { echo "$out" | head -2; fail "the rotate log does not hold 4 entries"; }
rc=0
$DT "grep -c '\"role\":\"rotate\"' $AUDIT.rotate | grep -qx 4 &&
  grep -q '\"outcome\":\"rotate:start\"' $AUDIT.rotate &&
  grep -q '\"outcome\":\"rotate:incomplete rotated=7[0-9] superseded=[01] failed=2 remaining=2\"' $AUDIT.rotate &&
  grep -q '\"outcome\":\"rotate:complete rotated=1 superseded=0 failed=0 remaining=0\"' $AUDIT.rotate" || rc=$?
[ "$rc" -eq 0 ] || { $DT "cut -c1-400 $AUDIT.rotate" || true; fail "rotate audit entries"; }
echo "rotate audit: 4 keyed entries (start and outcome with counts for both runs) in $AUDIT.rotate, chain verifies"

# --- 7. the old key leaves the ring ---
start new-only enforce
phase final
keep_log
echo "step 7: ring {2} only, enforce mode: every row decrypts for its subject, lookups find them, the unique index refuses a duplicate again"

# --- 6. no plaintext in the tool's output, the server logs, the audit logs or the shape registry ---
$CT run --rm --no-deps -T security-rotate -markers 2>/dev/null | tr -d '\r' | awk 'NF' >"$OUT/markers.txt"
[ "$(wc -l <"$OUT/markers.txt")" -ge 40 ] || fail "marker list"
grep -q '"msg":"listening"' "$OUT/server.log" || fail "byte search control (no server log collected)"
grep -q 'rotated 2,' "$OUT/rotate-run1.out" || fail "byte search control (no tool output collected)"
# Positive control: the same search finds a marker planted in a copy of the tool's output.
{ cat "$OUT/rotate-run1.out"; sed -n 5p "$OUT/markers.txt"; } >"$OUT/control.txt"
grep -qFi -f "$OUT/markers.txt" "$OUT/control.txt" || fail "byte search control (planted marker not found)"
rm -f "$OUT/control.txt"
rc=0; grep -lFi -f "$OUT/markers.txt" "$OUT"/rotate-*.out "$OUT"/rotate-*.err "$OUT/server.log" "$OUT/churn.out" || rc=$?
[ "$rc" -eq 1 ] || fail "a test plaintext appears in the tool's output or the server log (grep rc=$rc)"
rc=0
$DT "cat > /tmp/markers; grep -q rot_customers $AUDIT || exit 10
  rc=0; grep -aFiq -f /tmp/markers $AUDIT $AUDIT.rotate /var/lib/hushsql/shapes-rotate.json || rc=\$?; exit \$((20 + rc))" <"$OUT/markers.txt" >/dev/null || rc=$?
[ "$rc" -ne 10 ] || fail "byte search control (audit log has no rot_customers entries)"
[ "$rc" -eq 21 ] || fail "a test plaintext appears in the audit logs or the shape registry (search rc=$rc)"
echo "step 6: byte search of rotate output, server logs, audit logs and shape registry for $(wc -l <"$OUT/markers.txt") plaintexts: clean (control found)"

$CT exec -T hushsql-rotate hushsql audit verify -key "$AUDIT_KEY" "$AUDIT" >/dev/null || fail "audit verify $AUDIT"
echo "audit verify: $AUDIT ok across the restarts"
$CT rm -sf hushsql-rotate >/dev/null 2>&1 || true

# --- docs/OPERATIONS.md, "Migrating an existing table": the documented copy, through the main instance ---
out=$($CT run --rm --no-deps -T -e HUSH_HOST=hushsql security-rotate migrate 2>/dev/null) || { echo "$out" | tail -3; fail "migration of a plaintext table"; }
echo "$out" | grep -q '^PASS migrate$' || { echo "$out" | tail -3; fail "migration of a plaintext table"; }
[ "$(mysql_root -e "SELECT COUNT(*) FROM $DB.customers")" = "3" ] || fail "migration: the new table does not hold 3 rows"
[ "$(mysql_root -e "SELECT COUNT(*) FROM $DB.customers WHERE email LIKE '%migrate.test%' OR phone LIKE '%660-01%'")" = "0" ] || fail "migration: plaintext at rest in the new table"
[ "$(mysql_root -e "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='$DB' AND TABLE_NAME='customers_plain'")" = "0" ] || fail "migration: the plaintext table is still there"
mysql_root -e "DROP TABLE $DB.customers"
$C exec -T hushsql hushsql audit verify -key "$AUDIT_KEY" /var/lib/hushsql/audit.jsonl >/dev/null || fail "audit verify after the migration"
echo "migration: plaintext table of 3 rows renamed on MySQL, new table created and filled through the proxy; ciphertext at rest, lookups find the rows, masked without a token, revealed with one"

# --- version stamp ---
ver=$($C run --rm --no-deps -T hushsql version 2>/dev/null) || fail "hushsql version"
case "$ver" in "hushsql "*" (commit "*", go"*) ;; *) fail "hushsql version prints: $ver";; esac
grep -q '"msg":"hushsql starting","version":"' "$OUT/server.log" || fail "the start-up log names no version"
echo "version: $ver"

# --- deploy/production: static validation only, nothing is started from it ---
KIT=deploy/production
PC="docker compose -f $KIT/docker-compose.yml"
mkdir -p "$OUT/kit"
# Secrets as an operator would place them: generated test files, mode 600, owned by the user the check runs as.
for f in master.key audit.key auth.pub tls-cert.pem tls-key.pem; do install -m 600 "deploy/secrets/$f" "$OUT/kit/$f"; done
install -m 600 deploy/secrets/ca.pem "$OUT/kit/backend-ca.pem"
kit_hash=$(printf 'gate6-kit-password\n' | $C run --rm --no-deps -T hushsql passwd 2>/dev/null) || fail "kit: passwd"
case "$kit_hash" in '$argon2id$'*) ;; *) fail "kit: passwd printed no verifier";; esac
kit_env() { # the variables of env.example, filled in
  env HUSHSQL_BACKEND_ADDR=db.internal.test:3306 HUSHSQL_BACKEND_USER=hushproxy HUSHSQL_BACKEND_PASSWORD=gate6-backend-password \
    HUSHSQL_TOKEN_ISSUER=https://auth.internal.test HUSHSQL_TOKEN_AUDIENCE=hushsql HUSHSQL_APP_PASSWORD_HASH="$kit_hash" "$@"
}
kit_env $PC config -q || fail "kit: docker compose config"
if $PC config -q >/dev/null 2>&1; then fail "kit: compose accepts a missing required variable"; fi
# Read the resolved file as JSON: the YAML rendering differs between compose versions.
kit_env $PC config --format json >"$OUT/kit.json" || fail "kit: docker compose config"
KIT_HASH="$kit_hash" python3 - "$OUT/kit.json" <<'PY' || fail "kit: compose file settings"
import json, os, sys
cfg = json.load(open(sys.argv[1]))
assert list(cfg["services"]) == ["hushsql"], "services"
s = cfg["services"]["hushsql"]
bad = []
def want(name, ok):
    if not ok:
        bad.append(name)
want("user", s.get("user") == "65532:65532")
want("read_only", s.get("read_only") is True)
want("cap_drop", s.get("cap_drop") == ["ALL"])
want("no-new-privileges", "no-new-privileges:true" in s.get("security_opt", []))
want("restart", s.get("restart") == "unless-stopped")
want("healthcheck", s.get("healthcheck", {}).get("test", [])[-1:] == ["healthcheck"])
want("memory limit", bool(s.get("mem_limit")))
want("cpu limit", bool(s.get("cpus")))
want("pid limit", bool(s.get("pids_limit")))
want("privileged", not s.get("privileged"))
ports = s.get("ports", [])
want("two published ports", sorted(p["target"] for p in ports) == [3306, 9104])
want("loopback only", all(p.get("host_ip") == "127.0.0.1" for p in ports))
want("key files as secrets", {x["source"] for x in s.get("secrets", [])} >=
     {"master.key", "audit.key", "auth.pub", "tls-cert.pem", "tls-key.pem", "backend-ca.pem"})
# The verifier's "$" signs must reach the container as they are (compose escapes them as "$$").
h = s["environment"]["HUSHSQL_APP_PASSWORD_HASH"]
want("password verifier unchanged", h.replace("$$", "$") == os.environ["KIT_HASH"])
if bad:
    print("deploy/production/docker-compose.yml:", ", ".join(bad))
    sys.exit(1)
PY
# hushsql check on the template, in the server image, with those variables and files.
# The revocation directory of the kit replaces the one the test service mounts at the same path.
mkdir -p "$OUT/kit-revocation"
# A copy with a fixed mode: the template holds no password, so it may be readable, never writable by others.
install -m 644 "$KIT/hushsql.yaml" "$OUT/kit-policy.yaml"
kit_check() {
  $C run --rm --no-deps -T -v "$OUT/kit:/run/secrets:ro" -v "$OUT/kit-revocation:/etc/hushsql/revocation:ro" \
    -v "$OUT/kit-policy.yaml:/etc/hushsql/production.yaml:ro" "$@" \
    hushsql check -config /etc/hushsql/production.yaml 2>&1
}
kit_vars=(-e HUSHSQL_BACKEND_ADDR=db.internal.test:3306 -e HUSHSQL_BACKEND_USER=hushproxy -e HUSHSQL_BACKEND_PASSWORD=gate6-backend-password
  -e HUSHSQL_TOKEN_ISSUER=https://auth.internal.test -e HUSHSQL_TOKEN_AUDIENCE=hushsql)
rc=0; out=$(kit_check "${kit_vars[@]}" -e "HUSHSQL_APP_PASSWORD_HASH=$kit_hash") || rc=$?
[ "$rc" -ne 0 ] && echo "$out" | grep -q 'revoked_file' || { echo "$out" | tail -2; fail "kit: a missing revocation list is not refused"; }
(umask 077; : >"$OUT/kit-revocation/revoked.txt")
rc=0; out=$(kit_check "${kit_vars[@]}" -e "HUSHSQL_APP_PASSWORD_HASH=$kit_hash") || rc=$?
[ "$rc" -ne 0 ] && echo "$out" | grep -q 'revoked_file.*no end line' || { echo "$out" | tail -2; fail "kit: a revocation list without its end line is not refused"; }
# The command from the kit's instructions.
(umask 077; printf '#end 0\n' >"$OUT/kit-revocation/revoked.txt.new") && mv "$OUT/kit-revocation/revoked.txt.new" "$OUT/kit-revocation/revoked.txt"
out=$(kit_check "${kit_vars[@]}" -e "HUSHSQL_APP_PASSWORD_HASH=$kit_hash") || { echo "$out" | tail -3; fail "kit: hushsql check refuses the template"; }
echo "$out" | grep -q '^OK /etc/hushsql/production.yaml' || fail "kit: check prints no OK line"
chmod 660 "$OUT/kit-revocation/revoked.txt"
rc=0; out=$(kit_check "${kit_vars[@]}" -e "HUSHSQL_APP_PASSWORD_HASH=$kit_hash") || rc=$?
[ "$rc" -ne 0 ] && echo "$out" | grep -q 'revoked_file.*writable by group or others' || { echo "$out" | tail -2; fail "kit: a group-writable revocation list is not refused"; }
chmod 600 "$OUT/kit-revocation/revoked.txt"
rc=0; out=$(kit_check "${kit_vars[@]}") || rc=$?
[ "$rc" -ne 0 ] && echo "$out" | grep -q 'environment variable HUSHSQL_APP_PASSWORD_HASH is not set' || { echo "$out" | tail -2; fail "kit: an unset variable is not refused by name"; }
rc=0; out=$(kit_check "${kit_vars[@]}" -e HUSHSQL_APP_PASSWORD_HASH=CHANGE_ME) || rc=$?
[ "$rc" -ne 0 ] && echo "$out" | grep -q 'CHANGE_ME placeholder' || { echo "$out" | tail -2; fail "kit: a CHANGE_ME value is not refused"; }
chmod 664 "$OUT/kit-policy.yaml"
rc=0; out=$(kit_check "${kit_vars[@]}" -e "HUSHSQL_APP_PASSWORD_HASH=$kit_hash") || rc=$?
[ "$rc" -ne 0 ] && echo "$out" | grep -q 'must not be writable by group or others' || { echo "$out" | tail -2; fail "kit: a group-writable policy is not refused"; }
chmod 644 "$OUT/kit-policy.yaml"
chmod 644 "$OUT/kit/audit.key"
rc=0; out=$(kit_check "${kit_vars[@]}" -e "HUSHSQL_APP_PASSWORD_HASH=$kit_hash") || rc=$?
[ "$rc" -ne 0 ] && echo "$out" | grep -q 'must not be accessible by group or others' || { echo "$out" | tail -2; fail "kit: a readable audit key is not refused"; }
if echo "$out" | grep -qF -e gate6-backend-password -e gate6-kit-password; then fail "kit: check output holds a secret"; fi
grep -q "CHANGE_ME" "$KIT/backend-account.sql" && grep -q "REQUIRE SSL" "$KIT/backend-account.sql" || fail "kit: backend-account.sql"
grep -q '^ExecStart=/usr/local/bin/hushsql -config ' "$KIT/hushsql.service" || fail "kit: hushsql.service"
echo "kit: deploy/production compose file valid (non-root, read-only, loopback ports only); hushsql check accepts the template with env and key files,"
echo "     and refuses a missing or unterminated revocation list, an unset variable, a CHANGE_ME value, a group-writable policy and a group-readable key"

echo "GATE 6 PASS"
