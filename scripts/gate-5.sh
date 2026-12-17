#!/usr/bin/env bash
# Gate 5: hardened deployment. Assumes gate 4 ran (stack up, learn mode).
# Least-privilege backend account, administrative deny list, start-up checks, container settings,
# TLS on both sides, password verifiers, resource limits, metrics, certificate reload, graceful shutdown.
set -euo pipefail
cd "$(dirname "$0")/.."
# The server container runs as the invoking user so it can read the mode-600 key files.
export HUSH_UID="${HUSH_UID:-$(id -u)}" HUSH_GID="${HUSH_GID:-$(id -g)}"
C="docker compose -f deploy/docker-compose.yml"
ROOT_PW=hush-test-root
BACKEND_USER=hushproxy
BACKEND_PW=hushproxy-test-backend
FIXTURES="$PWD/test/security/prod/fixtures"

fail() { echo "GATE 5 FAIL ($1)"; exit 1; }

# Git does not keep this mode: the fixture must be readable by others whatever the umask was at checkout.
chmod 644 "$FIXTURES/world-readable.pub"

# --- container settings ---
for s in hushsql hushsql-enforce; do
  id=$($C --profile test ps -q "$s")
  [ -n "$id" ] || fail "$s not running"
  got=$(docker inspect -f '{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.CapDrop}}|{{.HostConfig.SecurityOpt}}|{{.State.Health.Status}}' "$id")
  [ "$got" = "$HUSH_UID:$HUSH_GID|true|[ALL]|[no-new-privileges:true]|healthy" ] || fail "$s container settings: $got"
  case "$HUSH_UID" in 0) fail "the server would run as root (HUSH_UID=0)";; esac
  # Neither the SQL port nor the metrics port is published on the host.
  ports=$(docker inspect -f '{{.HostConfig.PortBindings}}' "$id")
  [ "$ports" = "map[]" ] || fail "$s publishes host ports: $ports"
done
$C exec -T hushsql hushsql healthcheck || fail "healthcheck subcommand"
if $C exec -T hushsql hushsql healthcheck -addr 127.0.0.1:1 >/dev/null 2>&1; then fail "healthcheck passes on a closed port"; fi
if $C exec -T hushsql sh -c true >/dev/null 2>&1; then fail "the server image has a shell"; fi
echo "container: non-root ($HUSH_UID:$HUSH_GID), read-only root, no capabilities, no shell; healthcheck ok"

# --- start-up validation: hushsql check ---
run_hush() { $C run --rm --no-deps -T -v "$FIXTURES:/fixtures:ro" -v "$PWD/deploy/secrets/wrong-ca.pem:/fixtures-secrets/wrong-ca.pem:ro" hushsql "$@" 2>&1; }
out=$(run_hush check -config /etc/hushsql/hushsql.yaml) || { echo "$out" | head -5; fail "check refuses the deployed policy"; }
echo "$out" | grep -q '^OK ' || fail "check prints no OK line"
expect_refused() { # label, pattern, hushsql args...
  local label=$1 pattern=$2 out rc=0; shift 2
  out=$(run_hush "$@") || rc=$?
  [ "$rc" -ne 0 ] || fail "$label: accepted"
  echo "$out" | grep -q -- "$pattern" || { echo "$out" | head -5; fail "$label: message does not match '$pattern'"; }
  if echo "$out" | grep -qF -e "$ROOT_PW" -e "$BACKEND_PW" -e app-test-password -e short-pass; then fail "$label: output holds a secret"; fi
}
expect_refused "placeholder" "CHANGE_ME placeholder" check -config /fixtures/placeholder.yaml
expect_refused "short password" "shorter than 12 characters" check -config /fixtures/short-password.yaml
expect_refused "loose key file" "must not be accessible by group or others" check -config /fixtures/loose-key-file.yaml
expect_refused "placeholder (serve)" "CHANGE_ME placeholder" -config /fixtures/placeholder.yaml
expect_refused "short password (serve)" "shorter than 12 characters" -config /fixtures/short-password.yaml
expect_refused "loose key file (serve)" "must not be accessible by group or others" -config /fixtures/loose-key-file.yaml
echo "start-up validation: placeholder, short password and loose key file refused by check and serve"

# --- start-up validation: transport and password storage ---
for mode in check serve; do
  pre=(); [ "$mode" = check ] && pre=(check)
  expect_refused "clients without TLS ($mode)" "clients may connect without TLS" "${pre[@]}" -config /fixtures/plaintext-clients.yaml
  expect_refused "TLS not required ($mode)" "clients may connect without TLS" "${pre[@]}" -config /fixtures/tls-not-required.yaml
  expect_refused "backend without TLS ($mode)" "the backend connection is not encrypted" "${pre[@]}" -config /fixtures/plaintext-backend.yaml
  expect_refused "plaintext password ($mode)" "password is stored in plaintext" "${pre[@]}" -config /fixtures/plaintext-password.yaml
  expect_refused "weak password hash ($mode)" "password_hash: argon2id memory" "${pre[@]}" -config /fixtures/weak-hash.yaml
done
echo "start-up validation: plaintext clients, optional TLS, plaintext backend, plaintext password and weak hash refused by check and serve"

# --- start-up fails closed when the backend certificate does not verify ---
expect_refused "backend certificate from another CA" "backend: TLS: the server certificate did not verify" -config /fixtures/backend-wrong-ca.yaml
expect_refused "backend certificate for another name" "backend: TLS: the server certificate did not verify" -config /fixtures/backend-wrong-name.yaml
echo "start-up: backend certificate from another CA or for another name refused"

# --- hushsql passwd: verifier from stdin, the password is not echoed ---
PROBE_PW=gate5-probe-password
out=$(printf '%s\n' "$PROBE_PW" | $C run --rm --no-deps -T hushsql passwd 2>&1) || { echo "$out" | head -3; fail "passwd"; }
case "$out" in '$argon2id$v=19$m='*) ;; *) fail "passwd prints no argon2id verifier";; esac
if echo "$out" | grep -qF "$PROBE_PW"; then fail "passwd echoes the password"; fi
rc=0; out=$(printf 'short\n' | $C run --rm --no-deps -T hushsql passwd 2>&1) || rc=$?
[ "$rc" -ne 0 ] || fail "passwd accepts a short password"
if $C run --rm --no-deps -T hushsql passwd "$PROBE_PW" </dev/null >/dev/null 2>&1; then fail "passwd takes the password as an argument"; fi
echo "passwd: argon2id verifier from stdin; short password and argv refused"

# --- start-up refusal of a privileged backend account ---
expect_refused "privileged backend account" "backend: account is too privileged" -config /fixtures/privileged-backend.yaml
echo "start-up: root as backend account refused"

# --- defence in depth: MySQL refuses the backend account directly ---
# The account is REQUIRE SSL: over TCP with TLS it logs in, without TLS MySQL refuses it.
as_backend() { $C exec -T mysql mysql -h 127.0.0.1 --ssl-mode=REQUIRED -u"$BACKEND_USER" -p"$BACKEND_PW" -N -B "$@" 2>&1; }
[ "$(as_backend -e 'SELECT 1' | grep -v Warning)" = "1" ] || fail "direct login as the backend account"
if $C exec -T mysql mysql -h 127.0.0.1 --ssl-mode=DISABLED -u"$BACKEND_USER" -p"$BACKEND_PW" -e 'SELECT 1' >/dev/null 2>&1; then
  fail "MySQL takes the backend account without TLS"
fi
expect_mysql_error() { # code, statement
  local out rc=0
  out=$(as_backend -e "$2") || rc=$?
  [ "$rc" -ne 0 ] || fail "MySQL accepted from the backend account: $2"
  echo "$out" | grep -q "^ERROR $1 " || { echo "$out" | head -3; fail "MySQL error for '$2' is not $1"; }
}
expect_mysql_error 1227 "SET GLOBAL general_log = ON, log_output = 'TABLE'"
expect_mysql_error 1142 "SELECT * FROM mysql.general_log"
expect_mysql_error 1142 "SELECT * FROM mysql.user"
expect_mysql_error 1142 "SELECT * FROM performance_schema.threads"
expect_mysql_error 1044 "USE mysql"
grants=$(as_backend -e 'SHOW GRANTS' | grep -v Warning)
echo "$grants" | grep -q '^GRANT USAGE ON \*\.\* TO `hushproxy`@`%`$' || fail "backend account: USAGE line missing"
if echo "$grants" | grep -v '^GRANT USAGE ON \*\.\* TO ' | grep -q -e ' ON \*\.\* ' -e 'GRANT OPTION' -e '`mysql`' -e '`sys`' -e '`performance_schema`'; then
  fail "backend account holds a global or system privilege"
fi
echo "backend account: $(echo "$grants" | wc -l) grant lines, schema-level only; MySQL refuses SET GLOBAL and mysql.* directly"

# --- black-box suite through the proxy ---
$C --profile test build -q security-prod >/dev/null || fail "build security-prod"
rc=0
out=$($C --profile test run --rm --no-deps -T security-prod 2>&1) || rc=$?
if [ "$rc" -ne 0 ]; then
  echo "$out" | grep -v '^PASS ' | head -60
  fail "security-prod"
fi
echo "$out" | grep '^INFO ' || true
echo "security-prod: $(echo "$out" | grep -c '^PASS ') passed"

run_prod() { $C --profile test run --rm --no-deps -T security-prod "$@" 2>&1; }

# --- logs: structured, failed logins named, no password ---
logs=$(docker logs "$($C ps -q hushsql)" 2>&1)
echo "$logs" | grep -q '"msg":"login failed","user":"prod-nobody","source":"' || fail "no log line for a failed login"
echo "$logs" | grep -q '"msg":"source locked out after failed logins"' || fail "no log line for the lockout"
if echo "$logs" | grep -qF -e prod-wrong-password -e app-test-password -e "$BACKEND_PW" -e limits.test; then fail "the server log holds a password or a protected value"; fi
if echo "$logs" | grep -v '^{"time":"' | grep -q .; then echo "$logs" | grep -v '^{"time":"' | head -3; fail "a log line is not JSON"; fi
echo "logs: JSON, failed logins and lockout recorded with user and source, no password"

# --- certificate reload on SIGHUP ---
fp1=$(run_prod fingerprint) || { echo "$fp1"; fail "read the server certificate"; }
HUSH_REISSUE_TLS=1 scripts/gen-keys.sh
[ "$(run_prod fingerprint)" = "$fp1" ] || fail "the certificate changed without a reload"
$C kill -s HUP hushsql >/dev/null 2>&1 || fail "send SIGHUP"
fp2=$fp1
for _ in 1 2 3 4 5 6 7 8 9 10; do
  fp2=$(run_prod fingerprint) || { echo "$fp2"; fail "read the server certificate after the reload"; }
  [ "$fp2" != "$fp1" ] && break
  sleep 1
done
[ "$fp2" != "$fp1" ] || fail "SIGHUP did not load the new certificate"
echo "tls: SIGHUP loaded the re-issued certificate (verified against the test CA)"

# --- graceful shutdown: a running statement finishes, then the session ends ---
drain_out=$(mktemp)
run_prod drain >"$drain_out" &
drain_pid=$!
for _ in $(seq 1 60); do grep -q '^READY' "$drain_out" && break; sleep 0.5; done
grep -q '^READY' "$drain_out" || { cat "$drain_out"; fail "drain client did not connect"; }
sleep 1
$C stop -t 30 hushsql >/dev/null 2>&1 || fail "stop hushsql"
wait "$drain_pid" || { cat "$drain_out"; rm -f "$drain_out"; $C up -d --no-deps --wait hushsql >/dev/null 2>&1; fail "graceful shutdown"; }
grep -q '^PASS drain' "$drain_out" || { cat "$drain_out"; fail "graceful shutdown"; }
rm -f "$drain_out"
code=$(docker inspect -f '{{.State.ExitCode}}' "$($C ps -aq hushsql)")
[ "$code" = "0" ] || fail "the server exited with $code after SIGTERM"
$C up -d --no-deps --wait hushsql >/dev/null 2>&1 || fail "restart hushsql"
echo "shutdown: SIGTERM let the running statement finish, closed the session, exit code 0"

# The general log was never switched on and holds nothing.
state=$($C exec -T mysql mysql -uroot -p"$ROOT_PW" -N -B -e "SELECT CONCAT(@@global.general_log, '|', @@global.log_output, '|', (SELECT COUNT(*) FROM mysql.general_log))" 2>/dev/null)
[ "$state" = "0|FILE|0" ] || fail "general log state: $state"
echo "general log: off, empty"

for f in /var/lib/hushsql/audit.jsonl /var/lib/hushsql/audit-enforce.jsonl; do
  $C exec -T hushsql hushsql audit verify "$f" >/dev/null || fail "audit verify $f"
done
echo "audit verify: ok"

echo "GATE 5 PASS"
