#!/usr/bin/env bash
set -euo pipefail
cd /app

HOST="${HUSH_HOST:-hushsql}"
PORT="${HUSH_PORT:-3306}"
USER_="${HUSH_USER:-app}"
PASS="${HUSH_PASSWORD:-app-test-password}"
DB=hushlaravel

[ -f .env ] || cp .env.example .env
setenv() {
  if grep -q "^#\? *$1=" .env; then
    sed -i "s|^#\? *$1=.*|$1=$2|" .env
  else
    echo "$1=$2" >> .env
  fi
}
setenv DB_CONNECTION mysql
setenv DB_HOST "$HOST"
setenv DB_PORT "$PORT"
setenv DB_DATABASE "$DB"
setenv DB_USERNAME "$USER_"
setenv DB_PASSWORD "$PASS"
# Laravel's config/database.php passes this to PDO, which then verifies the server certificate.
CA="${HUSH_TLS_CA:-}"
if [ -n "$CA" ]; then
  setenv MYSQL_ATTR_SSL_CA "$CA"
  grep -q "MYSQL_ATTR_SSL_CA" config/database.php || { echo "FAIL laravel_tls_config: config/database.php has no MYSQL_ATTR_SSL_CA option"; exit 1; }
fi
php artisan key:generate --force >/dev/null

sed -i -E 's#<env name="DB_CONNECTION" value="[^"]*"/>#<env name="DB_CONNECTION" value="mysql"/>#; s#<env name="DB_DATABASE" value="[^"]*"/>#<env name="DB_DATABASE" value="'"$DB"'"/>#' phpunit.xml
grep -q 'name="DB_CONNECTION" value="mysql"' phpunit.xml && grep -q "name=\"DB_DATABASE\" value=\"$DB\"" phpunit.xml \
  || { echo "FAIL laravel_phpunit_config: could not point phpunit.xml at MySQL"; exit 1; }

php artisan migrate:fresh --force >/tmp/migrate.log 2>&1 || { cat /tmp/migrate.log; echo "FAIL laravel_migrate"; exit 1; }
echo "PASS laravel_migrate"

php artisan test >/tmp/test.log 2>&1 || { tail -40 /tmp/test.log; echo "FAIL laravel_tests"; exit 1; }
echo "PASS laravel_tests"

php -r '
$opt = [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION];
if ($argv[6] !== "") { $opt += [PDO::MYSQL_ATTR_SSL_CA => $argv[6], PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT => true]; }
$pdo = new PDO("mysql:host=$argv[1];port=$argv[2];dbname=$argv[3]", $argv[4], $argv[5], $opt);
$n = (int) $pdo->query("SELECT COUNT(*) FROM migrations")->fetchColumn();
if ($n < 1) { fwrite(STDERR, "migrations table empty\n"); exit(1); }
$pdo->query("SELECT 1 FROM users LIMIT 1");
' "$HOST" "$PORT" "$DB" "$USER_" "$PASS" "$CA" || { echo "FAIL laravel_assert_schema"; exit 1; }
echo "PASS laravel_assert_schema"

if [ -n "$CA" ]; then
  # Negative controls: the application as configured really verifies the certificate.
  setenv MYSQL_ATTR_SSL_CA "${HUSH_TLS_WRONG_CA:-/run/secrets/wrong-ca.pem}"
  php artisan config:clear >/dev/null 2>&1 || true
  if php artisan migrate:status >/tmp/wrong-ca.log 2>&1; then echo "FAIL laravel_tls_wrong_ca: connected with a CA that did not sign the server"; exit 1; fi
  echo "PASS laravel_tls_wrong_ca_refused"
  sed -i "/^MYSQL_ATTR_SSL_CA=/d" .env
  php artisan config:clear >/dev/null 2>&1 || true
  if php artisan migrate:status >/tmp/no-tls.log 2>&1; then echo "FAIL laravel_tls_plaintext: connected without TLS"; exit 1; fi
  echo "PASS laravel_tls_plaintext_refused"
  setenv MYSQL_ATTR_SSL_CA "$CA"
  php artisan migrate:status >/tmp/status.log 2>&1 || { tail -5 /tmp/status.log; echo "FAIL laravel_tls_restore"; exit 1; }
fi
