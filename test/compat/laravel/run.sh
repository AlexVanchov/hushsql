#!/usr/bin/env bash
set -euo pipefail
cd /app

HOST="${HUSH_HOST:-hushsql}"
PORT="${HUSH_PORT:-3306}"
USER_="${HUSH_USER:-app}"
PASS="${HUSH_PASSWORD:-app-pass}"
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
php artisan key:generate --force >/dev/null

sed -i -E 's#<env name="DB_CONNECTION" value="[^"]*"/>#<env name="DB_CONNECTION" value="mysql"/>#; s#<env name="DB_DATABASE" value="[^"]*"/>#<env name="DB_DATABASE" value="'"$DB"'"/>#' phpunit.xml
grep -q 'name="DB_CONNECTION" value="mysql"' phpunit.xml && grep -q "name=\"DB_DATABASE\" value=\"$DB\"" phpunit.xml \
  || { echo "FAIL laravel_phpunit_config: could not point phpunit.xml at MySQL"; exit 1; }

php artisan migrate:fresh --force >/tmp/migrate.log 2>&1 || { cat /tmp/migrate.log; echo "FAIL laravel_migrate"; exit 1; }
echo "PASS laravel_migrate"

php artisan test >/tmp/test.log 2>&1 || { tail -40 /tmp/test.log; echo "FAIL laravel_tests"; exit 1; }
echo "PASS laravel_tests"

php -r '
$pdo = new PDO("mysql:host=$argv[1];port=$argv[2];dbname=$argv[3]", $argv[4], $argv[5], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$n = (int) $pdo->query("SELECT COUNT(*) FROM migrations")->fetchColumn();
if ($n < 1) { fwrite(STDERR, "migrations table empty\n"); exit(1); }
$pdo->query("SELECT 1 FROM users LIMIT 1");
' "$HOST" "$PORT" "$DB" "$USER_" "$PASS" || { echo "FAIL laravel_assert_schema"; exit 1; }
echo "PASS laravel_assert_schema"
