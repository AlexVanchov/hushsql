#!/usr/bin/env bash
# Test key material for deploy/: master key, token key pair, and a test CA
# with certificates for the server and for the compose MySQL.
set -euo pipefail
cd "$(dirname "$0")/.."
d=deploy/secrets
mkdir -p "$d"
[ -s "$d/master.key" ] || { umask 077; openssl rand -hex 32 > "$d/master.key"; }
if [ ! -s "$d/auth.key" ] || [ ! -s "$d/auth.pub" ]; then
  (umask 077; openssl genpkey -algorithm ed25519 -out "$d/auth.key")
  openssl pkey -in "$d/auth.key" -pubout -out "$d/auth.pub"
fi
chmod 600 "$d/master.key" "$d/auth.key" "$d/auth.pub"

new_ca() { # key file, certificate file, common name
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -keyout "$1" -out "$2" -subj "/CN=$3" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}
issue() { # name, comma-separated DNS names
  local tmp san
  tmp=$(mktemp -d)
  san=$(echo "$2" | sed 's/[^,]*/DNS:&/g')
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$d/$1-key.pem" -out "$tmp/csr" -subj "/CN=${2%%,*}" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\n' "$san" > "$tmp/ext"
  # A random serial: no ca.srl file next to the keys.
  openssl x509 -req -in "$tmp/csr" -CA "$d/ca.pem" -CAkey "$d/ca-key.pem" -set_serial "0x$(openssl rand -hex 8)" \
    -days 825 -extfile "$tmp/ext" -out "$d/$1-cert.pem" 2>/dev/null
  rm -rf "$tmp"
}
if [ ! -s "$d/ca.pem" ] || [ ! -s "$d/ca-key.pem" ]; then
  (umask 077; new_ca "$d/ca-key.pem" "$d/ca.pem" "hushsql test CA")
  rm -f "$d/tls-cert.pem" "$d/mysql-cert.pem"
fi
# HUSH_REISSUE_TLS=1 writes a new server certificate into the same files (for the reload test).
if [ -n "${HUSH_REISSUE_TLS:-}" ] || [ ! -s "$d/tls-cert.pem" ] || [ ! -s "$d/tls-key.pem" ]; then
  (umask 077; issue tls "hushsql,hushsql-enforce,localhost")
fi
[ -s "$d/mysql-cert.pem" ] && [ -s "$d/mysql-key.pem" ] || (umask 077; issue mysql "mysql,localhost")
# A second CA that signed nothing: clients that trust only it must refuse the server.
if [ ! -s "$d/wrong-ca.pem" ]; then
  tmp=$(mktemp -d)
  (umask 077; new_ca "$tmp/key" "$d/wrong-ca.pem" "hushsql wrong test CA")
  rm -rf "$tmp"
fi
cp "$d/ca.pem" "$d/mysql-ca.pem"
chmod 600 "$d/ca.pem" "$d/ca-key.pem" "$d/tls-cert.pem" "$d/tls-key.pem" "$d/wrong-ca.pem"
# mysqld runs as another user inside its container and must read these three (test key only).
chmod 644 "$d/mysql-ca.pem" "$d/mysql-cert.pem" "$d/mysql-key.pem"
