#!/usr/bin/env bash
# Test key material for deploy/: master keys, audit key, two token key pairs, the
# revocation list, and a test CA with certificates for the server, the compose MySQL and the mail sink.
# Existing files are kept: a keyed audit log only opens with the key that wrote it.
set -euo pipefail
cd "$(dirname "$0")/.."
d=deploy/secrets
mkdir -p "$d"
[ -s "$d/master.key" ] || { umask 077; openssl rand -hex 32 > "$d/master.key"; }
if [ ! -s "$d/auth.key" ] || [ ! -s "$d/auth.pub" ]; then
  (umask 077; openssl genpkey -algorithm ed25519 -out "$d/auth.key")
  openssl pkey -in "$d/auth.key" -pubout -out "$d/auth.pub"
fi
# master-2.key is the second ring key of the rotation gate; audit.key keys the audit chain.
for k in master-2 audit; do
  [ -s "$d/$k.key" ] || (umask 077; openssl rand -hex 32 > "$d/$k.key")
done
# A second issuer key: the server verifies with both, tokens name one by kid.
if [ ! -s "$d/auth-2.key" ] || [ ! -s "$d/auth-2.pub" ]; then
  (umask 077; openssl genpkey -algorithm ed25519 -out "$d/auth-2.key")
  openssl pkey -in "$d/auth-2.key" -pubout -out "$d/auth-2.pub"
fi
chmod 600 "$d/master.key" "$d/master-2.key" "$d/audit.key" "$d/auth.key" "$d/auth.pub" "$d/auth-2.key" "$d/auth-2.pub"
# The directory is mounted, not the file: a file mount would pin the inode and hide a replaced list.
mkdir -p "$d/revocation"
chmod 700 "$d/revocation"
# HUSH_RESET_REVOCATIONS=1 empties the list (gate-0): the directory outlives the volumes.
# A list without its "#end <count>" line is from before that line was required.
if [ -n "${HUSH_RESET_REVOCATIONS:-}" ] || ! grep -q '^#end [0-9][0-9]*$' "$d/revocation/revoked.txt" 2>/dev/null; then
  rm -f "$d/revocation"/*
  # Written beside the list and renamed: the server never reads a partial file.
  (umask 077; printf '# revoked subject tokens: one jti per line, or sub:<id>; last line: #end <number of entries>\n#end 0\n' > "$d/revocation/revoked.txt.new")
  mv "$d/revocation/revoked.txt.new" "$d/revocation/revoked.txt"
fi
# A list that group or others can write is refused.
chmod 600 "$d/revocation/revoked.txt"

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
  rm -f "$d/tls-cert.pem" "$d/mysql-cert.pem" "$d/mailsink-cert.pem"
fi
# HUSH_REISSUE_TLS=1 writes a new server certificate into the same files (for the reload test).
names="hushsql,hushsql-enforce,hushsql-auditfull,hushsql-rotate,hushsql-mailneg,localhost"
# Also re-issued when a certificate from an earlier version lacks a name.
if [ -n "${HUSH_REISSUE_TLS:-}" ] || [ ! -s "$d/tls-cert.pem" ] || [ ! -s "$d/tls-key.pem" ] ||
  ! openssl x509 -in "$d/tls-cert.pem" -noout -checkhost hushsql-mailneg 2>/dev/null | grep -q 'does match'; then
  (umask 077; issue tls "$names")
fi
[ -s "$d/mysql-cert.pem" ] && [ -s "$d/mysql-key.pem" ] || (umask 077; issue mysql "mysql,localhost")
# The mail sink offers STARTTLS with this certificate and takes one login (test password).
[ -s "$d/mailsink-cert.pem" ] && [ -s "$d/mailsink-key.pem" ] || (umask 077; issue mailsink "mailsink,localhost")
[ -s "$d/mailsink-auth" ] || (umask 077; printf 'hushsql:mailsink-test-password\n' > "$d/mailsink-auth")
# A second CA that signed nothing: clients that trust only it must refuse the server.
if [ ! -s "$d/wrong-ca.pem" ]; then
  tmp=$(mktemp -d)
  (umask 077; new_ca "$tmp/key" "$d/wrong-ca.pem" "hushsql wrong test CA")
  rm -rf "$tmp"
fi
cp "$d/ca.pem" "$d/mysql-ca.pem"
chmod 600 "$d/ca.pem" "$d/ca-key.pem" "$d/tls-cert.pem" "$d/tls-key.pem" "$d/wrong-ca.pem"
# The test policies hold test passwords: the server refuses them unless they are private (git keeps no modes).
chmod 600 deploy/hushsql.yaml deploy/hushsql-enforce.yaml deploy/hushsql-auditfull.yaml deploy/hushsql-mailneg.yaml deploy/rotate/*.yaml
# mysqld runs as another user inside its container and must read these three (test key only).
chmod 644 "$d/mysql-ca.pem" "$d/mysql-cert.pem" "$d/mysql-key.pem"
# The sink runs as root inside its container: its files stay private.
chmod 600 "$d/mailsink-cert.pem" "$d/mailsink-key.pem" "$d/mailsink-auth"
