#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
d=deploy/secrets
mkdir -p "$d"
[ -s "$d/master.key" ] || { umask 077; openssl rand -hex 32 > "$d/master.key"; }
if [ ! -s "$d/auth.key" ] || [ ! -s "$d/auth.pub" ]; then
  (umask 077; openssl genpkey -algorithm ed25519 -out "$d/auth.key")
  openssl pkey -in "$d/auth.key" -pubout -out "$d/auth.pub"
fi
chmod 600 "$d/master.key" "$d/auth.key"
chmod 644 "$d/auth.pub"
