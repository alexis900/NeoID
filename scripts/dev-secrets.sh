#!/usr/bin/env bash
# Generates the file-based secrets required by compose.yaml.
# Idempotent: existing secrets are never overwritten.
set -euo pipefail

directory="${1:-deploy/secrets}"
mkdir -p "$directory"
chmod 700 "$directory"

umask 077

random_bytes() {
  head -c "$1" /dev/urandom | base64 | tr -d '\n='
}

if [[ ! -s "$directory/db_password" ]]; then
  random_bytes 32 >"$directory/db_password"
  echo "created $directory/db_password"
fi

if [[ ! -s "$directory/database_url" ]]; then
  printf 'postgres://neoid:%s@db:5432/neoid' "$(cat "$directory/db_password")" \
    >"$directory/database_url"
  echo "created $directory/database_url"
fi

if [[ ! -s "$directory/master_key" ]]; then
  # 32 random bytes, base64-encoded: well above the 32-byte production minimum.
  random_bytes 32 >"$directory/master_key"
  echo "created $directory/master_key"
fi

chmod 600 "$directory"/*

echo "secrets ready in $directory"
