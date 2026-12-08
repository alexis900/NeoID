#!/usr/bin/env bash
# Generates the file-based secrets required by compose.yaml.
# Idempotent: existing secrets are never overwritten.
set -euo pipefail

directory="${1:-deploy/secrets}"
mkdir -p "$directory"
chmod 700 "$directory"

umask 077

random_hex() {
  od -An -tx1 -N "$1" /dev/urandom | tr -d ' \n'
}

random_base64() {
  head -c "$1" /dev/urandom | base64 | tr -d '\n='
}

create() {
  local name="$1" value="$2"
  if [[ ! -s "$directory/$name" ]]; then
    printf '%s' "$value" >"$directory/$name"
    echo "created $directory/$name"
  fi
}

create bootstrap_password "$(random_hex 32)"
create owner_password "$(random_hex 32)"
create app_password "$(random_hex 32)"
create master_key "$(random_base64 32)"
create mail_gateway_token "$(random_hex 32)"

create database_url \
  "postgres://neoid_app:$(cat "$directory/app_password")@db:5432/neoid?sslmode=verify-full&sslrootcert=/certs/ca.crt"

create migration_database_url \
  "postgres://neoid_owner:$(cat "$directory/owner_password")@db:5432/neoid?sslmode=verify-full&sslrootcert=/certs/ca.crt"

# Compose bind-mounts these files, so the container users must be able to read
# them. The directory itself stays 0700, which protects them on the host.
chmod 644 "$directory"/*

echo "secrets ready in $directory"
