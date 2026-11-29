#!/usr/bin/env bash
# Restores a dump into a scratch database and checks basic counts.
# With NEOID_RESTORE_VERIFY=1 it also decrypts every encrypted row with the
# current master key; a backup from another key generation fails the drill.
# It never touches the live database.
#
#   NEOID_RESTORE_ALLOW=1 NEOID_RESTORE_VERIFY=1 \
#     ./scripts/restore-verify.sh backups/neoid-....dump
set -euo pipefail

if [[ "${NEOID_RESTORE_ALLOW:-0}" != "1" ]]; then
    echo "set NEOID_RESTORE_ALLOW=1 to run a restore drill" >&2
    exit 2
fi

dump="${1:-}"
if [[ -z "$dump" || ! -s "$dump" ]]; then
    echo "usage: NEOID_RESTORE_ALLOW=1 $0 <dump|dump.age>" >&2
    exit 2
fi
if [[ ! -s "$dump.sha256" ]]; then
    echo "missing checksum: $dump.sha256" >&2
    exit 2
fi
expected="$(awk '{print $1}' "$dump.sha256")"
actual="$(sha256sum "$dump" | awk '{print $1}')"
if [[ "$expected" != "$actual" ]]; then
    echo "checksum mismatch for $dump" >&2
    exit 2
fi

plain="$dump"
cleanup() {
    rm -f "${plain_tmp:-}"
    rm -f "${url_file:-}"
}
trap cleanup EXIT
if [[ "$dump" == *.age ]]; then
    if ! command -v age >/dev/null 2>&1; then
        echo "age is required to restore an encrypted backup" >&2
        exit 2
    fi
    identity="${BACKUP_AGE_IDENTITY:-$HOME/.config/age/keys.txt}"
    if [[ ! -s "$identity" ]]; then
        echo "missing age identity: set BACKUP_AGE_IDENTITY" >&2
        exit 2
    fi
    plain_tmp="$(mktemp)"
    age -d -i "$identity" -o "$plain_tmp" "$dump"
    plain="$plain_tmp"
fi

scratch="neoid_restore_check"

echo "recreating $scratch"
docker compose exec -T db psql -U neoid_bootstrap -d postgres \
    -c "DROP DATABASE IF EXISTS $scratch WITH (FORCE)" >/dev/null
docker compose exec -T db createdb -U neoid_bootstrap "$scratch"

echo "restoring $dump"
docker compose exec -T db pg_restore -U neoid_bootstrap -d "$scratch" --no-owner <"$plain"

echo "row counts"
docker compose exec -T db psql -U neoid_bootstrap -d "$scratch" -c \
    "SELECT 'identities' AS table, count(*) FROM identities
     UNION ALL SELECT 'organizations', count(*) FROM organizations
     UNION ALL SELECT 'identity_emails', count(*) FROM identity_emails"

if [[ "${NEOID_RESTORE_VERIFY:-0}" == "1" ]]; then
    echo "verifying encrypted rows with the current master key"
    url_file="$(mktemp)"
    chmod 600 "$url_file"
    printf 'postgres://neoid_app:%s@db:5432/%s?sslmode=verify-full&sslrootcert=/certs/ca.crt' \
        "$(cat deploy/secrets/app_password)" "$scratch" >"$url_file"
    docker compose run --rm -T \
        -v "$url_file:/run/neoid-db-url:ro" \
        -e NEOID_DATABASE_URL_FILE=/run/neoid-db-url \
        migrate keys verify
fi

echo "dropping $scratch"
docker compose exec -T db psql -U neoid_bootstrap -d postgres \
    -c "DROP DATABASE $scratch WITH (FORCE)" >/dev/null

echo "restore drill finished"
