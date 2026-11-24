#!/usr/bin/env bash
# Creates a compressed backup, optionally encrypted with age, and a checksum.
#
#   BACKUP_DIR=./backups ./scripts/backup.sh
#   BACKUP_AGE_RECIPIENT=age1... ./scripts/backup.sh
#
# The dump leaves PostgreSQL as the owner role; the application role cannot
# read system catalogs or run pg_dump.
set -euo pipefail

directory="${BACKUP_DIR:-./backups}"
mkdir -p "$directory"
chmod 700 "$directory"

umask 077
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
dump="$directory/neoid-$timestamp.dump"

docker compose exec -T db pg_dump -U neoid_owner -Fc neoid >"$dump.tmp"
mv "$dump.tmp" "$dump"
sha256sum "$dump" >"$dump.sha256"

artifact="$dump"
if [[ -n "${BACKUP_AGE_RECIPIENT:-}" ]]; then
    if ! command -v age >/dev/null 2>&1; then
        echo "BACKUP_AGE_RECIPIENT is set but age is not installed" >&2
        exit 2
    fi
    age -r "$BACKUP_AGE_RECIPIENT" -o "$dump.age" "$dump"
    rm -f "$dump"
    artifact="$dump.age"
elif [[ "${ALLOW_UNENCRYPTED:-0}" != "1" ]]; then
    echo "refusing to keep an unencrypted backup; set BACKUP_AGE_RECIPIENT" >&2
    echo "or ALLOW_UNENCRYPTED=1 for a disposable environment" >&2
    rm -f "$dump" "$dump.sha256"
    exit 2
fi

echo "backup ready: $artifact"
echo "copy it off-host and verify it with scripts/restore-verify.sh"
