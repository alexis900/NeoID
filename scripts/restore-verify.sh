#!/usr/bin/env bash
# Restores a dump into a scratch database and checks basic counts.
# It never touches the live database.
#
#   NEOID_RESTORE_ALLOW=1 ./scripts/restore-verify.sh backups/neoid-....dump
set -euo pipefail

if [[ "${NEOID_RESTORE_ALLOW:-0}" != "1" ]]; then
    echo "set NEOID_RESTORE_ALLOW=1 to run a restore drill" >&2
    exit 2
fi

dump="${1:-}"
if [[ -z "$dump" || ! -s "$dump" ]]; then
    echo "usage: NEOID_RESTORE_ALLOW=1 $0 <dump>" >&2
    exit 2
fi

scratch="neoid_restore_check"

echo "recreating $scratch"
docker compose exec -T db psql -U neoid_bootstrap -d postgres \
    -c "DROP DATABASE IF EXISTS $scratch WITH (FORCE)" >/dev/null
docker compose exec -T db createdb -U neoid_bootstrap "$scratch"

echo "restoring $dump"
docker compose exec -T db pg_restore -U neoid_bootstrap -d "$scratch" --no-owner <"$dump"

echo "row counts"
docker compose exec -T db psql -U neoid_bootstrap -d "$scratch" -c \
    "SELECT 'identities' AS table, count(*) FROM identities
     UNION ALL SELECT 'organizations', count(*) FROM organizations
     UNION ALL SELECT 'identity_emails', count(*) FROM identity_emails"

echo "dropping $scratch"
docker compose exec -T db psql -U neoid_bootstrap -d postgres \
    -c "DROP DATABASE $scratch WITH (FORCE)" >/dev/null

echo "restore drill finished"
