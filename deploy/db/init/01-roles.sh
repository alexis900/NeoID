#!/bin/sh
# Runs only on an empty data directory.
#
# Creates two least-privilege roles:
#   - neoid_owner owns the database and schema and runs migrations (DDL).
#   - neoid_app runs the server with DML only.
# The bootstrap role from POSTGRES_USER is never used by the application.
set -eu

psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    -v dbname="$POSTGRES_DB" \
    -v owner_password="$(cat /run/secrets/owner_password)" \
    -v app_password="$(cat /run/secrets/app_password)" <<'SQL'
CREATE ROLE neoid_owner
    LOGIN PASSWORD :'owner_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;

CREATE ROLE neoid_app
    LOGIN PASSWORD :'app_password'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;

ALTER DATABASE :"dbname" OWNER TO neoid_owner;
ALTER SCHEMA public OWNER TO neoid_owner;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE :"dbname" TO neoid_app;
GRANT USAGE ON SCHEMA public TO neoid_app;

ALTER DEFAULT PRIVILEGES FOR ROLE neoid_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO neoid_app;
ALTER DEFAULT PRIVILEGES FOR ROLE neoid_owner IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO neoid_app;
SQL

echo "database roles created"
