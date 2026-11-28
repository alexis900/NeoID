-- The application role may append and read audit events, never rewrite or
-- delete them. The role exists in the Compose deployment; CI and other
-- environments may not have it, so the block is conditional.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'neoid_app') THEN
        EXECUTE 'REVOKE UPDATE, DELETE ON audit_events FROM neoid_app';
        EXECUTE 'GRANT INSERT, SELECT ON audit_events TO neoid_app';
    END IF;
END
$$;
