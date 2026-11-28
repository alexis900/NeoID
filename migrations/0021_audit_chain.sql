-- Hash chain for audit_events. Legacy rows are backfilled by `neoid-server
-- migrate` with the owner role; the application role remains append-only.

ALTER TABLE audit_events
    ADD COLUMN prev_hash bytea,
    ADD COLUMN hash bytea;

CREATE FUNCTION audit_events_require_hash() RETURNS trigger AS $$
BEGIN
    IF NEW.hash IS NULL THEN
        RAISE EXCEPTION 'audit_events.hash is required';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_events_require_hash
    BEFORE INSERT ON audit_events
    FOR EACH ROW
    EXECUTE FUNCTION audit_events_require_hash();
