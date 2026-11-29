-- Audit events are append-only and their hash covers actor/org ids.
-- `ON DELETE SET NULL` mutated historical rows when an identity or
-- organization was deleted and broke the chain verification. Keep the ids as
-- historical references instead of enforcing a mutable foreign key.

ALTER TABLE audit_events
    DROP CONSTRAINT IF EXISTS audit_events_actor_identity_id_fkey,
    DROP CONSTRAINT IF EXISTS audit_events_organization_id_fkey;
