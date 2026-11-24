-- Security-relevant events. Never stores tokens, passwords or request bodies.

CREATE TABLE audit_events (
    id bigserial PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_identity_id uuid REFERENCES identities (id) ON DELETE SET NULL,
    organization_id uuid REFERENCES organizations (id) ON DELETE SET NULL,
    action text NOT NULL CHECK (length(action) BETWEEN 1 AND 100),
    resource text,
    outcome text NOT NULL CHECK (outcome IN ('allowed', 'denied')),
    request_id text,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX audit_events_organization_time
    ON audit_events (organization_id, occurred_at DESC);

CREATE INDEX audit_events_actor_time
    ON audit_events (actor_identity_id, occurred_at DESC);
