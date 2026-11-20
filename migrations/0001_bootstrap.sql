-- NeoID bootstrap.
-- Domain tables are added by their modules in later milestones.

CREATE TABLE neoid_metadata (
    key text PRIMARY KEY,
    value text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO neoid_metadata (key, value) VALUES ('schema_owner', 'neoid');
