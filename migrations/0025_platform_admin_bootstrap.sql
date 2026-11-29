-- One-shot marker for the environment-configured administrator seed.
--
-- `NEOID_ADMIN_IDENTITIES` is a bootstrap input, not a permanent source of
-- authority. Once this row exists, emptying `platform_admins` does not
-- resurrect environment administrators on the next restart. An operator who
-- explicitly wants to re-seed must delete this row and restart.

CREATE TABLE platform_admin_bootstrap (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    seeded_at timestamptz NOT NULL DEFAULT now()
);
