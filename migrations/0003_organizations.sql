-- Organizations are the tenancy boundary. Their public slug is immutable in
-- M2; policies can be tightened within the ranges checked below.

CREATE TABLE organizations (
    id uuid PRIMARY KEY,
    slug text NOT NULL UNIQUE
        CHECK (slug ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$'),
    name text NOT NULL
        CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    status text NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'archived')),
    mfa_required boolean NOT NULL DEFAULT false,
    session_idle_seconds integer NOT NULL DEFAULT 1800
        CHECK (session_idle_seconds BETWEEN 300 AND 86400),
    session_absolute_seconds integer NOT NULL DEFAULT 43200
        CHECK (session_absolute_seconds BETWEEN 3600 AND 604800),
    password_min_length smallint NOT NULL DEFAULT 12
        CHECK (password_min_length BETWEEN 10 AND 128),
    -- FK added in M5 together with the roles table.
    default_role_id uuid,
    allowed_email_domains text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now(),
    archived_at timestamptz
);

CREATE INDEX organizations_status ON organizations (status);

-- Session policy must be coherent: the absolute limit cannot be shorter than
-- the idle limit.
ALTER TABLE organizations
    ADD CONSTRAINT organizations_session_window
    CHECK (session_absolute_seconds >= session_idle_seconds);
