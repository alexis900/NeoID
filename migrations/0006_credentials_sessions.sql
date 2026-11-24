-- Password credentials and server-side sessions.

CREATE TABLE password_credentials (
    identity_id uuid PRIMARY KEY REFERENCES identities (id) ON DELETE CASCADE,
    password_hash text NOT NULL,
    params_version smallint NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now(),
    compromised_at timestamptz
);

CREATE TABLE sessions (
    id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    organization_id uuid REFERENCES organizations (id) ON DELETE SET NULL,
    token_hash bytea NOT NULL UNIQUE,
    amr text[] NOT NULL DEFAULT '{pwd}',
    aal smallint NOT NULL DEFAULT 1 CHECK (aal BETWEEN 1 AND 3),
    ip inet,
    user_agent text,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason text,
    CHECK (absolute_expires_at > idle_expires_at)
);

CREATE INDEX sessions_identity_live
    ON sessions (identity_id)
    WHERE revoked_at IS NULL;

CREATE INDEX sessions_expiry
    ON sessions (idle_expires_at, absolute_expires_at);
