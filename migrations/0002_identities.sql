-- Global identities. An identity never belongs to an organization; membership
-- lives in `memberships` (see 0004).

CREATE TABLE identities (
    id uuid PRIMARY KEY,
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'suspended', 'deactivated')),
    display_name text NOT NULL DEFAULT '',
    locale text NOT NULL DEFAULT 'es',
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    deactivated_at timestamptz,
    CHECK (length(display_name) <= 200),
    CHECK (length(locale) BETWEEN 2 AND 35)
);

CREATE TABLE identity_emails (
    id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    email text NOT NULL,
    email_normalized text NOT NULL,
    verified_at timestamptz,
    is_primary boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (email_normalized),
    CHECK (email_normalized = lower(email_normalized)),
    CHECK (length(email_normalized) BETWEEN 3 AND 254)
);

-- At most one primary email per identity.
CREATE UNIQUE INDEX identity_emails_one_primary
    ON identity_emails (identity_id)
    WHERE is_primary;

CREATE TABLE email_tokens (
    id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    purpose text NOT NULL
        CHECK (purpose IN ('verify_email', 'reset_password')),
    token_hash bytea NOT NULL,
    email text NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (token_hash)
);

CREATE INDEX email_tokens_identity_purpose
    ON email_tokens (identity_id, purpose);
