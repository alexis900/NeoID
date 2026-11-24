-- Memberships link a global identity to an organization. Invitations allow
-- joining before the identity exists.

CREATE TABLE memberships (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    status text NOT NULL DEFAULT 'invited'
        CHECK (status IN ('invited', 'active', 'suspended', 'removed')),
    joined_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, identity_id),
    UNIQUE (organization_id, id)
);

CREATE INDEX memberships_identity_active
    ON memberships (identity_id)
    WHERE status = 'active';

CREATE TABLE organization_invitations (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    email text NOT NULL,
    email_normalized text NOT NULL,
    token_hash bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    invited_by uuid REFERENCES identities (id) ON DELETE SET NULL,
    accepted_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (token_hash),
    CHECK (email_normalized = lower(email_normalized))
);

-- One live invitation per address and organization. Expired invitations are
-- revoked by the service before a new one is created.
CREATE UNIQUE INDEX organization_invitations_live
    ON organization_invitations (organization_id, email_normalized)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;
