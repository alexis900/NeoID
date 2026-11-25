-- Platform administrators persist independently of environment variables.

CREATE TABLE platform_admins (
    identity_id uuid PRIMARY KEY REFERENCES identities (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by uuid REFERENCES identities (id) ON DELETE SET NULL
);
