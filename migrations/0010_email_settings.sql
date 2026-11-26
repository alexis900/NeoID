-- Editable outbound email configuration. The password is encrypted at rest.

CREATE TABLE email_settings (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    mode text NOT NULL CHECK (mode IN ('smtp', 'file', 'discard')),
    host text NOT NULL DEFAULT '',
    port integer NOT NULL DEFAULT 587 CHECK (port BETWEEN 1 AND 65535),
    username text NOT NULL DEFAULT '',
    password_ciphertext bytea,
    password_nonce bytea,
    from_address text NOT NULL DEFAULT '',
    tls boolean NOT NULL DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by uuid REFERENCES identities (id) ON DELETE SET NULL
);
