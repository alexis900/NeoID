-- Outbound email can authenticate with a password or with OAuth2 (XOAUTH2).
-- The refresh token is encrypted at rest like the SMTP password.

ALTER TABLE email_settings
    ADD COLUMN auth text NOT NULL DEFAULT 'password' CHECK (auth IN ('password', 'oauth2')),
    ADD COLUMN oauth2_refresh_ciphertext bytea,
    ADD COLUMN oauth2_refresh_nonce bytea,
    ADD COLUMN oauth2_connected_at timestamptz;
