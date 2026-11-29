-- Ciphertext format versions (independent from the master key generation).
--
-- Version 1 is the legacy derivation/AAD kept for existing rows. Version 2 uses
-- HKDF-SHA-256 and row-bound additional authenticated data. New writes use the
-- current version; `keys reencrypt` upgrades old rows.

ALTER TABLE totp_factors
    ADD COLUMN secret_crypto_version smallint NOT NULL DEFAULT 1
        CHECK (secret_crypto_version >= 1);

ALTER TABLE email_settings
    ADD COLUMN password_crypto_version smallint NOT NULL DEFAULT 1
        CHECK (password_crypto_version >= 1),
    ADD COLUMN oauth2_refresh_crypto_version smallint NOT NULL DEFAULT 1
        CHECK (oauth2_refresh_crypto_version >= 1);

ALTER TABLE signing_keys
    ADD COLUMN crypto_version smallint NOT NULL DEFAULT 1
        CHECK (crypto_version >= 1);

-- A password-only session created because an organization requires MFA but the
-- identity has no factor yet. It only allows enrollment and session endpoints.
ALTER TABLE sessions
    ADD COLUMN mfa_enrollment_required boolean NOT NULL DEFAULT false;
