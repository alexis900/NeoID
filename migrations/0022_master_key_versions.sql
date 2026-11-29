-- Master key generations for every encrypted column.
--
-- Existing rows keep generation 1. A rotation writes the active generation and
-- the previous key is used only to read rows that have not been migrated yet.

ALTER TABLE totp_factors
    ADD COLUMN secret_key_version smallint NOT NULL DEFAULT 1
        CHECK (secret_key_version >= 1);

ALTER TABLE email_settings
    ADD COLUMN password_key_version smallint NOT NULL DEFAULT 1
        CHECK (password_key_version >= 1),
    ADD COLUMN oauth2_refresh_key_version smallint NOT NULL DEFAULT 1
        CHECK (oauth2_refresh_key_version >= 1);

ALTER TABLE email_settings
    ADD CONSTRAINT email_settings_password_pair
        CHECK ((password_ciphertext IS NULL) = (password_nonce IS NULL)),
    ADD CONSTRAINT email_settings_oauth2_pair
        CHECK ((oauth2_refresh_ciphertext IS NULL) = (oauth2_refresh_nonce IS NULL));

ALTER TABLE signing_keys
    ADD COLUMN key_version smallint NOT NULL DEFAULT 1
        CHECK (key_version >= 1);

CREATE INDEX totp_factors_key_version
    ON totp_factors (secret_key_version);

CREATE INDEX signing_keys_key_version
    ON signing_keys (key_version);
