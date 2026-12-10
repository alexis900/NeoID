-- Visible sender name for outbound email.
--
-- Empty keeps the current behaviour: the From header carries only the address.
ALTER TABLE email_settings
    ADD COLUMN from_name text NOT NULL DEFAULT ''
        CHECK (char_length(from_name) <= 64);
