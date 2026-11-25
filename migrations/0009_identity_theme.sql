-- Per-identity interface theme, persisted with the profile.

ALTER TABLE identities
    ADD COLUMN theme text NOT NULL DEFAULT 'system'
    CHECK (theme IN ('light', 'dark', 'system'));
