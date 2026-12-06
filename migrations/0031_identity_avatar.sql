-- Profile image metadata.
--
-- The bytes live outside PostgreSQL in the configured avatar directory. The
-- random token is the public identifier: it changes on every upload, so an old
-- URL stops working and never exposes the identity id.

ALTER TABLE identities
    ADD COLUMN avatar_token text,
    ADD COLUMN avatar_content_type text,
    ADD COLUMN avatar_size_bytes integer,
    ADD COLUMN avatar_updated_at timestamptz;

ALTER TABLE identities
    ADD CONSTRAINT identities_avatar_token_shape
    CHECK (avatar_token IS NULL OR avatar_token ~ '^[A-Za-z0-9_-]{22}$');

ALTER TABLE identities
    ADD CONSTRAINT identities_avatar_content_type_allowed
    CHECK (
        avatar_content_type IS NULL
        OR avatar_content_type IN ('image/png', 'image/jpeg', 'image/webp')
    );

ALTER TABLE identities
    ADD CONSTRAINT identities_avatar_size_range
    CHECK (avatar_size_bytes IS NULL OR avatar_size_bytes BETWEEN 1 AND 2097152);

-- A token identifies exactly one image while it is current.
CREATE UNIQUE INDEX identities_avatar_token_key
    ON identities (avatar_token)
    WHERE avatar_token IS NOT NULL;
