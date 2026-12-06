-- WebAuthn/passkeys as a second factor.
--
-- Credentials are owned by the identity module. Challenge state is owned by the
-- authentication module and is server-side only: serialising it to the client
-- would allow replaying a previous ceremony.

CREATE TABLE webauthn_credentials (
    id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    credential_id bytea NOT NULL,
    passkey jsonb NOT NULL,
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    UNIQUE (credential_id)
);

CREATE INDEX webauthn_credentials_identity
    ON webauthn_credentials (identity_id, created_at);

COMMENT ON TABLE webauthn_credentials IS
    'Passkeys registered for an identity. `passkey` is the webauthn-rs public credential.';

CREATE TABLE webauthn_challenges (
    id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('registration', 'authentication')),
    mfa_challenge_id uuid REFERENCES mfa_challenges (id) ON DELETE CASCADE,
    state jsonb NOT NULL,
    ip inet,
    attempts smallint NOT NULL DEFAULT 0
        CHECK (attempts BETWEEN 0 AND 5),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CHECK ((kind = 'authentication') = (mfa_challenge_id IS NOT NULL))
);

CREATE INDEX webauthn_challenges_live
    ON webauthn_challenges (identity_id, kind)
    WHERE consumed_at IS NULL;

CREATE INDEX webauthn_challenges_expiry
    ON webauthn_challenges (expires_at);

COMMENT ON TABLE webauthn_challenges IS
    'Single-use server-side WebAuthn ceremony state; authentication rows bind to a login challenge.';
