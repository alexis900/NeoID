-- MFA: TOTP factors, single-use recovery codes and login challenges.

CREATE TABLE totp_factors (
    id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    secret_ciphertext bytea NOT NULL,
    secret_nonce bytea NOT NULL,
    algorithm text NOT NULL DEFAULT 'SHA1'
        CHECK (algorithm IN ('SHA1')),
    digits smallint NOT NULL DEFAULT 6
        CHECK (digits BETWEEN 6 AND 8),
    period smallint NOT NULL DEFAULT 30
        CHECK (period BETWEEN 15 AND 120),
    confirmed_at timestamptz,
    last_used_step bigint,
    disabled_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- One active factor per identity; pending enrollments are replaced.
CREATE UNIQUE INDEX totp_factors_active
    ON totp_factors (identity_id)
    WHERE confirmed_at IS NOT NULL AND disabled_at IS NULL;

CREATE INDEX totp_factors_pending
    ON totp_factors (identity_id, created_at)
    WHERE confirmed_at IS NULL AND disabled_at IS NULL;

CREATE TABLE recovery_codes (
    id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    code_hash bytea NOT NULL,
    used_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (identity_id, code_hash)
);

CREATE INDEX recovery_codes_live
    ON recovery_codes (identity_id)
    WHERE used_at IS NULL;

CREATE TABLE mfa_challenges (
    id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE,
    ip inet,
    user_agent text,
    attempts smallint NOT NULL DEFAULT 0
        CHECK (attempts BETWEEN 0 AND 5),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);

CREATE INDEX mfa_challenges_identity
    ON mfa_challenges (identity_id)
    WHERE consumed_at IS NULL;

ALTER TABLE sessions
    ADD COLUMN step_up_at timestamptz;

-- MFA is a fresh authentication factor: sessions created after TOTP or a
-- recovery code start elevated for the configured step-up window.
COMMENT ON COLUMN sessions.step_up_at IS
    'Last successful step-up; sensitive operations require a recent value.';
