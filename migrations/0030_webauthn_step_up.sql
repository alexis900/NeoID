-- Allow WebAuthn step-up ceremonies.
--
-- Login assertions still bind to an mfa_challenges row. Step-up assertions are
-- started from an authenticated session and therefore have no login challenge.

ALTER TABLE webauthn_challenges
    DROP CONSTRAINT webauthn_challenges_kind_check;
ALTER TABLE webauthn_challenges
    DROP CONSTRAINT webauthn_challenges_check;

ALTER TABLE webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_kind_check
    CHECK (kind IN ('registration', 'authentication', 'step_up'));

ALTER TABLE webauthn_challenges
    ADD CONSTRAINT webauthn_challenges_kind_mfa_check
    CHECK (
        (kind = 'authentication' AND mfa_challenge_id IS NOT NULL)
        OR (kind IN ('registration', 'step_up') AND mfa_challenge_id IS NULL)
    );
