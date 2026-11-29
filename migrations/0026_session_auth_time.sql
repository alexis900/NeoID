-- Authentication time independent from the step-up window.
--
-- `step_up_at` is cleared when a fresh step-up is consumed, but OIDC
-- `auth_time` must keep the time of the last authentication. Backfill from the
-- previous best evidence: the step-up time, or the session creation time.

ALTER TABLE sessions
    ADD COLUMN last_authenticated_at timestamptz NOT NULL DEFAULT now();

UPDATE sessions
   SET last_authenticated_at = COALESCE(step_up_at, created_at);
