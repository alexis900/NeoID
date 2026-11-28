-- Organizations may configure idle and absolute limits that are equal; the
-- session deadlines then coincide instead of violating the original check.

ALTER TABLE sessions DROP CONSTRAINT sessions_check;

ALTER TABLE sessions
    ADD CONSTRAINT sessions_check CHECK (absolute_expires_at >= idle_expires_at);
