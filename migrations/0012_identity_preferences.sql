-- Per-identity interface preferences and security notifications.

ALTER TABLE identities
    ADD COLUMN timezone text NOT NULL DEFAULT 'UTC' CHECK (length(timezone) BETWEEN 1 AND 64),
    ADD COLUMN notify_security_email boolean NOT NULL DEFAULT true,
    ADD COLUMN last_login_ip text,
    ADD COLUMN last_login_at timestamptz;
