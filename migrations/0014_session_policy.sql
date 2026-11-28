-- Effective session limits, selected from the strictest active organization.

ALTER TABLE sessions
    ADD COLUMN idle_seconds integer NOT NULL DEFAULT 1800
        CHECK (idle_seconds BETWEEN 300 AND 86400),
    ADD COLUMN absolute_seconds integer NOT NULL DEFAULT 43200
        CHECK (absolute_seconds BETWEEN 3600 AND 604800);

ALTER TABLE sessions
    ADD CONSTRAINT sessions_limits_window
    CHECK (absolute_seconds >= idle_seconds);
