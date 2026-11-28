-- Persistent authentication throttling.
--
-- Keys are SHA-256 hashes of the account or IP, so the table never stores raw
-- identifiers. `locked_until` is the backoff or lock deadline; `failures`
-- counts attempts in the current window.

CREATE TABLE throttle_entries (
    key text PRIMARY KEY CHECK (length(key) = 64),
    window_start timestamptz NOT NULL,
    failures integer NOT NULL CHECK (failures > 0),
    locked_until timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX throttle_entries_updated
    ON throttle_entries (updated_at);
