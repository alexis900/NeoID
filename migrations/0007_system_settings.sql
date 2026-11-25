-- Instance-wide settings managed by platform administrators.

CREATE TABLE system_settings (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    product_name text NOT NULL DEFAULT 'NeoID'
        CHECK (length(btrim(product_name)) BETWEEN 1 AND 40),
    logo_url text
        CHECK (logo_url IS NULL OR (length(logo_url) <= 500 AND logo_url ~ '^(https://|/)')),
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by uuid REFERENCES identities (id) ON DELETE SET NULL
);

INSERT INTO system_settings (id) VALUES (true);
