-- Applications, OAuth clients and OIDC protocol state for M6.

CREATE TABLE applications (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    slug text NOT NULL
        CHECK (slug ~ '^[a-z][a-z0-9]{0,62}$'),
    name text NOT NULL
        CHECK (length(btrim(name)) BETWEEN 1 AND 120),
    description text NOT NULL DEFAULT ''
        CHECK (length(description) <= 500),
    status text NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'disabled')),
    access_policy text NOT NULL DEFAULT 'members'
        CHECK (access_policy IN ('open', 'members', 'groups', 'roles')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (slug),
    UNIQUE (organization_id, id)
);

CREATE TABLE application_permissions (
    application_id uuid NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    permission_key text NOT NULL REFERENCES permissions (key) ON DELETE CASCADE,
    PRIMARY KEY (application_id, permission_key)
);

CREATE TABLE scopes (
    key text PRIMARY KEY
        CHECK (key IN ('openid', 'profile', 'email', 'offline_access', 'neoid.roles', 'neoid.permissions')
               OR key ~ '^[a-z][a-z0-9]*(\.[a-z][a-z0-9_-]*)+$'),
    description text NOT NULL,
    claims text[] NOT NULL DEFAULT '{}'
);

INSERT INTO scopes (key, description, claims) VALUES
    ('openid', 'OpenID Connect', '{sub,auth_time,acr,amr,sid}'),
    ('profile', 'Perfil', '{name,locale,updated_at}'),
    ('email', 'Correo', '{email,email_verified}'),
    ('offline_access', 'Refresh token', '{}'),
    ('neoid.roles', 'Roles y grupos', '{org,org_id,roles,groups}'),
    ('neoid.permissions', 'Permisos de aplicación', '{permissions}');

CREATE TABLE oauth_clients (
    id uuid PRIMARY KEY,
    application_id uuid NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    client_id text NOT NULL UNIQUE
        CHECK (client_id ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    client_secret_hash bytea,
    client_type text NOT NULL
        CHECK (client_type IN ('public', 'confidential')),
    token_endpoint_auth_method text NOT NULL
        CHECK (token_endpoint_auth_method IN ('none', 'client_secret_post', 'client_secret_basic')),
    require_pkce boolean NOT NULL DEFAULT true CHECK (require_pkce),
    access_token_ttl integer NOT NULL DEFAULT 600
        CHECK (access_token_ttl BETWEEN 60 AND 86400),
    refresh_token_ttl integer NOT NULL DEFAULT 2592000
        CHECK (refresh_token_ttl BETWEEN 300 AND 31536000),
    created_at timestamptz NOT NULL DEFAULT now(),
    last_secret_rotated_at timestamptz,
    disabled_at timestamptz,
    UNIQUE (application_id, id)
);

CREATE TABLE client_redirect_uris (
    id uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    uri text NOT NULL CHECK (length(uri) <= 2048),
    kind text NOT NULL CHECK (kind IN ('redirect', 'post_logout')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (client_id, uri, kind)
);

CREATE TABLE client_allowed_scopes (
    client_id uuid NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    scope_key text NOT NULL REFERENCES scopes (key) ON DELETE CASCADE,
    PRIMARY KEY (client_id, scope_key)
);

CREATE TABLE application_group_access (
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    group_id uuid NOT NULL,
    PRIMARY KEY (application_id, group_id),
    FOREIGN KEY (organization_id, application_id)
        REFERENCES applications (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, group_id)
        REFERENCES groups (organization_id, id) ON DELETE CASCADE
);

CREATE TABLE application_role_access (
    organization_id uuid NOT NULL,
    application_id uuid NOT NULL,
    role_id uuid NOT NULL,
    PRIMARY KEY (application_id, role_id),
    FOREIGN KEY (organization_id, application_id)
        REFERENCES applications (organization_id, id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, role_id)
        REFERENCES roles (organization_id, id) ON DELETE CASCADE
);

CREATE TABLE authorization_requests (
    id uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    redirect_uri text NOT NULL,
    scope text NOT NULL,
    state text NOT NULL,
    nonce text NOT NULL,
    code_challenge text NOT NULL,
    code_challenge_method text NOT NULL DEFAULT 'S256'
        CHECK (code_challenge_method = 'S256'),
    prompt text,
    max_age integer,
    neoid_organization text,
    organization_id uuid REFERENCES organizations (id) ON DELETE CASCADE,
    identity_id uuid REFERENCES identities (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    completed_at timestamptz
);

CREATE INDEX authorization_requests_expiry
    ON authorization_requests (expires_at);

CREATE TABLE authorization_codes (
    code_hash bytea PRIMARY KEY,
    request_id uuid NOT NULL REFERENCES authorization_requests (id) ON DELETE CASCADE,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    redirect_uri text NOT NULL,
    scope text NOT NULL,
    nonce text NOT NULL,
    code_challenge text NOT NULL,
    code_challenge_method text NOT NULL,
    auth_time timestamptz NOT NULL,
    amr text[] NOT NULL,
    aal smallint NOT NULL,
    session_id uuid REFERENCES sessions (id) ON DELETE SET NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);

CREATE INDEX authorization_codes_expiry
    ON authorization_codes (expires_at);

CREATE TABLE refresh_token_families (
    id uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    session_id uuid REFERENCES sessions (id) ON DELETE SET NULL,
    auth_time timestamptz NOT NULL DEFAULT now(),
    amr text[] NOT NULL DEFAULT '{pwd}',
    aal smallint NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    revoke_reason text
);

CREATE TABLE refresh_tokens (
    id uuid PRIMARY KEY,
    family_id uuid NOT NULL REFERENCES refresh_token_families (id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE,
    previous_id uuid REFERENCES refresh_tokens (id) ON DELETE SET NULL,
    scope text NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    revoked_at timestamptz
);

CREATE INDEX refresh_tokens_family
    ON refresh_tokens (family_id);

CREATE TABLE access_token_revocations (
    jti uuid PRIMARY KEY,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT now(),
    reason text
);

CREATE INDEX access_token_revocations_expiry
    ON access_token_revocations (expires_at);

CREATE TABLE consents (
    id uuid PRIMARY KEY,
    identity_id uuid NOT NULL REFERENCES identities (id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES oauth_clients (id) ON DELETE CASCADE,
    organization_id uuid NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    scopes text[] NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    UNIQUE (identity_id, client_id, organization_id)
);

CREATE TABLE signing_keys (
    kid uuid PRIMARY KEY,
    alg text NOT NULL DEFAULT 'RS256' CHECK (alg = 'RS256'),
    public_jwk jsonb NOT NULL,
    private_key_ciphertext bytea NOT NULL,
    private_key_nonce bytea NOT NULL,
    status text NOT NULL DEFAULT 'current'
        CHECK (status IN ('next', 'current', 'retired')),
    created_at timestamptz NOT NULL DEFAULT now(),
    activated_at timestamptz,
    retired_at timestamptz
);

CREATE UNIQUE INDEX signing_keys_one_current
    ON signing_keys (status)
    WHERE status = 'current';
