//! PostgreSQL-backed OpenID Provider and OAuth 2.0 authorization server.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use neoid_applications::{ApplicationService, ClientType};
use neoid_audit::AuditService;
use neoid_authn::SessionContext;
use neoid_authz::AuthorizationService;
use neoid_identity::token::{self, PlainToken};
use rand::RngCore as _;
use rand::rngs::OsRng;
use rsa::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _, LineEnding};
use rsa::traits::PublicKeyParts as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::{PgPool, Row as _};
use subtle::ConstantTimeEq as _;
use url::Url;
use uuid::Uuid;

const CODE_TTL_MINUTES: i64 = 1;
const REQUEST_TTL_MINUTES: i64 = 10;
const STANDARD_SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    "offline_access",
    "neoid.roles",
    "neoid.permissions",
];

/// Authorization request input.
#[derive(Debug, Clone)]
pub struct AuthorizeInput {
    /// Client identifier.
    pub client_id: String,
    /// Exact redirect URI.
    pub redirect_uri: String,
    /// Must be `code`.
    pub response_type: String,
    /// Requested scopes.
    pub scope: String,
    /// Opaque state.
    pub state: String,
    /// Nonce bound to the ID token.
    pub nonce: String,
    /// PKCE S256 challenge.
    pub code_challenge: String,
    /// Must be `S256`.
    pub code_challenge_method: String,
    /// Optional `consent` or `none`.
    pub prompt: Option<String>,
    /// Optional organization slug.
    pub organization: Option<String>,
}

/// Organization choice for the consent screen.
#[derive(Debug, Clone)]
pub struct OrganizationChoice {
    /// Slug.
    pub slug: String,
    /// Display name.
    pub name: String,
}

/// Authorization outcome.
#[derive(Debug, Clone)]
pub enum AuthorizeOutcome {
    /// Browser should be redirected (code or error).
    Redirect(String),
    /// The console must render consent for this request.
    Consent {
        /// Request identifier.
        request_id: Uuid,
        /// Client display name.
        client_name: String,
        /// Organization display name.
        organization_name: String,
        /// Requested scopes.
        scopes: Vec<String>,
    },
    /// The user belongs to several organizations and must choose one.
    OrganizationRequired(Vec<OrganizationChoice>),
}

/// Consent screen data.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ConsentInfo {
    /// Client display name.
    pub client_name: String,
    /// Organization display name.
    pub organization_name: String,
    /// Requested scopes.
    pub scopes: Vec<String>,
}

/// Token request.
#[derive(Debug, Clone, Default)]
pub struct TokenRequest {
    /// `authorization_code` or `refresh_token`.
    pub grant_type: String,
    /// Authorization code.
    pub code: String,
    /// Redirect URI.
    pub redirect_uri: String,
    /// Client id.
    pub client_id: String,
    /// Client secret, if confidential.
    pub client_secret: Option<String>,
    /// PKCE verifier.
    pub code_verifier: String,
    /// Refresh token.
    pub refresh_token: String,
}

/// Token response.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct TokenResponse {
    /// Bearer access token.
    pub access_token: String,
    /// Usually `Bearer`.
    pub token_type: String,
    /// Access token lifetime.
    pub expires_in: i64,
    /// ID token, when `openid` was requested.
    pub id_token: Option<String>,
    /// Refresh token, when `offline_access` was requested.
    pub refresh_token: Option<String>,
    /// Granted scope.
    pub scope: String,
}

/// UserInfo response.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct UserInfo {
    /// Subject.
    pub sub: String,
    /// Display name.
    pub name: Option<String>,
    /// Email.
    pub email: Option<String>,
    /// Whether the email is verified.
    pub email_verified: Option<bool>,
    /// Locale.
    pub locale: Option<String>,
    /// Organization slug.
    pub org: String,
    /// Organization id.
    pub org_id: String,
    /// Application permissions.
    pub permissions: Vec<String>,
    /// Role keys, when `neoid.roles` was granted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
    /// Group slugs, when `neoid.roles` was granted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<String>>,
}

/// Access token claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessTokenClaims {
    /// Issuer.
    pub iss: String,
    /// Subject.
    pub sub: String,
    /// Audience (client id).
    pub aud: String,
    /// Expiration.
    pub exp: usize,
    /// Issued at.
    pub iat: usize,
    /// Unique token id.
    pub jti: String,
    /// Client identifier.
    pub client_id: String,
    /// Granted scope.
    pub scope: String,
    /// Application permissions.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Role keys, when `neoid.roles` was granted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Group slugs, when `neoid.roles` was granted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Organization slug.
    pub org: String,
    /// Organization id.
    pub org_id: String,
    /// Authentication methods.
    pub amr: Vec<String>,
    /// Authentication assurance level.
    pub aal: i16,
    /// Authentication context class.
    pub acr: String,
    /// Session id.
    pub sid: String,
    /// Authentication time.
    pub auth_time: usize,
}

/// ID token claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// Issuer.
    pub iss: String,
    /// Subject.
    pub sub: String,
    /// Audience (client id).
    pub aud: String,
    /// Expiration.
    pub exp: usize,
    /// Issued at.
    pub iat: usize,
    /// Authentication time.
    pub auth_time: usize,
    /// Nonce.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Authentication methods.
    pub amr: Vec<String>,
    /// Authentication assurance level.
    pub aal: i16,
    /// Authentication context class.
    pub acr: String,
    /// Session id.
    pub sid: String,
    /// Display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Email.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Email verification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    /// Locale.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locale: Option<String>,
    /// Role keys, when `neoid.roles` was granted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Group slugs, when `neoid.roles` was granted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Organization slug.
    pub org: String,
    /// Organization id.
    pub org_id: String,
}

/// OIDC/OAuth failures.
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    /// Invalid request parameter.
    #[error("invalid request: {0}")]
    InvalidRequest(&'static str),
    /// Unknown or disabled client.
    #[error("invalid client")]
    InvalidClient,
    /// Unknown, expired or reused grant.
    #[error("invalid grant")]
    InvalidGrant,
    /// Scope is not allowed.
    #[error("invalid scope")]
    InvalidScope,
    /// Only authorization code is supported.
    #[error("unsupported response type")]
    UnsupportedResponseType,
    /// The user cannot access the application.
    #[error("access denied")]
    AccessDenied,
    /// Consent is required but `prompt=none`.
    #[error("consent required")]
    ConsentRequired,
    /// The user must choose an organization.
    #[error("organization required")]
    OrganizationRequired,
    /// Redirect URI is not registered.
    #[error("invalid redirect uri")]
    RedirectUri,
    /// PKCE is invalid or missing.
    #[error("invalid code challenge")]
    CodeChallenge,
    /// Cryptographic operation failed.
    #[error("cryptographic error")]
    Crypto,
    /// Signing key is unavailable.
    #[error("signing key error")]
    Key,
    /// Token operation failed.
    #[error("token error")]
    Token,
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// Randomness failed.
    #[error(transparent)]
    Random(#[from] token::TokenError),
}

impl ServerError {
    /// OAuth error code.
    #[must_use]
    pub fn oauth_code(&self) -> &'static str {
        match self {
            Self::InvalidRequest(_) | Self::RedirectUri | Self::CodeChallenge => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidScope => "invalid_scope",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::AccessDenied => "access_denied",
            Self::ConsentRequired => "consent_required",
            Self::OrganizationRequired => "organization_required",
            Self::Crypto | Self::Key | Self::Token | Self::Database(_) | Self::Random(_) => {
                "server_error"
            }
        }
    }
}

#[derive(Clone)]
struct SigningKey {
    kid: String,
    encoding: EncodingKey,
    decoding: DecodingKey,
    public_jwk: serde_json::Value,
}

/// OpenID Provider and OAuth authorization server.
#[derive(Clone)]
pub struct OidcService {
    pool: PgPool,
    issuer: String,
    applications: ApplicationService,
    authz: AuthorizationService,
    audit: AuditService,
    key: Arc<SigningKey>,
}

impl OidcService {
    /// Loads or creates the signing key and builds the service.
    pub async fn new(
        pool: PgPool,
        issuer: impl Into<String>,
        master_key: &str,
        applications: ApplicationService,
        authz: AuthorizationService,
    ) -> Result<Self, ServerError> {
        let key = load_or_create_key(&pool, master_key).await?;
        Ok(Self {
            pool: pool.clone(),
            issuer: issuer.into().trim_end_matches('/').to_owned(),
            applications,
            authz,
            audit: AuditService::new(pool),
            key: Arc::new(key),
        })
    }

    /// Discovery document.
    #[must_use]
    pub fn discovery(&self) -> serde_json::Value {
        serde_json::json!({
            "issuer": self.issuer,
            "authorization_endpoint": format!("{}/oauth2/authorize", self.issuer),
            "token_endpoint": format!("{}/oauth2/token", self.issuer),
            "userinfo_endpoint": format!("{}/oauth2/userinfo", self.issuer),
            "jwks_uri": format!("{}/.well-known/jwks.json", self.issuer),
            "revocation_endpoint": format!("{}/oauth2/revoke", self.issuer),
            "end_session_endpoint": format!("{}/oauth2/logout", self.issuer),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "subject_types_supported": ["public"],
            "scopes_supported": ["openid", "profile", "email", "offline_access", "neoid.roles", "neoid.permissions"],
            "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid", "email", "email_verified", "name", "locale", "org", "org_id", "roles", "groups", "permissions"]
        })
    }

    /// Public JWKS.
    #[must_use]
    pub fn jwks(&self) -> serde_json::Value {
        serde_json::json!({ "keys": [self.key.public_jwk] })
    }

    /// Starts an authorization request.
    #[allow(clippy::too_many_lines)]
    pub async fn authorize(
        &self,
        input: &AuthorizeInput,
        session: &SessionContext,
    ) -> Result<AuthorizeOutcome, ServerError> {
        if input.response_type != "code" {
            return Err(ServerError::UnsupportedResponseType);
        }
        if input.code_challenge_method != "S256"
            || !(43..=128).contains(&input.code_challenge.len())
        {
            return Err(ServerError::CodeChallenge);
        }
        if input.nonce.is_empty() || input.state.is_empty() {
            return Err(ServerError::InvalidRequest("state and nonce are required"));
        }
        if input
            .prompt
            .as_deref()
            .is_some_and(|prompt| !matches!(prompt, "consent" | "none"))
        {
            return Err(ServerError::InvalidRequest("unsupported prompt"));
        }
        let client = self
            .applications
            .client(&input.client_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        if !client
            .redirect_uris
            .iter()
            .any(|uri| uri == &input.redirect_uri)
        {
            return Err(ServerError::RedirectUri);
        }
        let scopes = parse_scopes(&input.scope);
        if !scopes.iter().any(|scope| scope == "openid") {
            return Err(ServerError::InvalidScope);
        }
        if scopes
            .iter()
            .any(|scope| !client.allowed_scopes.contains(scope))
        {
            return Err(ServerError::InvalidScope);
        }
        let organization = match self
            .resolve_organization(
                session.identity_id,
                session.organization_id,
                input.organization.as_deref(),
            )
            .await?
        {
            OrganizationResolution::One { id, slug, name } => (id, slug, name),
            OrganizationResolution::Many(choices) => {
                return Ok(AuthorizeOutcome::OrganizationRequired(choices));
            }
        };
        let (organization_id, organization_slug, organization_name) = organization;
        let application = self
            .applications
            .application_by_id(client.application_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        if application.organization_id != organization_id
            || !self
                .applications
                .access_allowed(application.id, session.identity_id, organization_id)
                .await
                .map_err(|_| ServerError::AccessDenied)?
        {
            return Err(ServerError::AccessDenied);
        }
        let permissions = self
            .applications
            .permissions_for(application.id, session.identity_id, organization_id)
            .await
            .map_err(|_| ServerError::AccessDenied)?;
        for scope in scopes.iter().filter(|scope| !is_standard(scope)) {
            if !permissions.contains(scope) {
                return Err(ServerError::AccessDenied);
            }
        }

        let request_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO authorization_requests
                (id, client_id, redirect_uri, scope, state, nonce, code_challenge,
                 code_challenge_method, prompt, neoid_organization, organization_id,
                 identity_id, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'S256', $8, $9, $10, $11,
                     now() + make_interval(mins => $12::int))",
        )
        .bind(request_id)
        .bind(client.id)
        .bind(&input.redirect_uri)
        .bind(scopes.join(" "))
        .bind(&input.state)
        .bind(&input.nonce)
        .bind(&input.code_challenge)
        .bind(&input.prompt)
        .bind(&organization_slug)
        .bind(organization_id)
        .bind(session.identity_id)
        .bind(REQUEST_TTL_MINUTES)
        .execute(&self.pool)
        .await?;

        let consent_required = input.prompt.as_deref() == Some("consent")
            || !self
                .applications
                .has_consent(session.identity_id, client.id, organization_id, &scopes)
                .await
                .map_err(|_| ServerError::AccessDenied)?;
        if consent_required {
            if input.prompt.as_deref() == Some("none") {
                return Err(ServerError::ConsentRequired);
            }
            return Ok(AuthorizeOutcome::Consent {
                request_id,
                client_name: application.name,
                organization_name,
                scopes,
            });
        }
        self.issue_code(
            request_id,
            &client,
            session,
            organization_id,
            &organization_slug,
            &scopes,
            &input.nonce,
            &input.redirect_uri,
            &input.state,
        )
        .await
        .map(AuthorizeOutcome::Redirect)
    }

    /// Builds an error redirect when the client and redirect URI are valid.
    pub async fn error_redirect(
        &self,
        input: &AuthorizeInput,
        error: &ServerError,
    ) -> Option<String> {
        let client = self.applications.client(&input.client_id).await.ok()?;
        if !client
            .redirect_uris
            .iter()
            .any(|uri| uri == &input.redirect_uri)
        {
            return None;
        }
        build_redirect(
            &input.redirect_uri,
            &[("error", error.oauth_code()), ("state", &input.state)],
        )
        .ok()
    }

    /// Consent details for the console.
    pub async fn consent_info(
        &self,
        request_id: Uuid,
        identity_id: Uuid,
    ) -> Result<ConsentInfo, ServerError> {
        let row = sqlx::query(
            "SELECT a.name AS client_name, o.name AS organization_name, r.scope
               FROM authorization_requests r
               JOIN oauth_clients c ON c.id = r.client_id
               JOIN applications a ON a.id = c.application_id
               JOIN organizations o ON o.id = r.organization_id
              WHERE r.id = $1
                AND r.identity_id = $2
                AND r.completed_at IS NULL
                AND r.expires_at > now()",
        )
        .bind(request_id)
        .bind(identity_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::InvalidGrant)?;
        Ok(ConsentInfo {
            client_name: row.try_get("client_name")?,
            organization_name: row.try_get("organization_name")?,
            scopes: parse_scopes(&row.try_get::<String, _>("scope")?),
        })
    }

    /// Approves or denies a consent request.
    pub async fn complete_consent(
        &self,
        request_id: Uuid,
        session: &SessionContext,
        allow: bool,
    ) -> Result<String, ServerError> {
        let row = sqlx::query(
            "SELECT client_id, redirect_uri, scope, nonce, state, organization_id
               FROM authorization_requests
              WHERE id = $1
                AND identity_id = $2
                AND completed_at IS NULL
                AND expires_at > now()",
        )
        .bind(request_id)
        .bind(session.identity_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::InvalidGrant)?;
        let client = self
            .applications
            .client_by_id(row.try_get("client_id")?)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        let organization_id: Uuid = row.try_get("organization_id")?;
        let redirect_uri: String = row.try_get("redirect_uri")?;
        let state: String = row.try_get("state")?;
        let scopes = parse_scopes(&row.try_get::<String, _>("scope")?);
        sqlx::query("UPDATE authorization_requests SET completed_at = now() WHERE id = $1")
            .bind(request_id)
            .execute(&self.pool)
            .await?;
        if !allow {
            return build_redirect(
                &redirect_uri,
                &[("error", "access_denied"), ("state", &state)],
            );
        }
        self.applications
            .grant_consent(session.identity_id, client.id, organization_id, &scopes)
            .await
            .map_err(|_| ServerError::InvalidGrant)?;
        let organization_slug: String =
            sqlx::query_scalar("SELECT slug FROM organizations WHERE id = $1")
                .bind(organization_id)
                .fetch_one(&self.pool)
                .await?;
        self.issue_code(
            request_id,
            &client,
            session,
            organization_id,
            &organization_slug,
            &scopes,
            &row.try_get::<String, _>("nonce")?,
            &redirect_uri,
            &state,
        )
        .await
    }

    /// Exchanges a code or refresh token.
    pub async fn exchange(&self, request: &TokenRequest) -> Result<TokenResponse, ServerError> {
        let client = self
            .applications
            .client(&request.client_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        if client.client_type == ClientType::Confidential {
            let hash = self
                .applications
                .secret_hash(client.id)
                .await
                .map_err(|_| ServerError::InvalidClient)?
                .ok_or(ServerError::InvalidClient)?;
            let secret = request
                .client_secret
                .as_deref()
                .ok_or(ServerError::InvalidClient)?;
            if !ApplicationService::secret_matches(&hash, secret) {
                return Err(ServerError::InvalidClient);
            }
        }
        match request.grant_type.as_str() {
            "authorization_code" => self.exchange_code(request, &client).await,
            "refresh_token" => self.exchange_refresh(request, &client).await,
            _ => Err(ServerError::InvalidGrant),
        }
    }

    /// UserInfo for a valid access token.
    pub async fn userinfo(&self, access_token: &str) -> Result<UserInfo, ServerError> {
        let claims = self.verify_access_token(access_token, true).await?;
        let identity = self.identity_profile(&claims.sub).await?;
        let scopes = parse_scopes(&claims.scope);
        let wants_profile = scopes.iter().any(|scope| scope == "profile");
        let wants_email = scopes.iter().any(|scope| scope == "email");
        let wants_roles = scopes.iter().any(|scope| scope == "neoid.roles");
        Ok(UserInfo {
            sub: claims.sub,
            name: if wants_profile { identity.0 } else { None },
            email: if wants_email { identity.1 } else { None },
            email_verified: if wants_email { identity.2 } else { None },
            locale: if wants_profile { identity.3 } else { None },
            org: claims.org,
            org_id: claims.org_id,
            permissions: claims.permissions,
            roles: wants_roles.then_some(claims.roles),
            groups: wants_roles.then_some(claims.groups),
        })
    }

    /// Revokes an access or refresh token. Unknown tokens are ignored.
    ///
    /// The caller must authenticate as the client that owns the token. A
    /// mismatch is reported as success so the endpoint cannot be used to probe
    /// tokens, following RFC 7009.
    pub async fn revoke(
        &self,
        token: &str,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> Result<(), ServerError> {
        if let Ok(claims) = self.verify_access_token(token, false).await {
            if !self
                .revocation_client_allowed(client_id, client_secret, &claims.aud)
                .await?
            {
                return Ok(());
            }
            if let Ok(jti) = Uuid::parse_str(&claims.jti) {
                sqlx::query(
                    "INSERT INTO access_token_revocations (jti, expires_at, reason)
                     VALUES ($1, to_timestamp($2), 'revoked')
                     ON CONFLICT (jti) DO NOTHING",
                )
                .bind(jti)
                .bind(f64::from(i32::try_from(claims.exp).unwrap_or(i32::MAX)))
                .execute(&self.pool)
                .await?;
                self.audit
                    .record_allowed(
                        Uuid::parse_str(&claims.sub).ok(),
                        Uuid::parse_str(&claims.org_id).ok(),
                        "oidc.access_token.revoked",
                        Some(&claims.jti),
                        None,
                    )
                    .await
                    .ok();
            }
            return Ok(());
        }
        let hash = token::hash(token);
        let row = sqlx::query(
            "SELECT f.id, f.client_id, c.client_id AS public_id, f.identity_id,
                    f.organization_id, f.session_id
               FROM refresh_tokens rt
               JOIN refresh_token_families f ON f.id = rt.family_id
               JOIN oauth_clients c ON c.id = f.client_id
              WHERE rt.token_hash = $1",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(());
        };
        let public_id: String = row.try_get("public_id")?;
        if !self
            .revocation_client_allowed(client_id, client_secret, &public_id)
            .await?
        {
            return Ok(());
        }
        let family_id: Uuid = row.try_get("id")?;
        sqlx::query(
            "UPDATE refresh_token_families
                SET revoked_at = now(), revoke_reason = 'revoked'
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .execute(&self.pool)
        .await?;
        self.audit
            .record_allowed(
                Some(row.try_get("identity_id")?),
                Some(row.try_get("organization_id")?),
                "oidc.refresh.revoked",
                Some(&family_id.to_string()),
                None,
            )
            .await
            .ok();
        Ok(())
    }

    async fn revocation_client_allowed(
        &self,
        client_id: Option<&str>,
        client_secret: Option<&str>,
        token_client_id: &str,
    ) -> Result<bool, ServerError> {
        let client = match client_id {
            Some(id) if !id.is_empty() => self.applications.client(id).await.ok(),
            _ => self.applications.client(token_client_id).await.ok(),
        };
        let Some(client) = client else {
            return Ok(false);
        };
        if client.client_id != token_client_id {
            return Ok(false);
        }
        if client.client_type == ClientType::Confidential {
            let hash = self
                .applications
                .secret_hash(client.id)
                .await
                .map_err(|_| ServerError::InvalidClient)?
                .ok_or(ServerError::InvalidClient)?;
            let secret = client_secret.ok_or(ServerError::InvalidClient)?;
            if !ApplicationService::secret_matches(&hash, secret) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// RP-initiated logout.
    pub async fn logout(
        &self,
        id_token_hint: &str,
        post_logout_redirect_uri: Option<&str>,
    ) -> Result<Option<String>, ServerError> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.validate_aud = false;
        validation.validate_exp = false;
        let claims =
            jsonwebtoken::decode::<IdTokenClaims>(id_token_hint, &self.key.decoding, &validation)
                .map_err(|_| ServerError::InvalidGrant)?
                .claims;
        let client = self
            .applications
            .client(&claims.aud)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        let sid = Uuid::parse_str(&claims.sid).map_err(|_| ServerError::InvalidGrant)?;
        sqlx::query(
            "UPDATE sessions
                SET revoked_at = now(), revoke_reason = 'oidc logout'
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(sid)
        .execute(&self.pool)
        .await?;
        sqlx::query(
            "UPDATE refresh_token_families
                SET revoked_at = now(), revoke_reason = 'logout'
              WHERE session_id = $1 AND revoked_at IS NULL",
        )
        .bind(sid)
        .execute(&self.pool)
        .await?;
        self.audit
            .record_allowed(
                Uuid::parse_str(&claims.sub).ok(),
                Uuid::parse_str(&claims.org_id).ok(),
                "oidc.logout",
                Some(&sid.to_string()),
                None,
            )
            .await
            .ok();
        match post_logout_redirect_uri {
            Some(uri) if client.post_logout_uris.iter().any(|known| known == uri) => {
                Ok(Some(uri.to_owned()))
            }
            Some(_) => Err(ServerError::RedirectUri),
            None => Ok(None),
        }
    }

    async fn exchange_code(
        &self,
        request: &TokenRequest,
        client: &neoid_applications::OAuthClient,
    ) -> Result<TokenResponse, ServerError> {
        if request.code.is_empty()
            || request.redirect_uri.is_empty()
            || request.code_verifier.is_empty()
        {
            return Err(ServerError::InvalidRequest(
                "code and verifier are required",
            ));
        }
        let hash = token::hash(&request.code);
        let row = sqlx::query(
            "UPDATE authorization_codes
                SET consumed_at = now()
              WHERE code_hash = $1
                AND consumed_at IS NULL
                AND expires_at > now()
              RETURNING identity_id, organization_id, client_id, redirect_uri, scope,
                        nonce, code_challenge, EXTRACT(EPOCH FROM auth_time)::bigint AS auth_time,
                        amr, aal, session_id",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::InvalidGrant)?;
        if row.try_get::<Uuid, _>("client_id")? != client.id
            || row.try_get::<String, _>("redirect_uri")? != request.redirect_uri
        {
            return Err(ServerError::InvalidGrant);
        }
        let challenge: String = row.try_get("code_challenge")?;
        if !(43..=128).contains(&request.code_verifier.len())
            || challenge
                .as_bytes()
                .ct_eq(code_challenge(&request.code_verifier).as_bytes())
                .unwrap_u8()
                != 1
        {
            return Err(ServerError::InvalidGrant);
        }
        let session_id: Option<Uuid> = row.try_get("session_id")?;
        let Some(session_id) = session_id else {
            return Err(ServerError::InvalidGrant);
        };
        let session_alive: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM sessions
                 WHERE id = $1 AND revoked_at IS NULL AND absolute_expires_at > now()
             )",
        )
        .bind(session_id)
        .fetch_one(&self.pool)
        .await?;
        if !session_alive {
            return Err(ServerError::InvalidGrant);
        }
        self.issue_tokens(
            client,
            row.try_get("identity_id")?,
            row.try_get("organization_id")?,
            &parse_scopes(&row.try_get::<String, _>("scope")?),
            Some(row.try_get::<String, _>("nonce")?),
            row.try_get("auth_time")?,
            row.try_get("amr")?,
            row.try_get("aal")?,
            Some(session_id),
            None,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_lines)]
    async fn exchange_refresh(
        &self,
        request: &TokenRequest,
        client: &neoid_applications::OAuthClient,
    ) -> Result<TokenResponse, ServerError> {
        if request.refresh_token.is_empty() {
            return Err(ServerError::InvalidRequest("refresh token is required"));
        }
        let hash = token::hash(&request.refresh_token);
        let row = sqlx::query(
            "SELECT rt.id, rt.family_id, rt.scope,
                    rt.used_at IS NOT NULL AS used,
                    rt.revoked_at IS NOT NULL AS revoked,
                    rt.expires_at <= now() AS expired,
                    f.revoked_at IS NOT NULL AS family_revoked,
                    f.client_id, f.identity_id, f.organization_id, f.session_id,
                    EXTRACT(EPOCH FROM f.auth_time)::bigint AS auth_time,
                    f.amr, f.aal
               FROM refresh_tokens rt
               JOIN refresh_token_families f ON f.id = rt.family_id
              WHERE rt.token_hash = $1",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::InvalidGrant)?;
        if row.try_get::<bool, _>("used")? {
            let family_id: Uuid = row.try_get("family_id")?;
            let session_id: Option<Uuid> = row.try_get("session_id")?;
            sqlx::query("UPDATE refresh_token_families SET revoked_at = now(), revoke_reason = 'reuse' WHERE id = $1")
                .bind(family_id)
                .execute(&self.pool)
                .await?;
            if let Some(session_id) = session_id {
                sqlx::query(
                    "UPDATE sessions
                        SET revoked_at = now(), revoke_reason = 'refresh reuse'
                      WHERE id = $1 AND revoked_at IS NULL",
                )
                .bind(session_id)
                .execute(&self.pool)
                .await?;
            }
            self.audit
                .record_denied(
                    Some(row.try_get("identity_id")?),
                    Some(row.try_get("organization_id")?),
                    "oidc.refresh.reused",
                    Some(&family_id.to_string()),
                    None,
                )
                .await
                .ok();
            return Err(ServerError::InvalidGrant);
        }
        if row.try_get::<bool, _>("expired")?
            || row.try_get::<bool, _>("revoked")?
            || row.try_get::<bool, _>("family_revoked")?
        {
            return Err(ServerError::InvalidGrant);
        }
        if row.try_get::<Uuid, _>("client_id")? != client.id {
            return Err(ServerError::InvalidGrant);
        }
        let token_id: Uuid = row.try_get("id")?;
        let family_id: Uuid = row.try_get("family_id")?;
        let session_id: Option<Uuid> = row.try_get("session_id")?;
        let session_alive: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM sessions
                 WHERE id = $1 AND revoked_at IS NULL AND absolute_expires_at > now()
             )",
        )
        .bind(session_id)
        .fetch_one(&self.pool)
        .await?;
        if !session_alive {
            return Err(ServerError::InvalidGrant);
        }
        let identity_id: Uuid = row.try_get("identity_id")?;
        let organization_id: Uuid = row.try_get("organization_id")?;
        let application = self
            .applications
            .application_by_id(client.application_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        if application.organization_id != organization_id
            || !self
                .applications
                .access_allowed(application.id, identity_id, organization_id)
                .await
                .map_err(|_| ServerError::AccessDenied)?
        {
            sqlx::query(
                "UPDATE refresh_token_families
                    SET revoked_at = now(), revoke_reason = 'access revoked'
                  WHERE id = $1 AND revoked_at IS NULL",
            )
            .bind(family_id)
            .execute(&self.pool)
            .await?;
            return Err(ServerError::InvalidGrant);
        }
        sqlx::query("UPDATE refresh_tokens SET used_at = now() WHERE id = $1")
            .bind(token_id)
            .execute(&self.pool)
            .await?;
        self.issue_tokens(
            client,
            identity_id,
            organization_id,
            &parse_scopes(&row.try_get::<String, _>("scope")?),
            None,
            row.try_get("auth_time")?,
            row.try_get("amr")?,
            row.try_get("aal")?,
            session_id,
            Some((family_id, token_id)),
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    async fn issue_tokens(
        &self,
        client: &neoid_applications::OAuthClient,
        identity_id: Uuid,
        organization_id: Uuid,
        scopes: &[String],
        nonce: Option<String>,
        auth_time: i64,
        amr: Vec<String>,
        aal: i16,
        session_id: Option<Uuid>,
        family: Option<(Uuid, Uuid)>,
        refresh: bool,
    ) -> Result<TokenResponse, ServerError> {
        let application = self
            .applications
            .application_by_id(client.application_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        let organization: (String, String) = sqlx::query_as(
            "SELECT slug, name FROM organizations WHERE id = $1 AND status = 'active'",
        )
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::AccessDenied)?;
        let profile = self.identity_profile(&identity_id.to_string()).await?;
        let wants_profile = scopes.iter().any(|scope| scope == "profile");
        let wants_email = scopes.iter().any(|scope| scope == "email");
        let wants_roles = scopes.iter().any(|scope| scope == "neoid.roles");
        let (roles, groups) = if wants_roles {
            self.authz
                .role_and_group_context(identity_id, organization_id)
                .await
                .map_err(|_| ServerError::AccessDenied)?
        } else {
            (Vec::new(), Vec::new())
        };
        let mut permissions = self
            .applications
            .permissions_for(application.id, identity_id, organization_id)
            .await
            .map_err(|_| ServerError::AccessDenied)?;
        permissions.retain(|permission| scopes.contains(permission));
        let now = unix_now();
        let now_usize = usize::try_from(now).unwrap_or(usize::MAX);
        let access_exp =
            now_usize.saturating_add(usize::try_from(client.access_token_ttl).unwrap_or(0));
        let sid = session_id.map_or_else(|| Uuid::now_v7().to_string(), |id| id.to_string());
        let access = AccessTokenClaims {
            iss: self.issuer.clone(),
            sub: identity_id.to_string(),
            aud: client.client_id.clone(),
            exp: access_exp,
            iat: now_usize,
            jti: Uuid::now_v7().to_string(),
            client_id: client.client_id.clone(),
            scope: scopes.join(" "),
            permissions: permissions.clone(),
            roles: roles.clone(),
            groups: groups.clone(),
            org: organization.0.clone(),
            org_id: organization_id.to_string(),
            amr: amr.clone(),
            aal,
            acr: format!("urn:neoid:aal{aal}"),
            sid: sid.clone(),
            auth_time: usize::try_from(auth_time).unwrap_or(now_usize),
        };
        let id_token = if scopes.iter().any(|scope| scope == "openid") {
            let id = IdTokenClaims {
                iss: self.issuer.clone(),
                sub: identity_id.to_string(),
                aud: client.client_id.clone(),
                exp: access_exp,
                iat: now_usize,
                auth_time: usize::try_from(auth_time).unwrap_or(now_usize),
                nonce,
                amr,
                aal,
                acr: access.acr.clone(),
                sid,
                name: if wants_profile { profile.0 } else { None },
                email: if wants_email { profile.1 } else { None },
                email_verified: if wants_email { profile.2 } else { None },
                locale: if wants_profile { profile.3 } else { None },
                roles,
                groups,
                org: organization.0,
                org_id: organization_id.to_string(),
            };
            Some(self.sign(&id, "JWT")?)
        } else {
            None
        };
        let refresh_token = if refresh && scopes.iter().any(|scope| scope == "offline_access") {
            let (family_id, previous_id) = if let Some((family_id, previous_id)) = family {
                (family_id, Some(previous_id))
            } else {
                let family_id = Uuid::now_v7();
                sqlx::query(
                    "INSERT INTO refresh_token_families
                        (id, client_id, identity_id, organization_id, session_id)
                     VALUES ($1, $2, $3, $4, $5)",
                )
                .bind(family_id)
                .bind(client.id)
                .bind(identity_id)
                .bind(organization_id)
                .bind(session_id)
                .execute(&self.pool)
                .await?;
                (family_id, None)
            };
            let plaintext = PlainToken::generate()?;
            let hash = token::hash(plaintext.expose());
            sqlx::query(
                "INSERT INTO refresh_tokens
                    (id, family_id, token_hash, previous_id, scope, expires_at)
                 VALUES ($1, $2, $3, $4, $5, now() + make_interval(secs => $6))",
            )
            .bind(Uuid::now_v7())
            .bind(family_id)
            .bind(hash.as_slice())
            .bind(previous_id)
            .bind(scopes.join(" "))
            .bind(f64::from(client.refresh_token_ttl))
            .execute(&self.pool)
            .await?;
            Some(plaintext.expose().to_owned())
        } else {
            None
        };
        Ok(TokenResponse {
            access_token: self.sign(&access, "at+jwt")?,
            token_type: "Bearer".to_owned(),
            expires_in: i64::from(client.access_token_ttl),
            id_token,
            refresh_token,
            scope: scopes.join(" "),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn issue_code(
        &self,
        request_id: Uuid,
        client: &neoid_applications::OAuthClient,
        session: &SessionContext,
        organization_id: Uuid,
        organization_slug: &str,
        scopes: &[String],
        nonce: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<String, ServerError> {
        let code = PlainToken::generate()?;
        let hash = token::hash(code.expose());
        sqlx::query(
            "INSERT INTO authorization_codes
                (code_hash, request_id, identity_id, organization_id, client_id,
                 redirect_uri, scope, nonce, code_challenge, code_challenge_method,
                 auth_time, amr, aal, session_id, expires_at)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, code_challenge, 'S256',
                    now(), $9, $10, $11, now() + make_interval(mins => $12::int)
               FROM authorization_requests WHERE id = $2",
        )
        .bind(hash.as_slice())
        .bind(request_id)
        .bind(session.identity_id)
        .bind(organization_id)
        .bind(client.id)
        .bind(redirect_uri)
        .bind(scopes.join(" "))
        .bind(nonce)
        .bind(&session.amr)
        .bind(session.aal)
        .bind(session.session_id)
        .bind(CODE_TTL_MINUTES)
        .execute(&self.pool)
        .await?;
        let _ = organization_slug;
        build_redirect(redirect_uri, &[("code", code.expose()), ("state", state)])
    }

    async fn identity_profile(
        &self,
        identity_id: &str,
    ) -> Result<(Option<String>, Option<String>, Option<bool>, Option<String>), ServerError> {
        let id = Uuid::parse_str(identity_id).map_err(|_| ServerError::InvalidGrant)?;
        let row = sqlx::query(
            "SELECT i.display_name, i.locale, e.email, e.verified_at IS NOT NULL AS verified
               FROM identities i
               LEFT JOIN identity_emails e ON e.identity_id = i.id AND e.is_primary
              WHERE i.id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::InvalidGrant)?;
        Ok((
            Some(row.try_get::<String, _>("display_name")?).filter(|value| !value.is_empty()),
            row.try_get("email")?,
            row.try_get("verified")?,
            Some(row.try_get::<String, _>("locale")?),
        ))
    }

    async fn verify_access_token(
        &self,
        token: &str,
        check_revocation: bool,
    ) -> Result<AccessTokenClaims, ServerError> {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.issuer.as_str()]);
        validation.validate_aud = false;
        let claims =
            jsonwebtoken::decode::<AccessTokenClaims>(token, &self.key.decoding, &validation)
                .map_err(|_| ServerError::Token)?
                .claims;
        if check_revocation {
            if let Ok(jti) = Uuid::parse_str(&claims.jti) {
                let revoked: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM access_token_revocations WHERE jti = $1)",
                )
                .bind(jti)
                .fetch_one(&self.pool)
                .await?;
                if revoked {
                    return Err(ServerError::Token);
                }
            }
            if let Ok(sid) = Uuid::parse_str(&claims.sid) {
                let alive: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM sessions
                         WHERE id = $1
                           AND revoked_at IS NULL
                           AND absolute_expires_at > now()
                     )",
                )
                .bind(sid)
                .fetch_one(&self.pool)
                .await?;
                if !alive {
                    return Err(ServerError::Token);
                }
            }
        }
        Ok(claims)
    }

    fn sign<T: Serialize>(&self, claims: &T, typ: &str) -> Result<String, ServerError> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.key.kid.clone());
        header.typ = Some(typ.to_owned());
        jsonwebtoken::encode(&header, claims, &self.key.encoding).map_err(|_| ServerError::Token)
    }

    async fn resolve_organization(
        &self,
        identity_id: Uuid,
        session_organization: Option<Uuid>,
        requested_slug: Option<&str>,
    ) -> Result<OrganizationResolution, ServerError> {
        if let Some(slug) = requested_slug {
            let row = sqlx::query(
                "SELECT o.id, o.slug, o.name
                   FROM organizations o
                   JOIN memberships m ON m.organization_id = o.id
                  WHERE o.slug = $1
                    AND o.status = 'active'
                    AND m.identity_id = $2
                    AND m.status = 'active'",
            )
            .bind(slug)
            .bind(identity_id)
            .fetch_optional(&self.pool)
            .await?;
            return row.map_or(Err(ServerError::AccessDenied), |row| {
                Ok(OrganizationResolution::One {
                    id: row.try_get("id")?,
                    slug: row.try_get("slug")?,
                    name: row.try_get("name")?,
                })
            });
        }
        if let Some(organization_id) = session_organization {
            let row = sqlx::query(
                "SELECT o.id, o.slug, o.name
                   FROM organizations o
                   JOIN memberships m ON m.organization_id = o.id
                  WHERE o.id = $1
                    AND o.status = 'active'
                    AND m.identity_id = $2
                    AND m.status = 'active'",
            )
            .bind(organization_id)
            .bind(identity_id)
            .fetch_optional(&self.pool)
            .await?;
            if let Some(row) = row {
                return Ok(OrganizationResolution::One {
                    id: row.try_get("id")?,
                    slug: row.try_get("slug")?,
                    name: row.try_get("name")?,
                });
            }
        }
        let rows = sqlx::query(
            "SELECT o.id, o.slug, o.name
               FROM organizations o
               JOIN memberships m ON m.organization_id = o.id
              WHERE m.identity_id = $1
                AND m.status = 'active'
                AND o.status = 'active'
              ORDER BY o.name",
        )
        .bind(identity_id)
        .fetch_all(&self.pool)
        .await?;
        match rows.len() {
            0 => Err(ServerError::AccessDenied),
            1 => {
                let row = &rows[0];
                Ok(OrganizationResolution::One {
                    id: row.try_get("id")?,
                    slug: row.try_get("slug")?,
                    name: row.try_get("name")?,
                })
            }
            _ => Ok(OrganizationResolution::Many(
                rows.iter()
                    .map(|row| {
                        Ok(OrganizationChoice {
                            slug: row.try_get("slug")?,
                            name: row.try_get("name")?,
                        })
                    })
                    .collect::<Result<Vec<_>, sqlx::Error>>()?,
            )),
        }
    }
}

enum OrganizationResolution {
    One {
        id: Uuid,
        slug: String,
        name: String,
    },
    Many(Vec<OrganizationChoice>),
}

fn parse_scopes(scope: &str) -> Vec<String> {
    let mut scopes: Vec<String> = scope.split_ascii_whitespace().map(str::to_owned).collect();
    scopes.sort();
    scopes.dedup();
    scopes
}

fn is_standard(scope: &str) -> bool {
    STANDARD_SCOPES.contains(&scope)
}

fn build_redirect(uri: &str, params: &[(&str, &str)]) -> Result<String, ServerError> {
    let mut target = Url::parse(uri).map_err(|_| ServerError::RedirectUri)?;
    {
        let mut query = target.query_pairs_mut();
        for (key, value) in params {
            query.append_pair(key, value);
        }
    }
    Ok(target.into())
}

async fn load_or_create_key(pool: &PgPool, master_key: &str) -> Result<SigningKey, ServerError> {
    if let Some(key) = load_key(pool, master_key).await? {
        return Ok(key);
    }
    let private = RsaPrivateKey::new(&mut OsRng, 2048).map_err(|_| ServerError::Key)?;
    let public = RsaPublicKey::from(&private);
    let private_pem = private
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|_| ServerError::Key)?;
    let kid = Uuid::now_v7();
    let public_jwk = serde_json::json!({
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid.to_string(),
        "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
        "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be())
    });
    let (ciphertext, nonce) = encrypt(master_key, private_pem.as_bytes())?;
    let inserted = sqlx::query(
        "INSERT INTO signing_keys
            (kid, public_jwk, private_key_ciphertext, private_key_nonce, status, activated_at)
         VALUES ($1, $2, $3, $4, 'current', now())
         ON CONFLICT DO NOTHING",
    )
    .bind(kid)
    .bind(&public_jwk)
    .bind(&ciphertext)
    .bind(&nonce)
    .execute(pool)
    .await?;
    if inserted.rows_affected() == 0 {
        return load_key(pool, master_key).await?.ok_or(ServerError::Key);
    }
    Ok(SigningKey {
        kid: kid.to_string(),
        encoding: EncodingKey::from_rsa_pem(private_pem.as_bytes())
            .map_err(|_| ServerError::Key)?,
        decoding: DecodingKey::from_rsa_pem(
            public
                .to_public_key_pem(LineEnding::LF)
                .map_err(|_| ServerError::Key)?
                .as_bytes(),
        )
        .map_err(|_| ServerError::Key)?,
        public_jwk,
    })
}

async fn load_key(pool: &PgPool, master_key: &str) -> Result<Option<SigningKey>, ServerError> {
    let row = sqlx::query(
        "SELECT kid, public_jwk, private_key_ciphertext, private_key_nonce
           FROM signing_keys
          WHERE status = 'current'",
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let kid: Uuid = row.try_get("kid")?;
    let public_jwk: serde_json::Value = row.try_get("public_jwk")?;
    let ciphertext: Vec<u8> = row.try_get("private_key_ciphertext")?;
    let nonce: Vec<u8> = row.try_get("private_key_nonce")?;
    let private_pem = decrypt(master_key, &ciphertext, &nonce)?;
    let private = RsaPrivateKey::from_pkcs8_pem(
        std::str::from_utf8(&private_pem).map_err(|_| ServerError::Key)?,
    )
    .map_err(|_| ServerError::Key)?;
    let public = RsaPublicKey::from(&private);
    let public_pem = public
        .to_public_key_pem(LineEnding::LF)
        .map_err(|_| ServerError::Key)?;
    Ok(Some(SigningKey {
        kid: kid.to_string(),
        encoding: EncodingKey::from_rsa_pem(&private_pem).map_err(|_| ServerError::Key)?,
        decoding: DecodingKey::from_rsa_pem(public_pem.as_bytes()).map_err(|_| ServerError::Key)?,
        public_jwk,
    }))
}

fn encryption_key(master_key: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"neoid.oidc.signing.v1");
    hasher.update(master_key.as_bytes());
    hasher.finalize().into()
}

fn encrypt(master_key: &str, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ServerError> {
    let cipher =
        Aes256Gcm::new_from_slice(&encryption_key(master_key)).map_err(|_| ServerError::Crypto)?;
    let mut nonce_bytes = [0_u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: b"neoid.oidc.key.v1",
            },
        )
        .map_err(|_| ServerError::Crypto)?;
    Ok((ciphertext, nonce_bytes.to_vec()))
}

fn decrypt(master_key: &str, ciphertext: &[u8], nonce: &[u8]) -> Result<Vec<u8>, ServerError> {
    let cipher =
        Aes256Gcm::new_from_slice(&encryption_key(master_key)).map_err(|_| ServerError::Crypto)?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: b"neoid.oidc.key.v1",
            },
        )
        .map_err(|_| ServerError::Crypto)
}

/// PKCE S256 challenge.
#[must_use]
pub fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}
