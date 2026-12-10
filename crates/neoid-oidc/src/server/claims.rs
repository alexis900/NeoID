//! OIDC/OAuth request, response and token claim types.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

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
    /// Optional `consent`, `login` or `none`.
    pub prompt: Option<String>,
    /// Maximum age of the authentication in seconds.
    pub max_age: Option<i64>,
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
    /// The user must authenticate again (`prompt=login` or `max_age`).
    LoginRequired,
}

/// Consent screen data.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ConsentInfo {
    /// Client display name.
    pub client_name: String,
    /// Organization the request will issue for.
    pub organization_id: Uuid,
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
    /// Profile image URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
    /// Organization slug.
    pub org: String,
    /// Organization id.
    pub org_id: String,
    /// Application permissions: the effective set with `neoid.permissions`,
    /// otherwise only the explicitly requested permission scopes.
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
    /// Application permissions: the effective set with `neoid.permissions`,
    /// otherwise only the explicitly requested permission scopes.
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
    /// Profile image URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub picture: Option<String>,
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
