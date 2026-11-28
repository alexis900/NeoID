//! Application, OAuth client and error types.

use uuid::Uuid;

/// Application access policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessPolicy {
    /// Any active member of the organization.
    Open,
    /// Any active member of the organization (explicit policy).
    Members,
    /// Member of at least one allowed group.
    Groups,
    /// Member with at least one allowed role.
    Roles,
}

impl AccessPolicy {
    /// Database value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Members => "members",
            Self::Groups => "groups",
            Self::Roles => "roles",
        }
    }

    /// Parses a database value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "members" => Some(Self::Members),
            "groups" => Some(Self::Groups),
            "roles" => Some(Self::Roles),
            _ => None,
        }
    }
}

/// An application registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Application {
    /// Identifier.
    pub id: Uuid,
    /// Owning organization.
    pub organization_id: Uuid,
    /// Immutable slug used in scopes.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Active or disabled.
    pub status: String,
    /// Access policy.
    pub access_policy: AccessPolicy,
}

/// Client type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientType {
    /// No secret; PKCE required.
    Public,
    /// Secret stored hashed.
    Confidential,
}

impl ClientType {
    /// Database value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Confidential => "confidential",
        }
    }

    /// Parses a client value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "public" => Some(Self::Public),
            "confidential" => Some(Self::Confidential),
            _ => None,
        }
    }
}

/// Token endpoint authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenEndpointAuthMethod {
    /// Public client.
    None,
    /// Secret in the form body.
    ClientSecretPost,
    /// HTTP Basic.
    ClientSecretBasic,
}

impl TokenEndpointAuthMethod {
    /// Database value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ClientSecretPost => "client_secret_post",
            Self::ClientSecretBasic => "client_secret_basic",
        }
    }

    /// Parses a database value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "client_secret_post" => Some(Self::ClientSecretPost),
            "client_secret_basic" => Some(Self::ClientSecretBasic),
            _ => None,
        }
    }
}

/// An OAuth client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthClient {
    /// Identifier.
    pub id: Uuid,
    /// Owning application.
    pub application_id: Uuid,
    /// Public client identifier.
    pub client_id: String,
    /// Public or confidential.
    pub client_type: ClientType,
    /// Token endpoint authentication method.
    pub token_endpoint_auth_method: TokenEndpointAuthMethod,
    /// PKCE requirement.
    pub require_pkce: bool,
    /// Access token lifetime in seconds.
    pub access_token_ttl: i32,
    /// Refresh token lifetime in seconds.
    pub refresh_token_ttl: i32,
    /// Exact redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Exact post-logout URIs.
    pub post_logout_uris: Vec<String>,
    /// Allowed scopes.
    pub allowed_scopes: Vec<String>,
}

/// Created client and its one-time secret.
#[derive(Debug, Clone)]
pub struct CreatedClient {
    /// Client metadata.
    pub client: OAuthClient,
    /// Plaintext secret; only returned once for confidential clients.
    pub secret: Option<String>,
}

/// New application payload.
#[derive(Debug, Clone)]
pub struct NewApplication {
    /// Immutable slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Access policy.
    pub access_policy: AccessPolicy,
    /// Application permissions (`<slug>.*`).
    pub permissions: Vec<String>,
    /// Allowed groups for `groups` policy.
    pub allowed_groups: Vec<Uuid>,
    /// Allowed roles for `roles` policy.
    pub allowed_roles: Vec<Uuid>,
}

/// New client payload.
#[derive(Debug, Clone)]
pub struct NewClient {
    /// Application identifier.
    pub application_id: Uuid,
    /// Public client identifier.
    pub client_id: String,
    /// Public or confidential.
    pub client_type: ClientType,
    /// Exact redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Exact post-logout URIs.
    pub post_logout_uris: Vec<String>,
    /// Allowed scopes.
    pub allowed_scopes: Vec<String>,
    /// PKCE requirement.
    pub require_pkce: bool,
}

/// Application failures.
#[derive(Debug, thiserror::Error)]
pub enum ApplicationError {
    /// The application or client does not exist.
    #[error("application not found")]
    NotFound,
    /// The payload is invalid.
    #[error("invalid application: {0}")]
    Validation(&'static str),
    /// The identifier is already used.
    #[error("already exists")]
    Conflict,
    /// Secure randomness failed.
    #[error("secure randomness is unavailable")]
    Random,
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}
