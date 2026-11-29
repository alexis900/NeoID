//! OIDC/OAuth errors.

use neoid_identity::token;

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
    /// Master key material for a stored generation is unavailable.
    #[error(transparent)]
    KeyRing(#[from] neoid_core::crypto::CryptoError),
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
    /// Audit append failed for a critical security event.
    #[error(transparent)]
    Audit(#[from] neoid_audit::AuditError),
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
            Self::Crypto
            | Self::Key
            | Self::KeyRing(_)
            | Self::Token
            | Self::Database(_)
            | Self::Random(_)
            | Self::Audit(_) => "server_error",
        }
    }
}
