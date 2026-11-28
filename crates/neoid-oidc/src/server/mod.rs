//! PostgreSQL-backed OpenID Provider and OAuth 2.0 authorization server.

mod authorize;
mod claims;
mod error;
mod helpers;
mod keys;
mod revoke;
mod token;

pub use claims::{
    AccessTokenClaims, AuthorizeInput, AuthorizeOutcome, ConsentInfo, IdTokenClaims,
    OrganizationChoice, TokenRequest, TokenResponse, UserInfo,
};
pub use error::ServerError;

use std::sync::Arc;

use jsonwebtoken::{Algorithm, Header, Validation};
use neoid_applications::{ApplicationService, ClientType};
use neoid_audit::AuditService;
use neoid_authn::SessionContext;
use neoid_authz::AuthorizationService;
use serde::Serialize;
use sqlx::{PgPool, Row as _};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use helpers::{build_redirect, code_challenge, is_standard, parse_scopes, unix_now};
use keys::{SigningKey, load_or_create_key};

const CODE_TTL_MINUTES: i64 = 1;
const REQUEST_TTL_MINUTES: i64 = 10;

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

    pub(super) async fn identity_profile(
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

    pub(super) fn sign<T: Serialize>(&self, claims: &T, typ: &str) -> Result<String, ServerError> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.key.kid.clone());
        header.typ = Some(typ.to_owned());
        jsonwebtoken::encode(&header, claims, &self.key.encoding).map_err(|_| ServerError::Token)
    }

    pub(super) async fn resolve_organization(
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

pub(super) enum OrganizationResolution {
    One {
        id: Uuid,
        slug: String,
        name: String,
    },
    Many(Vec<OrganizationChoice>),
}
