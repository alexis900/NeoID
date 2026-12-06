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

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, RwLock};

use jsonwebtoken::{Algorithm, Header, Validation};
use neoid_applications::{ApplicationService, ClientType};
use neoid_audit::AuditService;
use neoid_authn::SessionContext;
use neoid_authz::AuthorizationService;
use neoid_core::crypto::MasterKeyRing;
use serde::Serialize;
use sqlx::{PgPool, Row as _};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use helpers::{build_redirect, code_challenge, is_standard, parse_scopes, unix_now};
use keys::{KeySet, SigningKey, load_keys};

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
    keys: Arc<RwLock<KeySet>>,
    ring: MasterKeyRing,
    last_refresh: Arc<AtomicI64>,
}

impl OidcService {
    /// Loads or creates the signing key and builds the service.
    pub async fn new(
        pool: PgPool,
        issuer: impl Into<String>,
        ring: MasterKeyRing,
        applications: ApplicationService,
        authz: AuthorizationService,
    ) -> Result<Self, ServerError> {
        let keys = load_keys(&pool, &ring).await?;
        Ok(Self {
            pool: pool.clone(),
            issuer: issuer.into().trim_end_matches('/').to_owned(),
            applications,
            authz,
            audit: AuditService::new(pool),
            keys: Arc::new(RwLock::new(keys)),
            ring,
            last_refresh: Arc::new(AtomicI64::new(unix_now())),
        })
    }

    async fn refresh_keys(&self, force: bool) -> Result<(), ServerError> {
        let now = unix_now();
        if !force && now.saturating_sub(self.last_refresh.load(Ordering::Relaxed)) < 5 {
            return Ok(());
        }
        let loaded = load_keys(&self.pool, &self.ring).await?;
        *self
            .keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = loaded;
        self.last_refresh.store(now, Ordering::Relaxed);
        Ok(())
    }

    /// Forces a key reload from PostgreSQL.
    pub async fn reload_keys(&self) -> Result<(), ServerError> {
        self.refresh_keys(true).await
    }

    /// Rotates signing keys and reloads the current key set.
    pub async fn rotate_keys(&self) -> Result<(), ServerError> {
        keys::rotate_keys(&self.pool, &self.ring).await?;
        self.reload_keys().await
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
            "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid", "email", "email_verified", "name", "picture", "locale", "org", "org_id", "roles", "groups", "permissions"]
        })
    }

    /// Public JWKS.
    pub async fn jwks(&self) -> serde_json::Value {
        let _ = self.refresh_keys(false).await;
        let keys = self
            .keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        serde_json::json!({ "keys": keys.public })
    }

    pub(super) async fn identity_profile(
        &self,
        identity_id: &str,
    ) -> Result<
        (
            Option<String>,
            Option<String>,
            Option<bool>,
            Option<String>,
            Option<String>,
        ),
        ServerError,
    > {
        let id = Uuid::parse_str(identity_id).map_err(|_| ServerError::InvalidGrant)?;
        let row = sqlx::query(
            "SELECT i.display_name, i.locale, i.avatar_token,
                    e.email, e.verified_at IS NOT NULL AS verified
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
            row.try_get("avatar_token")?,
        ))
    }

    /// Absolute URL of an avatar, served by the issuer.
    pub(super) fn avatar_url(&self, token: &str) -> String {
        format!("{}/avatars/{token}", self.issuer.trim_end_matches('/'))
    }

    pub(super) fn sign<T: Serialize>(&self, claims: &T, typ: &str) -> Result<String, ServerError> {
        let keys = self
            .keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(keys.current.kid.clone());
        header.typ = Some(typ.to_owned());
        jsonwebtoken::encode(&header, claims, &keys.current.encoding)
            .map_err(|_| ServerError::Token)
    }

    pub(super) fn verification_key(&self, token: &str) -> Result<SigningKey, ServerError> {
        let header = jsonwebtoken::decode_header(token).map_err(|_| ServerError::Token)?;
        let keys = self
            .keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        keys.verification_key(header.kid.as_deref())
            .cloned()
            .ok_or(ServerError::Token)
    }

    /// Returns the organization the authorization flow will actually use.
    ///
    /// The caller uses it to enforce tenant policy with the same resolution as
    /// `authorize`, including the single-membership fallback when the session
    /// has no active organization.
    pub async fn authorization_organization(
        &self,
        identity_id: Uuid,
        session_organization: Option<Uuid>,
        requested_slug: Option<&str>,
    ) -> Result<Option<Uuid>, ServerError> {
        match self
            .resolve_organization(identity_id, session_organization, requested_slug)
            .await
        {
            Ok(OrganizationResolution::One { id, .. }) => Ok(Some(id)),
            Ok(OrganizationResolution::Many(_)) | Err(ServerError::AccessDenied) => Ok(None),
            Err(error) => Err(error),
        }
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

/// Rotates the signing key material. This does not change the master key.
pub async fn rotate_signing_keys(pool: PgPool, ring: MasterKeyRing) -> Result<(), ServerError> {
    keys::rotate_keys(&pool, &ring).await
}

/// Re-encrypts stored signing keys with the active master key, or with the
/// previous one when `target_version` asks for a reverse migration.
pub async fn reencrypt_signing_keys(
    pool: PgPool,
    ring: MasterKeyRing,
    target_version: Option<i16>,
) -> Result<u64, ServerError> {
    keys::reencrypt_keys(&pool, &ring, target_version).await
}

/// Verifies that every signing key decrypts and matches its published JWK.
pub async fn verify_signing_keys(pool: PgPool, ring: MasterKeyRing) -> Result<u64, ServerError> {
    keys::verify_keys(&pool, &ring).await
}
