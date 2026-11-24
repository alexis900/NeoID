//! Server-side sessions.

use std::time::Duration;

use neoid_identity::token::{self, PlainToken};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

/// Session lifetimes.
#[derive(Debug, Clone, Copy)]
pub struct SessionConfig {
    /// Idle timeout.
    pub idle: Duration,
    /// Absolute timeout.
    pub absolute: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(30 * 60),
            absolute: Duration::from_secs(12 * 60 * 60),
        }
    }
}

/// A plaintext session token. Only the mailer and the cookie see it.
#[derive(Clone)]
pub struct SessionToken(String);

impl SessionToken {
    fn generate() -> Result<Self, token::TokenError> {
        PlainToken::generate().map(|plain| Self(plain.expose().to_owned()))
    }

    /// Borrows the token for the cookie.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SessionToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SessionToken(***)")
    }
}

/// Validated session data.
#[derive(Debug, Clone, Copy)]
pub struct SessionContext {
    /// Session identifier.
    pub session_id: Uuid,
    /// Authenticated identity.
    pub identity_id: Uuid,
    /// Active organization, if selected.
    pub organization_id: Option<Uuid>,
}

/// Session failures.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// Unknown, expired or revoked session.
    #[error("invalid session")]
    Invalid,
    /// Secure randomness failed.
    #[error(transparent)]
    Token(#[from] token::TokenError),
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Session persistence.
#[derive(Clone)]
pub struct SessionService {
    pool: PgPool,
    config: SessionConfig,
}

impl SessionService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool, config: SessionConfig) -> Self {
        Self { pool, config }
    }

    /// Creates a session and returns its plaintext token.
    pub async fn create(
        &self,
        identity_id: Uuid,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<SessionToken, SessionError> {
        let token = SessionToken::generate()?;
        let hash = token::hash(token.expose());
        sqlx::query(
            "INSERT INTO sessions
                (id, identity_id, token_hash, ip, user_agent,
                 idle_expires_at, absolute_expires_at)
             VALUES ($1, $2, $3, CAST($4 AS inet), $5,
                     now() + make_interval(secs => $6),
                     now() + make_interval(secs => $7))",
        )
        .bind(Uuid::now_v7())
        .bind(identity_id)
        .bind(hash.as_slice())
        .bind(ip)
        .bind(user_agent)
        .bind(self.config.idle.as_secs_f64())
        .bind(self.config.absolute.as_secs_f64())
        .execute(&self.pool)
        .await?;
        Ok(token)
    }

    /// Validates a token and slides the idle deadline.
    pub async fn validate(&self, token: &str) -> Result<SessionContext, SessionError> {
        let hash = token::hash(token);
        let mut transaction = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT id, identity_id, organization_id
               FROM sessions
              WHERE token_hash = $1
                AND revoked_at IS NULL
                AND idle_expires_at > now()
                AND absolute_expires_at > now()
              FOR UPDATE",
        )
        .bind(hash.as_slice())
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(SessionError::Invalid)?;

        let context = SessionContext {
            session_id: row.try_get("id")?,
            identity_id: row.try_get("identity_id")?,
            organization_id: row.try_get("organization_id")?,
        };

        sqlx::query(
            "UPDATE sessions
                SET last_seen_at = now(),
                    idle_expires_at = LEAST(
                        now() + make_interval(secs => $2),
                        absolute_expires_at
                    )
              WHERE id = $1",
        )
        .bind(context.session_id)
        .bind(self.config.idle.as_secs_f64())
        .execute(&mut *transaction)
        .await?;

        transaction.commit().await?;
        Ok(context)
    }

    /// Revokes one session by token.
    pub async fn revoke(&self, token: &str, reason: &str) -> Result<bool, SessionError> {
        let hash = token::hash(token);
        let updated = sqlx::query(
            "UPDATE sessions
                SET revoked_at = now(), revoke_reason = $2
              WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(hash.as_slice())
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(updated.rows_affected() > 0)
    }

    /// Revokes every live session of an identity.
    pub async fn revoke_all(&self, identity_id: Uuid, reason: &str) -> Result<u64, SessionError> {
        let updated = sqlx::query(
            "UPDATE sessions
                SET revoked_at = now(), revoke_reason = $2
              WHERE identity_id = $1 AND revoked_at IS NULL",
        )
        .bind(identity_id)
        .bind(reason)
        .execute(&self.pool)
        .await?;
        Ok(updated.rows_affected())
    }

    /// Rotates the token while preserving the session and its organization.
    pub async fn rotate(&self, token: &str) -> Result<SessionToken, SessionError> {
        let context = self.validate(token).await?;
        self.rotate_context(context, context.organization_id)
            .await
    }

    /// Rotates the token and sets the active organization.
    pub async fn rotate_with_organization(
        &self,
        token: &str,
        organization_id: Uuid,
    ) -> Result<SessionToken, SessionError> {
        let context = self.validate(token).await?;
        self.rotate_context(context, Some(organization_id)).await
    }

    async fn rotate_context(
        &self,
        context: SessionContext,
        organization_id: Option<Uuid>,
    ) -> Result<SessionToken, SessionError> {
        let next = SessionToken::generate()?;
        let hash = token::hash(next.expose());
        sqlx::query(
            "UPDATE sessions
                SET token_hash = $2, organization_id = $3
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(context.session_id)
        .bind(hash.as_slice())
        .bind(organization_id)
        .execute(&self.pool)
        .await?;
        Ok(next)
    }
}
