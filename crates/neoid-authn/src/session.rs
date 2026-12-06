//! Server-side sessions.

use std::time::Duration;

use neoid_identity::token::{self, PlainToken};
use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;

/// Session lifetimes.
#[derive(Debug, Clone, Copy)]
pub struct SessionConfig {
    /// Idle timeout.
    pub idle: Duration,
    /// Absolute timeout.
    pub absolute: Duration,
    /// Window in which a step-up counts as recent.
    pub step_up: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            idle: Duration::from_secs(30 * 60),
            absolute: Duration::from_secs(12 * 60 * 60),
            step_up: Duration::from_secs(5 * 60),
        }
    }
}

/// Effective limits applied to a session.
#[derive(Debug, Clone, Copy)]
pub struct SessionLimits {
    /// Idle timeout in seconds.
    pub idle_seconds: u32,
    /// Absolute timeout in seconds.
    pub absolute_seconds: u32,
}

impl SessionLimits {
    /// Limits from the service configuration.
    #[must_use]
    pub fn from_config(config: &SessionConfig) -> Self {
        Self {
            idle_seconds: u32::try_from(config.idle.as_secs()).unwrap_or(u32::MAX),
            absolute_seconds: u32::try_from(config.absolute.as_secs()).unwrap_or(u32::MAX),
        }
    }
}

/// A plaintext session token. Only the mailer and the cookie see it.
#[derive(Clone)]
pub struct SessionToken(String);

impl SessionToken {
    pub(crate) fn generate() -> Result<Self, token::TokenError> {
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
#[derive(Debug, Clone)]
pub struct SessionContext {
    /// Session identifier.
    pub session_id: Uuid,
    /// Authenticated identity.
    pub identity_id: Uuid,
    /// Active organization, if selected.
    pub organization_id: Option<Uuid>,
    /// Authentication methods used: `pwd`, `totp`, `recovery`.
    pub amr: Vec<String>,
    /// Authentication assurance level: 1 without MFA, 2 with it.
    pub aal: i16,
    /// Unix timestamp when the session authenticated.
    pub auth_time: i64,
    /// Whether the last step-up is still inside the configured window.
    pub step_up_fresh: bool,
    /// Whether the session was created only to enroll a required second factor.
    pub mfa_enrollment_required: bool,
    /// Whether the active organization requires a second factor the identity
    /// already has, but this session has not presented it yet. Computed on
    /// every resolution; never stored.
    pub mfa_verification_required: bool,
}

/// A live session shown to its owner.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    /// Session identifier.
    pub id: Uuid,
    /// Source address.
    pub ip: Option<String>,
    /// Client user agent.
    pub user_agent: Option<String>,
    /// Creation time formatted for display.
    pub created_at: String,
    /// Last activity formatted for display.
    pub last_seen_at: String,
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

    /// Creates a password-only session and returns its plaintext token.
    pub async fn create(
        &self,
        identity_id: Uuid,
        ip: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<SessionToken, SessionError> {
        let limits = SessionLimits::from_config(&self.config);
        self.create_authenticated(identity_id, ip, user_agent, &["pwd"], 1, limits, false)
            .await
    }

    /// Creates a session with explicit authentication methods and assurance.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_authenticated(
        &self,
        identity_id: Uuid,
        ip: Option<&str>,
        user_agent: Option<&str>,
        amr: &[&str],
        aal: i16,
        limits: SessionLimits,
        mfa_enrollment_required: bool,
    ) -> Result<SessionToken, SessionError> {
        let mut transaction = self.pool.begin().await?;
        let token = Self::create_authenticated_in(
            &mut transaction,
            identity_id,
            ip,
            user_agent,
            amr,
            aal,
            limits,
            mfa_enrollment_required,
        )
        .await?;
        transaction.commit().await?;
        Ok(token)
    }

    /// Inserts a session inside a caller's transaction.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn create_authenticated_in(
        connection: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
        user_agent: Option<&str>,
        amr: &[&str],
        aal: i16,
        limits: SessionLimits,
        mfa_enrollment_required: bool,
    ) -> Result<SessionToken, SessionError> {
        let token = SessionToken::generate()?;
        let hash = token::hash(token.expose());
        let methods = amr
            .iter()
            .map(|method| (*method).to_owned())
            .collect::<Vec<_>>();
        sqlx::query(
            "INSERT INTO sessions
                (id, identity_id, token_hash, amr, aal, step_up_at, ip, user_agent,
                 idle_expires_at, absolute_expires_at, idle_seconds, absolute_seconds,
                 mfa_enrollment_required)
             VALUES ($1, $2, $3, $4, $5,
                     CASE WHEN $5 >= 2 THEN now() ELSE NULL END,
                     CAST($6 AS inet), $7,
                     now() + make_interval(secs => $8),
                     now() + make_interval(secs => $9),
                     $10, $11, $12)",
        )
        .bind(Uuid::now_v7())
        .bind(identity_id)
        .bind(hash.as_slice())
        .bind(methods)
        .bind(aal)
        .bind(ip)
        .bind(user_agent)
        .bind(f64::from(limits.idle_seconds))
        .bind(f64::from(limits.absolute_seconds))
        .bind(i32::try_from(limits.idle_seconds).unwrap_or(i32::MAX))
        .bind(i32::try_from(limits.absolute_seconds).unwrap_or(i32::MAX))
        .bind(mfa_enrollment_required)
        .execute(&mut *connection)
        .await?;
        Ok(token)
    }

    /// Validates a token and slides the idle deadline.
    pub async fn validate(&self, token: &str) -> Result<SessionContext, SessionError> {
        let mut transaction = self.pool.begin().await?;
        let context = self.validate_in(&mut transaction, token).await?;
        transaction.commit().await?;
        Ok(context)
    }

    async fn validate_in(
        &self,
        connection: &mut PgConnection,
        token: &str,
    ) -> Result<SessionContext, SessionError> {
        let hash = token::hash(token);
        let row = sqlx::query(
            "SELECT s.id, s.identity_id, s.organization_id, s.amr, s.aal,
                    EXTRACT(EPOCH FROM s.last_authenticated_at)::bigint AS auth_time,
                    s.mfa_enrollment_required,
                    (s.step_up_at IS NOT NULL
                     AND s.step_up_at > now() - make_interval(secs => $2))
                        AS step_up_fresh
               FROM sessions s
               JOIN identities i ON i.id = s.identity_id
              WHERE s.token_hash = $1
                AND s.revoked_at IS NULL
                AND i.status = 'active'
                AND s.idle_expires_at > now()
                AND s.absolute_expires_at > now()
              FOR UPDATE OF s",
        )
        .bind(hash.as_slice())
        .bind(self.config.step_up.as_secs_f64())
        .fetch_optional(&mut *connection)
        .await?
        .ok_or(SessionError::Invalid)?;

        let context = SessionContext {
            session_id: row.try_get("id")?,
            identity_id: row.try_get("identity_id")?,
            organization_id: row.try_get("organization_id")?,
            amr: row.try_get("amr")?,
            aal: row.try_get("aal")?,
            auth_time: row.try_get("auth_time")?,
            step_up_fresh: row.try_get("step_up_fresh")?,
            mfa_enrollment_required: row.try_get("mfa_enrollment_required")?,
            mfa_verification_required: false,
        };

        sqlx::query(
            "UPDATE sessions
                SET last_seen_at = now(),
                    idle_expires_at = LEAST(
                        now() + make_interval(secs => idle_seconds),
                        absolute_expires_at
                    )
              WHERE id = $1",
        )
        .bind(context.session_id)
        .execute(&mut *connection)
        .await?;

        Ok(context)
    }

    /// Applies a step-up and rotates the token in one compare-and-swap.
    ///
    /// The elevation is bound to the presented token: if another request has
    /// rotated it in the meantime, this update matches no row and fails closed.
    pub async fn elevate_and_rotate(
        &self,
        token: &str,
        method: &str,
    ) -> Result<SessionToken, SessionError> {
        let mut transaction = self.pool.begin().await?;
        let next = self
            .elevate_and_rotate_in(&mut transaction, token, method)
            .await?;
        transaction.commit().await?;
        Ok(next)
    }

    /// Applies a step-up and rotates the token inside a caller's transaction.
    pub async fn elevate_and_rotate_in(
        &self,
        connection: &mut PgConnection,
        token: &str,
        method: &str,
    ) -> Result<SessionToken, SessionError> {
        let hash = token::hash(token);
        let next = SessionToken::generate()?;
        let next_hash = token::hash(next.expose());
        let updated = sqlx::query(
            "UPDATE sessions
                SET step_up_at = now(),
                    last_authenticated_at = now(),
                    aal = GREATEST(aal, 2),
                    amr = CASE WHEN $3 = ANY(amr)
                               THEN amr ELSE array_append(amr, $3) END,
                    token_hash = $2
              WHERE token_hash = $1
                AND revoked_at IS NULL
                AND idle_expires_at > now()
                AND absolute_expires_at > now()",
        )
        .bind(hash.as_slice())
        .bind(next_hash.as_slice())
        .bind(method)
        .execute(&mut *connection)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(SessionError::Invalid);
        }
        Ok(next)
    }

    /// Marks a session as elevated by a freshly enrolled factor and rotates its
    /// token in one compare-and-swap.
    ///
    /// Used by TOTP and WebAuthn enrollment when the active tenant required a
    /// new factor: the restricted session becomes `aal = 2` and its old token
    /// stops working, so a stolen cookie cannot keep the enrollment limitation.
    pub async fn rotate_after_factor_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        token: &str,
        method: &str,
    ) -> Result<SessionToken, SessionError> {
        let hash = token::hash(token);
        let next = SessionToken::generate()?;
        let next_hash = token::hash(next.expose());
        let updated = sqlx::query(
            "UPDATE sessions
                SET mfa_enrollment_required = false,
                    aal = GREATEST(aal, 2),
                    step_up_at = now(),
                    last_authenticated_at = now(),
                    token_hash = $3,
                    amr = CASE WHEN $4 = ANY(amr)
                               THEN amr ELSE array_append(amr, $4) END
              WHERE identity_id = $1 AND token_hash = $2 AND revoked_at IS NULL",
        )
        .bind(identity_id)
        .bind(hash.as_slice())
        .bind(next_hash.as_slice())
        .bind(method)
        .execute(&mut *connection)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(SessionError::Invalid);
        }
        Ok(next)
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

    /// Lists the live sessions of an identity, most recent first.
    pub async fn list(&self, identity_id: Uuid) -> Result<Vec<SessionInfo>, SessionError> {
        let rows = sqlx::query(
            "SELECT id, host(ip) AS ip, user_agent,
                    to_char(created_at, 'YYYY-MM-DD HH24:MI') AS created_at,
                    to_char(last_seen_at, 'YYYY-MM-DD HH24:MI') AS last_seen_at
               FROM sessions
              WHERE identity_id = $1
                AND revoked_at IS NULL
                AND idle_expires_at > now()
                AND absolute_expires_at > now()
              ORDER BY last_seen_at DESC",
        )
        .bind(identity_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(SessionInfo {
                    id: row.try_get("id")?,
                    ip: row.try_get("ip")?,
                    user_agent: row.try_get("user_agent")?,
                    created_at: row.try_get("created_at")?,
                    last_seen_at: row.try_get("last_seen_at")?,
                })
            })
            .collect()
    }

    /// Revokes one session owned by the identity.
    pub async fn revoke_id(
        &self,
        identity_id: Uuid,
        session_id: Uuid,
    ) -> Result<bool, SessionError> {
        let updated = sqlx::query(
            "UPDATE sessions
                SET revoked_at = now(), revoke_reason = 'user requested'
              WHERE id = $1 AND identity_id = $2 AND revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(identity_id)
        .execute(&self.pool)
        .await?;
        Ok(updated.rows_affected() > 0)
    }

    /// Revokes every live session of an identity.
    pub async fn revoke_all(&self, identity_id: Uuid, reason: &str) -> Result<u64, SessionError> {
        let mut connection = self.pool.acquire().await?;
        self.revoke_all_in(&mut connection, identity_id, reason)
            .await
    }

    /// Revokes every live session inside a caller's transaction.
    pub async fn revoke_all_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
        reason: &str,
    ) -> Result<u64, SessionError> {
        let updated = sqlx::query(
            "UPDATE sessions
                SET revoked_at = now(), revoke_reason = $2
              WHERE identity_id = $1 AND revoked_at IS NULL",
        )
        .bind(identity_id)
        .bind(reason)
        .execute(&mut *transaction)
        .await?;
        Ok(updated.rows_affected())
    }

    /// Rotates the token, sets the active organization and tightens limits.
    ///
    /// The rotation is a single transaction: the token row is locked, limits
    /// are tightened, and the new token hash, organization and enrollment flag
    /// are written together. A concurrent rotation with the same token fails
    /// closed because the `WHERE token_hash` predicate no longer matches.
    pub async fn rotate_with_organization(
        &self,
        token: &str,
        organization_id: Uuid,
        limits: SessionLimits,
        mfa_enrollment_required: bool,
    ) -> Result<SessionToken, SessionError> {
        let mut transaction = self.pool.begin().await?;
        let context = self.validate_in(&mut transaction, token).await?;
        self.apply_limits_in(&mut transaction, context.session_id, limits)
            .await?;
        let next = SessionToken::generate()?;
        let hash = token::hash(next.expose());
        let updated = sqlx::query(
            "UPDATE sessions
                SET token_hash = $2, organization_id = $3, mfa_enrollment_required = $4
              WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(context.session_id)
        .bind(hash.as_slice())
        .bind(organization_id)
        .bind(mfa_enrollment_required)
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(SessionError::Invalid);
        }
        transaction.commit().await?;
        Ok(next)
    }

    async fn apply_limits_in(
        &self,
        connection: &mut PgConnection,
        session_id: Uuid,
        limits: SessionLimits,
    ) -> Result<(), SessionError> {
        sqlx::query(
            "UPDATE sessions s
                SET idle_seconds = LEAST(s.idle_seconds, $2),
                    absolute_seconds = LEAST(s.absolute_seconds, $3),
                    absolute_expires_at = LEAST(
                        s.absolute_expires_at,
                        now() + make_interval(secs => $3)
                    ),
                    idle_expires_at = LEAST(
                        s.idle_expires_at,
                        now() + make_interval(secs => $2),
                        LEAST(s.absolute_expires_at, now() + make_interval(secs => $3))
                    )
              WHERE s.id = $1 AND s.revoked_at IS NULL",
        )
        .bind(session_id)
        .bind(i32::try_from(limits.idle_seconds).unwrap_or(i32::MAX))
        .bind(i32::try_from(limits.absolute_seconds).unwrap_or(i32::MAX))
        .execute(&mut *connection)
        .await?;
        Ok(())
    }

    /// Consumes a fresh step-up inside a caller's transaction.
    ///
    /// Returns `false` when the session is gone or the step-up is no longer
    /// fresh. On success it clears `step_up_at`, so a second concurrent
    /// request cannot reuse the same elevation.
    pub(crate) async fn consume_step_up_in(
        &self,
        connection: &mut PgConnection,
        session_id: Uuid,
    ) -> Result<bool, SessionError> {
        let updated = sqlx::query(
            "UPDATE sessions
                SET step_up_at = NULL
              WHERE id = $1
                AND revoked_at IS NULL
                AND aal >= 2
                AND step_up_at IS NOT NULL
                AND step_up_at > now() - make_interval(secs => $2)",
        )
        .bind(session_id)
        .bind(self.config.step_up.as_secs_f64())
        .execute(&mut *connection)
        .await?;
        Ok(updated.rows_affected() == 1)
    }
}
