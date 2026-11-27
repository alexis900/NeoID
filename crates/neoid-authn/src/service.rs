//! Login, password reset and organization switching.

use std::sync::Arc;
use std::time::{Duration, Instant};

use neoid_identity::email::EmailAddress;
use neoid_identity::mailer::{DiscardingMailer, Mailer, MailerError};
use neoid_identity::token::{self, PlainToken};
use neoid_organizations::{MembershipError, MembershipService};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::password::{self, PasswordPolicy};
use crate::session::{SessionConfig, SessionError, SessionService, SessionToken};
use crate::throttle::{Throttle, ThrottleConfig};

const RESET_TTL_SECONDS: f64 = 30.0 * 60.0;

/// Login result.
#[derive(Debug)]
pub struct Login {
    /// Plaintext session token for the cookie.
    pub token: SessionToken,
    /// Authenticated identity.
    pub identity_id: Uuid,
}

/// Authentication failures.
#[derive(Debug, thiserror::Error)]
pub enum AuthnError {
    /// Wrong email or password, expired session or unknown token.
    #[error("invalid credentials")]
    InvalidCredentials,
    /// A throttle lock is active.
    #[error("too many attempts")]
    Locked(Duration),
    /// The candidate password violates the policy.
    #[error("weak password: {0}")]
    WeakPassword(&'static str),
    /// The identity is not allowed to authenticate.
    #[error("identity is not active")]
    Inactive,
    /// The identity is not an active member of the organization.
    #[error(transparent)]
    Tenant(#[from] MembershipError),
    /// Randomness failed.
    #[error(transparent)]
    Token(#[from] token::TokenError),
    /// Email delivery failed.
    #[error(transparent)]
    Mailer(#[from] MailerError),
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

impl From<SessionError> for AuthnError {
    fn from(error: SessionError) -> Self {
        match error {
            SessionError::Invalid => Self::InvalidCredentials,
            SessionError::Token(error) => Self::Token(error),
            SessionError::Database(error) => Self::Database(error),
        }
    }
}

/// Authentication use cases.
#[derive(Clone)]
pub struct AuthnService {
    pool: PgPool,
    sessions: SessionService,
    throttle: Arc<Throttle>,
    reset_throttle: Arc<Throttle>,
    membership: MembershipService,
    mailer: Arc<dyn Mailer>,
    dummy_hash: String,
}

impl AuthnService {
    /// Builds the service and one dummy hash for unknown users.
    #[must_use]
    pub fn new(
        pool: PgPool,
        mailer: Arc<dyn Mailer>,
        sessions: SessionConfig,
        throttle: ThrottleConfig,
    ) -> Self {
        let dummy_hash = password::hash("dummy-password-for-timing").expect("dummy hash");
        let membership = MembershipService::new(pool.clone(), Arc::new(DiscardingMailer));
        Self {
            pool: pool.clone(),
            sessions: SessionService::new(pool, sessions),
            throttle: Arc::new(Throttle::new(throttle)),
            reset_throttle: Arc::new(Throttle::new(ThrottleConfig::default())),
            membership,
            mailer,
            dummy_hash,
        }
    }

    /// Authenticates an email and password.
    pub async fn login(
        &self,
        email: &EmailAddress,
        password: &str,
        ip: Option<&str>,
    ) -> Result<Login, AuthnError> {
        let now = Instant::now();
        let account = email.normalized();
        let ip_key = ip.unwrap_or("unknown");
        if let Err(retry_after) = self.throttle.check(account, ip_key, now) {
            return Err(AuthnError::Locked(retry_after));
        }

        let row = sqlx::query(
            "SELECT i.id, i.display_name, i.status, c.password_hash
               FROM identity_emails e
               JOIN identities i ON i.id = e.identity_id
               LEFT JOIN password_credentials c ON c.identity_id = i.id
              WHERE e.email_normalized = $1
                AND e.verified_at IS NOT NULL
              LIMIT 1",
        )
        .bind(account)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            let _ = password::verify(&self.dummy_hash, password);
            self.throttle.record_failure(account, ip_key, now);
            return Err(AuthnError::InvalidCredentials);
        };

        let identity_id: Uuid = row.try_get("id")?;
        let status: String = row.try_get("status")?;
        let stored: Option<String> = row.try_get("password_hash")?;
        let Some(stored) = stored else {
            let _ = password::verify(&self.dummy_hash, password);
            self.throttle.record_failure(account, ip_key, now);
            return Err(AuthnError::InvalidCredentials);
        };

        if !password::verify(&stored, password) {
            self.throttle.record_failure(account, ip_key, now);
            return Err(AuthnError::InvalidCredentials);
        }
        if status != "active" {
            return Err(AuthnError::Inactive);
        }

        if let Some(rehashed) = password::rehash_if_needed(&stored, password) {
            sqlx::query(
                "UPDATE password_credentials
                    SET password_hash = $2, params_version = params_version + 1, updated_at = now()
                  WHERE identity_id = $1",
            )
            .bind(identity_id)
            .bind(rehashed)
            .execute(&self.pool)
            .await?;
        }

        self.throttle.record_success(account);
        let token = self.sessions.create(identity_id, ip, None).await?;
        self.notify_new_login(identity_id, ip).await;
        Ok(Login { token, identity_id })
    }

    /// Sends a notice when the identity signs in from a different address.
    async fn notify_new_login(&self, identity_id: Uuid, ip: Option<&str>) {
        let previous: Option<String> =
            sqlx::query_scalar("SELECT last_login_ip FROM identities WHERE id = $1")
                .bind(identity_id)
                .fetch_one(&self.pool)
                .await
                .unwrap_or(None);
        if let Some(ip) = ip
            && previous.as_deref() != Some(ip)
        {
            self.send_security_notice(
                identity_id,
                "Nuevo inicio de sesión en NeoID",
                format!(
                    "Se ha iniciado sesión en tu cuenta desde la dirección IP {ip}.\n\n\
                     Si no has sido tú, cambia tu contraseña y revisa tus sesiones.\n"
                ),
            )
            .await;
        }
        if let Err(error) = sqlx::query(
            "UPDATE identities SET last_login_ip = $2, last_login_at = now() WHERE id = $1",
        )
        .bind(identity_id)
        .bind(ip)
        .execute(&self.pool)
        .await
        {
            tracing::error!(%error, "cannot record the last login");
        }
    }

    /// Delivers a security notice when the identity has them enabled.
    async fn send_security_notice(&self, identity_id: Uuid, subject: &str, body: String) {
        let row = sqlx::query(
            "SELECT e.email, i.notify_security_email
               FROM identities i
               JOIN identity_emails e ON e.identity_id = i.id AND e.is_primary
              WHERE i.id = $1",
        )
        .bind(identity_id)
        .fetch_optional(&self.pool)
        .await;
        let Ok(Some(row)) = row else {
            return;
        };
        if !row.try_get("notify_security_email").unwrap_or(false) {
            return;
        }
        let Ok(email) = row.try_get::<String, _>("email") else {
            return;
        };
        let mailer = Arc::clone(&self.mailer);
        let subject = subject.to_owned();
        tokio::task::spawn_blocking(move || {
            if let Err(error) = mailer.send_security_notice(&email, &subject, &body) {
                tracing::error!(%error, "cannot send security notice");
            }
        });
    }

    /// Changes the password after verifying the current one and revokes every session.
    pub async fn change_password(
        &self,
        identity_id: Uuid,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), AuthnError> {
        let row = sqlx::query(
            "SELECT c.password_hash, i.display_name, e.email
               FROM password_credentials c
               JOIN identities i ON i.id = c.identity_id
               JOIN identity_emails e ON e.identity_id = i.id AND e.is_primary
              WHERE c.identity_id = $1",
        )
        .bind(identity_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthnError::InvalidCredentials)?;

        let stored: String = row.try_get("password_hash")?;
        let display_name: String = row.try_get("display_name")?;
        let email: String = row.try_get("email")?;
        if !password::verify(&stored, current_password) {
            return Err(AuthnError::InvalidCredentials);
        }
        PasswordPolicy::default()
            .validate(new_password, &email, &display_name)
            .map_err(AuthnError::WeakPassword)?;
        let phc =
            password::hash(new_password).map_err(|_| AuthnError::WeakPassword("hash failed"))?;
        sqlx::query(
            "UPDATE password_credentials
                SET password_hash = $2, params_version = params_version + 1, updated_at = now()
              WHERE identity_id = $1",
        )
        .bind(identity_id)
        .bind(phc)
        .execute(&self.pool)
        .await?;
        self.sessions
            .revoke_all(identity_id, "password changed")
            .await?;
        self.send_security_notice(
            identity_id,
            "Contraseña cambiada en NeoID",
            "La contraseña de tu cuenta se ha cambiado y se han cerrado las demás sesiones.\n\n\
             Si no has sido tú, contacta con el administrador.\n"
                .to_owned(),
        )
        .await;
        Ok(())
    }

    /// Revokes the session behind a token.
    pub async fn logout(&self, token: &str) -> Result<(), AuthnError> {
        self.sessions.revoke(token, "logout").await?;
        Ok(())
    }

    /// Revokes every session of an identity.
    pub async fn revoke_all(&self, identity_id: Uuid) -> Result<u64, AuthnError> {
        Ok(self
            .sessions
            .revoke_all(identity_id, "user requested")
            .await?)
    }

    /// Validates a session token.
    pub async fn session(&self, token: &str) -> Result<crate::session::SessionContext, AuthnError> {
        Ok(self.sessions.validate(token).await?)
    }

    /// Changes the active organization and rotates the token.
    pub async fn switch_organization(
        &self,
        token: &str,
        organization_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<SessionToken, AuthnError> {
        let session = self.sessions.validate(token).await?;
        self.membership
            .resolve_tenant(session.identity_id, organization_id, request_id)
            .await?;
        Ok(self
            .sessions
            .rotate_with_organization(token, organization_id)
            .await?)
    }

    /// Requests a password reset. Always succeeds to avoid enumeration.
    pub async fn request_password_reset(
        &self,
        email: &EmailAddress,
        ip: Option<&str>,
    ) -> Result<(), AuthnError> {
        let now = Instant::now();
        let ip_key = ip.unwrap_or("unknown");
        if self
            .reset_throttle
            .check(email.normalized(), ip_key, now)
            .is_err()
        {
            // Same response as a real request: never reveal throttling.
            return Ok(());
        }
        self.reset_throttle
            .record_failure(email.normalized(), ip_key, now);

        let identity: Option<Uuid> = sqlx::query_scalar(
            "SELECT identity_id FROM identity_emails
              WHERE email_normalized = $1 AND verified_at IS NOT NULL",
        )
        .bind(email.normalized())
        .fetch_optional(&self.pool)
        .await?;
        let Some(identity_id) = identity else {
            return Ok(());
        };

        let plaintext = PlainToken::generate()?;
        let hash = token::hash(plaintext.expose());
        sqlx::query(
            "INSERT INTO email_tokens
                (id, identity_id, purpose, token_hash, email, expires_at)
             VALUES ($1, $2, 'reset_password', $3, $4,
                     now() + make_interval(secs => $5))",
        )
        .bind(Uuid::now_v7())
        .bind(identity_id)
        .bind(hash.as_slice())
        .bind(email.normalized())
        .bind(RESET_TTL_SECONDS)
        .execute(&self.pool)
        .await?;

        let mailer = Arc::clone(&self.mailer);
        let to = email.original().to_owned();
        let token = plaintext.expose().to_owned();
        // Detached: SMTP latency must not reveal whether the account exists.
        tokio::task::spawn_blocking(move || {
            if let Err(error) = mailer.send_password_reset(&to, &token) {
                tracing::error!(%error, "cannot send password reset email");
            }
        });
        Ok(())
    }

    /// Consumes a reset token, changes the password and revokes sessions.
    pub async fn confirm_password_reset(
        &self,
        reset_token: &str,
        new_password: &str,
    ) -> Result<(), AuthnError> {
        let hash = token::hash(reset_token);
        let mut transaction = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT t.id, t.identity_id, i.display_name, t.email
               FROM email_tokens t
               JOIN identities i ON i.id = t.identity_id
              WHERE t.token_hash = $1
                AND t.purpose = 'reset_password'
                AND t.used_at IS NULL
                AND t.expires_at > now()
              FOR UPDATE",
        )
        .bind(hash.as_slice())
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(AuthnError::InvalidCredentials)?;

        let token_id: Uuid = row.try_get("id")?;
        let identity_id: Uuid = row.try_get("identity_id")?;
        let display_name: String = row.try_get("display_name")?;
        let email: String = row.try_get("email")?;

        PasswordPolicy::default()
            .validate(new_password, &email, &display_name)
            .map_err(AuthnError::WeakPassword)?;
        let phc =
            password::hash(new_password).map_err(|_| AuthnError::WeakPassword("hash failed"))?;

        sqlx::query(
            "INSERT INTO password_credentials (identity_id, password_hash)
             VALUES ($1, $2)
             ON CONFLICT (identity_id) DO UPDATE
                SET password_hash = EXCLUDED.password_hash,
                    params_version = password_credentials.params_version + 1,
                    updated_at = now()",
        )
        .bind(identity_id)
        .bind(phc)
        .execute(&mut *transaction)
        .await?;

        sqlx::query("UPDATE email_tokens SET used_at = now() WHERE id = $1")
            .bind(token_id)
            .execute(&mut *transaction)
            .await?;

        sqlx::query(
            "UPDATE sessions SET revoked_at = now(), revoke_reason = 'password reset'
              WHERE identity_id = $1 AND revoked_at IS NULL",
        )
        .bind(identity_id)
        .execute(&mut *transaction)
        .await?;

        transaction.commit().await?;
        self.send_security_notice(
            identity_id,
            "Contraseña restablecida en NeoID",
            "La contraseña de tu cuenta se ha restablecido y se han cerrado las demás sesiones.\n\n\
             Si no has sido tú, contacta con el administrador.\n"
                .to_owned(),
        )
        .await;
        Ok(())
    }
}
