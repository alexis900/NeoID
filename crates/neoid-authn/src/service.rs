//! Login, password reset and organization switching.

use std::sync::Arc;
use std::time::Duration;

use neoid_audit::AuditService;
use neoid_core::crypto::MasterKeyRing;
use neoid_identity::email::EmailAddress;
use neoid_identity::mailer::{DiscardingMailer, Mailer, MailerError};
use neoid_identity::token::{self, PlainToken};
use neoid_identity::{PasskeySummary, WebauthnCredentialService};
use neoid_organizations::{
    EffectivePolicy, MembershipError, MembershipService, MembershipStatus, OrganizationError,
    OrganizationService, OrganizationStatus,
};
use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::mfa::{Enrollment, MfaError, MfaService, MfaStatus};
use crate::password::{self, PasswordPolicy};
use crate::session::{
    SessionConfig, SessionContext, SessionError, SessionLimits, SessionService, SessionToken,
};
use crate::throttle::{DbThrottle, ThrottleConfig};
use crate::webauthn::{AuthenticationStart, RegistrationStart, WebauthnError, WebauthnService};

const RESET_TTL_SECONDS: f64 = 30.0 * 60.0;

/// Login result.
#[derive(Debug)]
pub enum Login {
    /// A full session was created.
    Session {
        /// Plaintext session token for the cookie.
        token: SessionToken,
        /// Authenticated identity.
        identity_id: Uuid,
    },
    /// The password was correct but a second factor is required.
    MfaRequired {
        /// Single-use challenge for `verify_mfa` or the passkey endpoints.
        challenge: String,
        /// Identity waiting for the second factor.
        identity_id: Uuid,
        /// Available methods: `totp` and/or `webauthn`.
        methods: Vec<String>,
    },
    /// The organization requires MFA and the identity has no factor yet.
    MfaEnrollmentRequired {
        /// Limited session that only allows enrollment and session endpoints.
        token: SessionToken,
        /// Identity that must enroll.
        identity_id: Uuid,
    },
}

/// What the global platform-administrator policy demands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminMfaRequirement {
    /// Not an administrator, or an administrator with a valid second factor.
    None,
    /// Administrator without a confirmed factor.
    Enrollment,
    /// Administrator with a factor but a session below `aal = 2`.
    Verification,
}

/// What the active tenant demands from this session's authentication level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaRequirement {
    /// The tenant does not require a second factor, or the session is above it.
    None,
    /// The tenant requires a second factor and the identity has none.
    Enrollment,
    /// The tenant requires a second factor the identity has but this session
    /// has not presented.
    Verification,
}

/// Single policy decision for platform administrators.
///
/// It reads the small `platform_admins` policy table and the MFA factor store
/// owned by this crate, so every endpoint that resolves a session or issues an
/// OIDC token can use the same rule instead of reimplementing it.
pub async fn admin_mfa_requirement(
    pool: &PgPool,
    identity_id: Uuid,
    aal: i16,
) -> Result<AdminMfaRequirement, AuthnError> {
    let admin: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM platform_admins WHERE identity_id = $1
         ) OR EXISTS (
             SELECT 1
               FROM platform_role_assignments pra
               JOIN roles r ON r.id = pra.role_id AND r.organization_id IS NULL
               JOIN role_permissions rp ON rp.role_id = pra.role_id
              WHERE pra.identity_id = $1
                AND rp.permission_key LIKE 'platform.%'
         )",
    )
    .bind(identity_id)
    .fetch_one(pool)
    .await?;
    if !admin {
        return Ok(AdminMfaRequirement::None);
    }
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM identities WHERE id = $1 AND status = 'active'
         )",
    )
    .bind(identity_id)
    .fetch_one(pool)
    .await?;
    if !active {
        return Err(AuthnError::Inactive);
    }
    let enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM totp_factors
              WHERE identity_id = $1
                AND confirmed_at IS NOT NULL
                AND disabled_at IS NULL
         ) OR EXISTS (
             SELECT 1 FROM webauthn_credentials WHERE identity_id = $1
         )",
    )
    .bind(identity_id)
    .fetch_one(pool)
    .await?;
    Ok(if !enabled {
        AdminMfaRequirement::Enrollment
    } else if aal < 2 {
        AdminMfaRequirement::Verification
    } else {
        AdminMfaRequirement::None
    })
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
    /// The organization policy could not be read.
    #[error(transparent)]
    Organization(#[from] OrganizationError),
    /// MFA is required but the instance has no secure storage configured.
    #[error("second factor is not configured")]
    MfaNotConfigured,
    /// Second-factor verification failed.
    #[error(transparent)]
    Mfa(#[from] MfaError),
    /// WebAuthn ceremony failed.
    #[error(transparent)]
    Webauthn(#[from] WebauthnError),
    /// A recent step-up is required.
    #[error("step-up required")]
    StepUpRequired,
    /// Randomness failed.
    #[error(transparent)]
    Token(#[from] token::TokenError),
    /// Email delivery failed.
    #[error(transparent)]
    Mailer(#[from] MailerError),
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// The requested identity does not exist.
    #[error("not found")]
    NotFound,
    /// The operation conflicts with the current actor or state.
    #[error("conflict")]
    Conflict,
    /// The audit event could not be written.
    #[error(transparent)]
    Audit(#[from] neoid_audit::AuditError),
}

impl From<neoid_identity::IdentityError> for AuthnError {
    fn from(error: neoid_identity::IdentityError) -> Self {
        Self::Webauthn(WebauthnError::Identity(error))
    }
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
    throttle: Arc<DbThrottle>,
    reset_throttle: Arc<DbThrottle>,
    reauth_throttle: Arc<DbThrottle>,
    reauth_global_throttle: Arc<DbThrottle>,
    membership: MembershipService,
    organizations: OrganizationService,
    audit: AuditService,
    mailer: Arc<dyn Mailer>,
    dummy_hash: String,
    mfa: Option<MfaService>,
    credentials: WebauthnCredentialService,
    webauthn: Option<WebauthnService>,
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
        let organizations = OrganizationService::new(pool.clone());
        let audit = AuditService::new(pool.clone());
        let sessions = SessionService::new(pool.clone(), sessions);
        let credentials = WebauthnCredentialService::new(pool.clone());
        Self {
            pool: pool.clone(),
            sessions,
            throttle: Arc::new(DbThrottle::new(pool.clone(), throttle, "login")),
            reset_throttle: Arc::new(DbThrottle::new(
                pool.clone(),
                ThrottleConfig::default(),
                "reset",
            )),
            reauth_throttle: Arc::new(DbThrottle::new(
                pool.clone(),
                ThrottleConfig {
                    base_backoff: Duration::ZERO,
                    max_backoff: Duration::ZERO,
                    ..ThrottleConfig::default()
                },
                "reauth",
            )),
            reauth_global_throttle: Arc::new(DbThrottle::new(
                pool,
                ThrottleConfig {
                    account_threshold: 100,
                    base_backoff: Duration::ZERO,
                    max_backoff: Duration::ZERO,
                    ..ThrottleConfig::default()
                },
                "reauth-global",
            )),
            membership,
            organizations,
            audit,
            mailer,
            dummy_hash,
            mfa: None,
            credentials,
            webauthn: None,
        }
    }

    async fn effective_policy(&self, identity_id: Uuid) -> Result<EffectivePolicy, AuthnError> {
        Ok(self.organizations.effective_policy(identity_id).await?)
    }

    async fn session_limits(&self, identity_id: Uuid) -> Result<SessionLimits, AuthnError> {
        let policy = self.effective_policy(identity_id).await?;
        Ok(SessionLimits {
            idle_seconds: policy.session_idle_seconds,
            absolute_seconds: policy.session_absolute_seconds,
        })
    }

    fn reauth_account(identity_id: Uuid, ip: Option<&str>) -> String {
        // Keep the account counter per address: a remote attacker with a
        // stolen cookie must not be able to lock the victim's reauthentication
        // from another address.
        format!("reauth:{identity_id}:{}", ip.unwrap_or("unknown"))
    }

    fn reauth_global_account(identity_id: Uuid) -> String {
        format!("reauth-global:{identity_id}")
    }

    async fn password_policy(&self, identity_id: Uuid) -> Result<PasswordPolicy, AuthnError> {
        Ok(PasswordPolicy::new(
            self.effective_policy(identity_id)
                .await?
                .password_min_length,
        ))
    }

    async fn lock_login_throttle(
        transaction: &mut PgConnection,
        account: &str,
    ) -> Result<(), AuthnError> {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(account)
            .execute(&mut *transaction)
            .await?;
        Ok(())
    }

    async fn check_reauth_throttle_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), AuthnError> {
        let account = Self::reauth_account(identity_id, ip);
        if let Some(retry_after) = self
            .reauth_throttle
            .check_in(transaction, &account, ip.unwrap_or("unknown"))
            .await?
        {
            return Err(AuthnError::Locked(retry_after));
        }
        let global = Self::reauth_global_account(identity_id);
        if let Some(retry_after) = self
            .reauth_global_throttle
            .check_in(transaction, &global, "unknown")
            .await?
        {
            return Err(AuthnError::Locked(retry_after));
        }
        Ok(())
    }

    async fn record_reauth_failure_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), AuthnError> {
        let account = Self::reauth_account(identity_id, ip);
        self.reauth_throttle
            .record_failure_in(transaction, &account, ip.unwrap_or("unknown"))
            .await?;
        // A global counter stops distributed guessing across addresses. Its
        // threshold is higher so an attacker cannot cheaply lock the victim.
        self.reauth_global_throttle
            .record_failure_in(
                transaction,
                &Self::reauth_global_account(identity_id),
                "unknown",
            )
            .await?;
        Ok(())
    }

    async fn record_reauth_success_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), AuthnError> {
        let account = Self::reauth_account(identity_id, ip);
        self.reauth_throttle
            .record_success_in(transaction, &account)
            .await?;
        self.reauth_global_throttle
            .record_success_in(transaction, &Self::reauth_global_account(identity_id))
            .await?;
        Ok(())
    }

    async fn audit_allowed(
        &self,
        actor: Uuid,
        action: &str,
        resource: Option<&str>,
        request_id: Option<&str>,
    ) {
        if let Err(error) = self
            .audit
            .record_allowed(Some(actor), None, action, resource, request_id)
            .await
        {
            tracing::error!(%error, action, "cannot write the audit event");
        }
    }

    async fn audit_denied(
        &self,
        actor: Option<Uuid>,
        action: &str,
        resource: Option<&str>,
        request_id: Option<&str>,
    ) {
        if let Err(error) = self
            .audit
            .record_denied(actor, None, action, resource, request_id)
            .await
        {
            tracing::error!(%error, action, "cannot write the audit event");
        }
    }

    /// Attaches the second-factor service.
    #[must_use]
    pub fn with_mfa(mut self, mfa: MfaService) -> Self {
        self.mfa = Some(mfa);
        self
    }

    /// Attaches the WebAuthn service.
    #[must_use]
    pub fn with_webauthn(mut self, webauthn: WebauthnService) -> Self {
        self.webauthn = Some(webauthn);
        self
    }

    /// Whether WebAuthn is enabled for this instance.
    #[must_use]
    pub fn webauthn_enabled(&self) -> bool {
        self.webauthn.is_some()
    }

    /// Whether the identity has any usable second factor.
    ///
    /// Passkeys only count when WebAuthn is configured: a credential store left
    /// behind after disabling the feature must not satisfy `mfa_required`.
    pub async fn has_second_factor(&self, identity_id: Uuid) -> Result<bool, AuthnError> {
        if let Some(mfa) = &self.mfa
            && mfa.has_active_factor(identity_id).await?
        {
            return Ok(true);
        }
        if self.webauthn.is_some() && self.credentials.has_credentials(identity_id).await? {
            return Ok(true);
        }
        Ok(false)
    }

    /// Authenticates an email and password.
    pub async fn login(
        &self,
        email: &EmailAddress,
        password: &str,
        ip: Option<&str>,
    ) -> Result<Login, AuthnError> {
        self.login_with_request(email, password, ip, None).await
    }

    /// Authenticates an email and password, recording the request id.
    #[allow(clippy::too_many_lines)]
    pub async fn login_with_request(
        &self,
        email: &EmailAddress,
        password: &str,
        ip: Option<&str>,
        request_id: Option<&str>,
    ) -> Result<Login, AuthnError> {
        let account = email.normalized();
        let ip_key = ip.unwrap_or("unknown");

        let row = sqlx::query(
            "SELECT i.id
               FROM identity_emails e
               JOIN identities i ON i.id = e.identity_id
              WHERE e.email_normalized = $1
                AND e.verified_at IS NOT NULL
              LIMIT 1",
        )
        .bind(account)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            let mut transaction = self.pool.begin().await?;
            Self::lock_login_throttle(&mut transaction, account).await?;
            self.throttle.lock_ip_in(&mut transaction, ip_key).await?;
            if let Some(retry_after) = self
                .throttle
                .check_in(&mut transaction, account, ip_key)
                .await?
            {
                transaction.rollback().await?;
                return Err(AuthnError::Locked(retry_after));
            }
            let _ = password::verify(&self.dummy_hash, password);
            self.throttle
                .record_failure_in(&mut transaction, account, ip_key)
                .await?;
            transaction.commit().await?;
            self.audit_denied(None, "auth.login.failed", None, request_id)
                .await;
            return Err(AuthnError::InvalidCredentials);
        };
        let identity_id: Uuid = row.try_get("id")?;

        // Resolve policy before taking the identity lock so the whole login
        // uses one connection. A policy change during login is not a
        // credential race and is re-evaluated on the next request.
        let policy = self.effective_policy(identity_id).await?;
        let limits = SessionLimits {
            idle_seconds: policy.session_idle_seconds,
            absolute_seconds: policy.session_absolute_seconds,
        };

        // Verify the password under a shared identity lock and create the
        // challenge or session in the same transaction. change_password and
        // reset/disable take FOR UPDATE, so an in-flight login cannot create a
        // session after their revocation sweep.
        let mut transaction = self.pool.begin().await?;
        Self::lock_login_throttle(&mut transaction, account).await?;
        self.throttle.lock_ip_in(&mut transaction, ip_key).await?;
        if let Some(retry_after) = self
            .throttle
            .check_in(&mut transaction, account, ip_key)
            .await?
        {
            transaction.rollback().await?;
            return Err(AuthnError::Locked(retry_after));
        }
        let locked: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 FOR SHARE")
                .bind(identity_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if locked.is_none() {
            self.throttle
                .record_failure_in(&mut transaction, account, ip_key)
                .await?;
            transaction.commit().await?;
            let _ = password::verify(&self.dummy_hash, password);
            self.audit_denied(Some(identity_id), "auth.login.failed", None, request_id)
                .await;
            return Err(AuthnError::InvalidCredentials);
        }
        let row = sqlx::query(
            "SELECT i.status, c.password_hash
               FROM identities i
               LEFT JOIN password_credentials c ON c.identity_id = i.id
              WHERE i.id = $1",
        )
        .bind(identity_id)
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(row) = row else {
            self.throttle
                .record_failure_in(&mut transaction, account, ip_key)
                .await?;
            transaction.commit().await?;
            let _ = password::verify(&self.dummy_hash, password);
            self.audit_denied(Some(identity_id), "auth.login.failed", None, request_id)
                .await;
            return Err(AuthnError::InvalidCredentials);
        };
        let status: String = row.try_get("status")?;
        let stored: Option<String> = row.try_get("password_hash")?;
        let Some(stored) = stored else {
            self.throttle
                .record_failure_in(&mut transaction, account, ip_key)
                .await?;
            transaction.commit().await?;
            let _ = password::verify(&self.dummy_hash, password);
            self.audit_denied(Some(identity_id), "auth.login.failed", None, request_id)
                .await;
            return Err(AuthnError::InvalidCredentials);
        };
        if !password::verify(&stored, password) {
            self.throttle
                .record_failure_in(&mut transaction, account, ip_key)
                .await?;
            transaction.commit().await?;
            self.audit_denied(Some(identity_id), "auth.login.failed", None, request_id)
                .await;
            return Err(AuthnError::InvalidCredentials);
        }
        if status != "active" {
            transaction.rollback().await?;
            self.audit_denied(
                Some(identity_id),
                "auth.login.failed",
                Some("inactive"),
                request_id,
            )
            .await;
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
            .execute(&mut *transaction)
            .await?;
        }

        let mut methods = Vec::new();
        if let Some(mfa) = &self.mfa
            && mfa
                .has_active_factor_in(&mut transaction, identity_id)
                .await?
        {
            methods.push("totp".to_owned());
        }
        if let Some(webauthn) = &self.webauthn
            && webauthn
                .has_credentials_in(&mut transaction, identity_id)
                .await?
        {
            methods.push("webauthn".to_owned());
        }
        if !methods.is_empty() {
            let challenge = match &self.mfa {
                Some(mfa) => {
                    mfa.create_challenge_in(&mut transaction, identity_id, ip)
                        .await?
                }
                None => {
                    // A passkey-only deployment still needs the single-use
                    // login challenge that the passkey ceremony consumes.
                    crate::mfa::create_challenge_row_in(&mut transaction, identity_id, ip).await?
                }
            };
            self.throttle
                .record_success_in(&mut transaction, account)
                .await?;
            transaction.commit().await?;
            return Ok(Login::MfaRequired {
                challenge,
                identity_id,
                methods,
            });
        }
        if policy.mfa_required {
            if self.mfa.is_none() && self.webauthn.is_none() {
                transaction.rollback().await?;
                return Err(AuthnError::MfaNotConfigured);
            }
            let token = SessionService::create_authenticated_in(
                &mut transaction,
                identity_id,
                ip,
                None,
                &["pwd"],
                1,
                limits,
                true,
            )
            .await?;
            self.throttle
                .record_success_in(&mut transaction, account)
                .await?;
            self.audit
                .record_allowed_with_metadata_in(
                    &mut transaction,
                    Some(identity_id),
                    None,
                    "auth.mfa.enrollment_required",
                    None,
                    request_id,
                    &serde_json::json!({}),
                )
                .await?;
            self.audit
                .record_allowed_with_metadata_in(
                    &mut transaction,
                    Some(identity_id),
                    None,
                    "session.created",
                    None,
                    request_id,
                    &serde_json::json!({}),
                )
                .await?;
            transaction.commit().await?;
            return Ok(Login::MfaEnrollmentRequired { token, identity_id });
        }
        let token = SessionService::create_authenticated_in(
            &mut transaction,
            identity_id,
            ip,
            None,
            &["pwd"],
            1,
            limits,
            false,
        )
        .await?;
        self.throttle
            .record_success_in(&mut transaction, account)
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(identity_id),
                None,
                "auth.login.succeeded",
                None,
                request_id,
                &serde_json::json!({}),
            )
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(identity_id),
                None,
                "session.created",
                None,
                request_id,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        self.notify_new_login(identity_id, ip).await;
        Ok(Login::Session { token, identity_id })
    }

    /// Completes a login challenge with a TOTP or recovery code.
    pub async fn verify_mfa(
        &self,
        challenge: &str,
        code: &str,
        ip: Option<&str>,
    ) -> Result<SessionToken, AuthnError> {
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        let identity_id = mfa.challenge_identity(challenge).await?;
        // Resolve limits before taking the connection that holds the identity
        // lock: the whole challenge flow then uses a single connection.
        let limits = self.session_limits(identity_id).await?;

        // Hold a shared identity lock until the session exists. reset_mfa and
        // disable_mfa take FOR UPDATE, so a reset that wins the race cannot
        // leave a session created after its revocation sweep.
        let mut transaction = self.pool.begin().await?;
        mfa.lock_login_throttle_in(&mut transaction, identity_id, ip)
            .await?;
        mfa.check_login_throttle_in(&mut transaction, identity_id, ip)
            .await?;
        let locked: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 FOR SHARE")
                .bind(identity_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if locked.is_none() {
            transaction.rollback().await?;
            return Err(AuthnError::Inactive);
        }

        let verified = match mfa
            .consume_challenge_in(&mut transaction, challenge, code, crate::mfa::unix_now())
            .await
        {
            Ok(verified) => verified,
            Err(error @ MfaError::Crypto(_)) => {
                transaction.rollback().await?;
                self.audit_denied(None, "auth.mfa.failed", Some("login"), None)
                    .await;
                return Err(error.into());
            }
            Err(error) => {
                mfa.record_login_failure_in(&mut transaction, identity_id, ip)
                    .await?;
                transaction.commit().await?;
                self.audit_denied(None, "auth.mfa.failed", Some("login"), None)
                    .await;
                return Err(error.into());
            }
        };
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM identities WHERE id = $1")
                .bind(verified.identity_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if status.as_deref() != Some("active") {
            transaction.rollback().await?;
            return Err(AuthnError::Inactive);
        }
        let token = SessionService::create_authenticated_in(
            &mut transaction,
            verified.identity_id,
            ip,
            None,
            &["pwd", verified.method],
            2,
            limits,
            false,
        )
        .await?;
        mfa.record_login_success_in(&mut transaction, verified.identity_id)
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(verified.identity_id),
                None,
                "auth.mfa.verified",
                Some(verified.method),
                None,
                &serde_json::json!({}),
            )
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(verified.identity_id),
                None,
                "auth.login.succeeded",
                None,
                None,
                &serde_json::json!({}),
            )
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(verified.identity_id),
                None,
                "session.created",
                None,
                None,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        self.notify_new_login(verified.identity_id, ip).await;
        Ok(token)
    }

    /// Starts a passkey assertion bound to a password login challenge.
    pub async fn start_webauthn_login(
        &self,
        challenge: &str,
        ip: Option<&str>,
    ) -> Result<AuthenticationStart, AuthnError> {
        let webauthn = self.webauthn.as_ref().ok_or(WebauthnError::Disabled)?;
        Ok(webauthn.start_login_authentication(challenge, ip).await?)
    }

    /// Completes a login challenge with a passkey assertion.
    #[allow(clippy::too_many_lines)]
    pub async fn verify_webauthn(
        &self,
        challenge_id: Uuid,
        credential: &PublicKeyCredential,
        ip: Option<&str>,
    ) -> Result<SessionToken, AuthnError> {
        let webauthn = self.webauthn.as_ref().ok_or(WebauthnError::Disabled)?;
        let identity_id = webauthn.challenge_identity(challenge_id).await?;
        // Resolve limits before taking the connection that holds the identity
        // lock, so the whole flow uses one connection.
        let limits = self.session_limits(identity_id).await?;

        let mut transaction = self.pool.begin().await?;
        webauthn
            .lock_login_throttle_in(&mut transaction, identity_id, ip)
            .await?;
        webauthn
            .check_login_throttle_in(&mut transaction, identity_id, ip)
            .await?;
        let locked: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 FOR SHARE")
                .bind(identity_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if locked.is_none() {
            transaction.rollback().await?;
            return Err(AuthnError::Inactive);
        }

        let verified = match webauthn
            .consume_authentication_in(&mut transaction, challenge_id, credential)
            .await
        {
            Ok(verified) => verified,
            Err(error @ WebauthnError::Database(_)) => {
                transaction.rollback().await?;
                self.audit_denied(None, "auth.webauthn.failed", Some("login"), None)
                    .await;
                return Err(error.into());
            }
            Err(error) => {
                webauthn
                    .record_login_failure_in(&mut transaction, identity_id, ip)
                    .await?;
                transaction.commit().await?;
                self.audit_denied(None, "auth.webauthn.failed", Some("login"), None)
                    .await;
                return Err(error.into());
            }
        };
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM identities WHERE id = $1")
                .bind(verified.identity_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if status.as_deref() != Some("active") {
            transaction.rollback().await?;
            return Err(AuthnError::Inactive);
        }
        let token = SessionService::create_authenticated_in(
            &mut transaction,
            verified.identity_id,
            ip,
            None,
            &["pwd", "webauthn"],
            2,
            limits,
            false,
        )
        .await?;
        webauthn
            .record_login_success_in(&mut transaction, verified.identity_id)
            .await?;
        let resource = verified.credential_row_id.to_string();
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(verified.identity_id),
                None,
                "auth.webauthn.verified",
                Some(&resource),
                None,
                &serde_json::json!({}),
            )
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(verified.identity_id),
                None,
                "auth.login.succeeded",
                None,
                None,
                &serde_json::json!({}),
            )
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(verified.identity_id),
                None,
                "session.created",
                None,
                None,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        self.notify_new_login(verified.identity_id, ip).await;
        Ok(token)
    }

    /// Starts a passkey step-up ceremony for an authenticated session.
    pub async fn start_webauthn_step_up(
        &self,
        session: &SessionContext,
        ip: Option<&str>,
    ) -> Result<AuthenticationStart, AuthnError> {
        let webauthn = self.webauthn.as_ref().ok_or(WebauthnError::Disabled)?;
        Ok(webauthn.start_step_up(session.identity_id, ip).await?)
    }

    /// Completes a passkey step-up and rotates the session token.
    pub async fn verify_webauthn_step_up(
        &self,
        token: &str,
        challenge_id: Uuid,
        credential: &PublicKeyCredential,
        ip: Option<&str>,
    ) -> Result<SessionToken, AuthnError> {
        let webauthn = self.webauthn.as_ref().ok_or(WebauthnError::Disabled)?;
        let session = self.sessions.validate(token).await?;
        if webauthn.step_up_challenge_identity(challenge_id).await? != session.identity_id {
            return Err(WebauthnError::CorruptCredential.into());
        }

        let mut transaction = self.pool.begin().await?;
        webauthn
            .lock_step_up_throttle_in(&mut transaction, session.identity_id, ip)
            .await?;
        webauthn
            .check_step_up_throttle_in(&mut transaction, session.identity_id, ip)
            .await?;
        let verified = match webauthn
            .consume_step_up_in(
                &mut transaction,
                challenge_id,
                session.identity_id,
                credential,
            )
            .await
        {
            Ok(verified) => verified,
            Err(error @ WebauthnError::Database(_)) => {
                transaction.rollback().await?;
                self.audit_denied(
                    Some(session.identity_id),
                    "auth.webauthn.failed",
                    Some("step_up"),
                    None,
                )
                .await;
                return Err(error.into());
            }
            Err(error) => {
                webauthn
                    .record_step_up_failure_in(&mut transaction, session.identity_id, ip)
                    .await?;
                transaction.commit().await?;
                self.audit_denied(
                    Some(session.identity_id),
                    "auth.webauthn.failed",
                    Some("step_up"),
                    None,
                )
                .await;
                return Err(error.into());
            }
        };
        let rotated = self
            .sessions
            .elevate_and_rotate_in(&mut transaction, token, "webauthn")
            .await?;
        webauthn
            .record_step_up_success_in(&mut transaction, verified.identity_id)
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(verified.identity_id),
                None,
                "auth.webauthn.verified",
                Some("step_up"),
                None,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        Ok(rotated)
    }

    /// Starts passkey enrollment for an authenticated identity.
    pub async fn start_webauthn_registration(
        &self,
        identity_id: Uuid,
        account: &str,
    ) -> Result<RegistrationStart, AuthnError> {
        let webauthn = self.webauthn.as_ref().ok_or(WebauthnError::Disabled)?;
        Ok(webauthn.start_registration(identity_id, account).await?)
    }

    /// Completes passkey enrollment, upgrades the session and audits atomically.
    #[allow(clippy::too_many_arguments)]
    pub async fn finish_webauthn_registration(
        &self,
        identity_id: Uuid,
        challenge_id: Uuid,
        credential: &RegisterPublicKeyCredential,
        name: &str,
        token: &str,
        request_id: Option<&str>,
    ) -> Result<(PasskeySummary, SessionToken), AuthnError> {
        let webauthn = self.webauthn.as_ref().ok_or(WebauthnError::Disabled)?;
        let mut transaction = self.pool.begin().await?;
        let passkey = webauthn
            .consume_registration_in(
                &mut transaction,
                identity_id,
                challenge_id,
                credential,
                name,
            )
            .await?;
        let next = self
            .sessions
            .rotate_after_factor_in(&mut transaction, identity_id, token, "webauthn")
            .await?;
        let resource = passkey.id.to_string();
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(identity_id),
                None,
                "auth.webauthn.enrolled",
                Some(&resource),
                request_id,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        self.send_security_notice(
            identity_id,
            "Passkey registrada en NeoID",
            "Se ha registrado una passkey para tu cuenta. Si no has sido tú, elimínala y \
             cambia tu contraseña.\n"
                .to_owned(),
        )
        .await;
        Ok((passkey, next))
    }

    /// Lists the passkeys of an identity.
    pub async fn list_passkeys(
        &self,
        identity_id: Uuid,
    ) -> Result<Vec<PasskeySummary>, AuthnError> {
        Ok(self.credentials.list(identity_id).await?)
    }

    /// Renames a passkey after a fresh password check.
    pub async fn rename_passkey(
        &self,
        session: &SessionContext,
        id: Uuid,
        name: &str,
        password: &str,
        ip: Option<&str>,
        request_id: Option<&str>,
    ) -> Result<PasskeySummary, AuthnError> {
        self.verify_password(session.identity_id, password, ip)
            .await?;
        self.require_step_up(session).await?;
        let mut transaction = self.pool.begin().await?;
        let updated = self
            .credentials
            .rename_in(&mut transaction, session.identity_id, id, name)
            .await?
            .ok_or(AuthnError::NotFound)?;
        let resource = id.to_string();
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(session.identity_id),
                None,
                "auth.webauthn.updated",
                Some(&resource),
                request_id,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        Ok(updated)
    }

    /// Deletes a passkey after a fresh password check.
    pub async fn delete_passkey(
        &self,
        session: &SessionContext,
        id: Uuid,
        password: &str,
        ip: Option<&str>,
        request_id: Option<&str>,
    ) -> Result<(), AuthnError> {
        self.verify_password(session.identity_id, password, ip)
            .await?;
        self.require_step_up(session).await?;
        let mut transaction = self.pool.begin().await?;
        let deleted = self
            .credentials
            .delete_in(&mut transaction, session.identity_id, id)
            .await?;
        if !deleted {
            return Err(AuthnError::NotFound);
        }
        if let Some(webauthn) = &self.webauthn {
            webauthn
                .invalidate_identity_in(&mut transaction, session.identity_id)
                .await?;
        }
        let remaining = self
            .credentials
            .count_in(&mut transaction, session.identity_id)
            .await?;
        let resource = id.to_string();
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(session.identity_id),
                None,
                "auth.webauthn.removed",
                Some(&resource),
                request_id,
                &serde_json::json!({ "remaining": remaining }),
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Elevates a session after a fresh TOTP or recovery code.
    pub async fn step_up(
        &self,
        token: &str,
        code: &str,
        ip: Option<&str>,
    ) -> Result<SessionToken, AuthnError> {
        let session = self.sessions.validate(token).await?;
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        let method = match mfa
            .verify_identity_code(session.identity_id, code, ip)
            .await
        {
            Ok(method) => method,
            Err(error) => {
                self.audit_denied(
                    Some(session.identity_id),
                    "auth.mfa.failed",
                    Some("step_up"),
                    None,
                )
                .await;
                return Err(error.into());
            }
        };
        let mut transaction = self.pool.begin().await?;
        let rotated = self
            .sessions
            .elevate_and_rotate_in(&mut transaction, token, method)
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(session.identity_id),
                None,
                "auth.mfa.verified",
                Some("step_up"),
                None,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        Ok(rotated)
    }

    /// Rejects a sensitive operation without a recent step-up when the
    /// identity has a second factor (TOTP or passkey).
    pub async fn require_step_up(&self, session: &SessionContext) -> Result<(), AuthnError> {
        if !self.has_second_factor(session.identity_id).await? {
            return Ok(());
        }
        if session.step_up_fresh {
            Ok(())
        } else {
            Err(AuthnError::StepUpRequired)
        }
    }

    /// Reads the second-factor state.
    pub async fn mfa_status(&self, identity_id: Uuid) -> Result<MfaStatus, AuthnError> {
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        Ok(mfa.status(identity_id).await?)
    }

    /// Starts TOTP enrollment for an authenticated identity.
    pub async fn start_mfa_enrollment(
        &self,
        identity_id: Uuid,
        account: &str,
    ) -> Result<Enrollment, AuthnError> {
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        Ok(mfa.start_enrollment(identity_id, account).await?)
    }

    /// Confirms TOTP enrollment and returns the recovery codes once.
    pub async fn confirm_mfa_enrollment(
        &self,
        identity_id: Uuid,
        factor_id: Uuid,
        code: &str,
    ) -> Result<Vec<String>, AuthnError> {
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        let codes = mfa.confirm_enrollment(identity_id, factor_id, code).await?;
        self.audit_allowed(identity_id, "auth.mfa.enrolled", Some("totp"), None)
            .await;
        self.send_security_notice(
            identity_id,
            "Segundo factor activado en NeoID",
            "Se ha activado la verificación en dos pasos. Guarda los códigos de recuperación \
             en un lugar seguro.\n\nSi no has sido tú, desactívalo y cambia tu contraseña.\n"
                .to_owned(),
        )
        .await;
        Ok(codes)
    }

    /// Confirms enrollment, upgrades the session and rotates its token.
    pub async fn confirm_mfa_enrollment_for_token(
        &self,
        identity_id: Uuid,
        factor_id: Uuid,
        code: &str,
        token: &str,
    ) -> Result<(Vec<String>, SessionToken), AuthnError> {
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        let presented = token::hash(token);
        let next = SessionToken::generate()?;
        let next_hash = token::hash(next.expose());
        let mut transaction = self.pool.begin().await?;
        let codes = mfa
            .confirm_enrollment_in(&mut transaction, identity_id, factor_id, code)
            .await?;
        let updated = sqlx::query(
            "UPDATE sessions
                SET mfa_enrollment_required = false,
                    aal = GREATEST(aal, 2),
                    step_up_at = now(),
                    last_authenticated_at = now(),
                    token_hash = $3,
                    amr = CASE WHEN 'totp' = ANY(amr)
                               THEN amr ELSE array_append(amr, 'totp') END
              WHERE identity_id = $1 AND token_hash = $2 AND revoked_at IS NULL",
        )
        .bind(identity_id)
        .bind(presented.as_slice())
        .bind(next_hash.as_slice())
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(AuthnError::NotFound);
        }
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(identity_id),
                None,
                "auth.mfa.enrolled",
                Some("totp"),
                None,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        self.send_security_notice(
            identity_id,
            "Segundo factor activado en NeoID",
            "Se ha activado la verificación en dos pasos. Guarda los códigos de recuperación \
             en un lugar seguro.\n\nSi no has sido tú, desactívalo y cambia tu contraseña.\n"
                .to_owned(),
        )
        .await;
        Ok((codes, next))
    }

    /// Confirms enrollment and upgrades only the session that completed it.
    pub async fn confirm_mfa_enrollment_for_session(
        &self,
        identity_id: Uuid,
        factor_id: Uuid,
        code: &str,
        session_id: Uuid,
    ) -> Result<Vec<String>, AuthnError> {
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        let mut transaction = self.pool.begin().await?;
        let codes = mfa
            .confirm_enrollment_in(&mut transaction, identity_id, factor_id, code)
            .await?;
        let updated = sqlx::query(
            "UPDATE sessions
                SET mfa_enrollment_required = false,
                    aal = GREATEST(aal, 2),
                    step_up_at = now(),
                    last_authenticated_at = now(),
                    amr = CASE WHEN 'totp' = ANY(amr)
                               THEN amr ELSE array_append(amr, 'totp') END
              WHERE id = $2 AND identity_id = $1 AND revoked_at IS NULL",
        )
        .bind(identity_id)
        .bind(session_id)
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() != 1 {
            return Err(AuthnError::NotFound);
        }
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(identity_id),
                None,
                "auth.mfa.enrolled",
                Some("totp"),
                None,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        self.send_security_notice(
            identity_id,
            "Segundo factor activado en NeoID",
            "Se ha activado la verificación en dos pasos. Guarda los códigos de recuperación \
             en un lugar seguro.\n\nSi no has sido tú, desactívalo y cambia tu contraseña.\n"
                .to_owned(),
        )
        .await;
        Ok(codes)
    }

    /// Verifies the current password for a sensitive self-service operation.
    pub async fn verify_password(
        &self,
        identity_id: Uuid,
        password: &str,
        ip: Option<&str>,
    ) -> Result<(), AuthnError> {
        // Serialize check, verification and accounting on the identity row.
        // A concurrent burst can therefore never pass the threshold before
        // another request records its failure.
        let mut transaction = self.pool.begin().await?;
        self.reauth_throttle
            .lock_ip_in(&mut transaction, ip.unwrap_or("unknown"))
            .await?;
        let locked: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
                .bind(identity_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if locked.is_none() {
            transaction.rollback().await?;
            return Err(AuthnError::InvalidCredentials);
        }
        self.check_reauth_throttle_in(&mut transaction, identity_id, ip)
            .await?;
        let stored: Option<String> = sqlx::query_scalar(
            "SELECT password_hash FROM password_credentials WHERE identity_id = $1",
        )
        .bind(identity_id)
        .fetch_optional(&mut *transaction)
        .await?;
        let valid = stored
            .as_deref()
            .is_some_and(|hash| password::verify(hash, password));
        if valid {
            self.record_reauth_success_in(&mut transaction, identity_id, ip)
                .await?;
            transaction.commit().await?;
            return Ok(());
        }
        self.record_reauth_failure_in(&mut transaction, identity_id, ip)
            .await?;
        transaction.commit().await?;
        self.audit_denied(
            Some(identity_id),
            "auth.password.reauth.failed",
            Some("mfa"),
            None,
        )
        .await;
        Err(AuthnError::InvalidCredentials)
    }

    /// Disables MFA after checking the password and a recent step-up.
    pub async fn disable_mfa(
        &self,
        session: &SessionContext,
        password: &str,
        ip: Option<&str>,
    ) -> Result<(), AuthnError> {
        self.require_step_up(session).await?;
        self.verify_password(session.identity_id, password, ip)
            .await?;
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        let mut transaction = self.pool.begin().await?;
        sqlx::query("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
            .bind(session.identity_id)
            .execute(&mut *transaction)
            .await?;
        mfa.disable_in(&mut transaction, session.identity_id)
            .await?;
        self.sessions
            .revoke_all_in(&mut transaction, session.identity_id, "mfa disabled")
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(session.identity_id),
                None,
                "auth.mfa.disabled",
                Some("totp"),
                None,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
        self.send_security_notice(
            session.identity_id,
            "Segundo factor desactivado en NeoID",
            "La verificación en dos pasos se ha desactivado y los códigos de recuperación se \
             han eliminado.\n\nSi no has sido tú, cambia tu contraseña de inmediato.\n"
                .to_owned(),
        )
        .await;
        Ok(())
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
        self.change_password_with_ip(identity_id, current_password, new_password, None)
            .await
    }

    /// Changes the password, throttling attempts by identity and address.
    #[allow(clippy::too_many_lines)]
    pub async fn change_password_with_ip(
        &self,
        identity_id: Uuid,
        current_password: &str,
        new_password: &str,
        ip: Option<&str>,
    ) -> Result<(), AuthnError> {
        let policy = self.password_policy(identity_id).await?;
        let mut transaction = self.pool.begin().await?;
        self.reauth_throttle
            .lock_ip_in(&mut transaction, ip.unwrap_or("unknown"))
            .await?;
        let locked: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
                .bind(identity_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if locked.is_none() {
            return Err(AuthnError::InvalidCredentials);
        }
        self.check_reauth_throttle_in(&mut transaction, identity_id, ip)
            .await?;
        // Read and verify the current hash under the identity lock: two
        // concurrent changes with the same old password must not both win.
        let row = sqlx::query(
            "SELECT c.password_hash, i.display_name, e.email
               FROM password_credentials c
               JOIN identities i ON i.id = c.identity_id
               JOIN identity_emails e ON e.identity_id = i.id AND e.is_primary
              WHERE c.identity_id = $1
              FOR UPDATE OF c",
        )
        .bind(identity_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(AuthnError::InvalidCredentials)?;

        let stored: String = row.try_get("password_hash")?;
        let display_name: String = row.try_get("display_name")?;
        let email: String = row.try_get("email")?;
        if !password::verify(&stored, current_password) {
            self.record_reauth_failure_in(&mut transaction, identity_id, ip)
                .await?;
            transaction.commit().await?;
            self.audit_denied(
                Some(identity_id),
                "auth.password.reauth.failed",
                Some("password"),
                None,
            )
            .await;
            return Err(AuthnError::InvalidCredentials);
        }
        policy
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
        .execute(&mut *transaction)
        .await?;
        sqlx::query(
            "UPDATE mfa_challenges SET consumed_at = now()
              WHERE identity_id = $1 AND consumed_at IS NULL",
        )
        .bind(identity_id)
        .execute(&mut *transaction)
        .await?;
        self.sessions
            .revoke_all_in(&mut transaction, identity_id, "password changed")
            .await?;
        self.record_reauth_success_in(&mut transaction, identity_id, ip)
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(identity_id),
                None,
                "auth.password.changed",
                None,
                None,
                &serde_json::json!({}),
            )
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(identity_id),
                None,
                "session.revoked",
                Some("all"),
                None,
                &serde_json::json!({}),
            )
            .await?;
        transaction.commit().await?;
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
        let identity = self
            .sessions
            .validate(token)
            .await
            .ok()
            .map(|c| c.identity_id);
        self.sessions.revoke(token, "logout").await?;
        if let Some(identity_id) = identity {
            self.audit_allowed(identity_id, "session.revoked", Some("current"), None)
                .await;
        }
        Ok(())
    }

    /// Lists the live sessions of an identity.
    pub async fn sessions(
        &self,
        identity_id: Uuid,
    ) -> Result<Vec<crate::session::SessionInfo>, AuthnError> {
        Ok(self.sessions.list(identity_id).await?)
    }

    /// Revokes one session owned by the identity.
    pub async fn revoke_session(
        &self,
        identity_id: Uuid,
        session_id: Uuid,
    ) -> Result<bool, AuthnError> {
        let revoked = self.sessions.revoke_id(identity_id, session_id).await?;
        if revoked {
            self.audit_allowed(identity_id, "session.revoked", Some("individual"), None)
                .await;
        }
        Ok(revoked)
    }

    /// Revokes every session of an identity.
    pub async fn revoke_all(&self, identity_id: Uuid) -> Result<u64, AuthnError> {
        let revoked = self
            .sessions
            .revoke_all(identity_id, "user requested")
            .await?;
        self.audit_allowed(identity_id, "session.revoked", Some("all"), None)
            .await;
        Ok(revoked)
    }

    /// Disables MFA for an identity after a platform administrator decision.
    ///
    /// This is the break-glass path for a user who cannot complete the second
    /// factor. It is intentionally separate from the password-and-step-up
    /// self-service flow and must be authorized and audited by the caller.
    pub async fn reset_mfa(
        &self,
        actor: Uuid,
        identity_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<u64, AuthnError> {
        if actor == identity_id {
            return Err(AuthnError::Conflict);
        }
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        let mut transaction = self.pool.begin().await?;
        let identity =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
                .bind(identity_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if identity.is_none() {
            return Err(AuthnError::NotFound);
        }
        let was_enabled: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM totp_factors
                  WHERE identity_id = $1
                    AND confirmed_at IS NOT NULL
                    AND disabled_at IS NULL
             ) OR EXISTS (
                 SELECT 1 FROM webauthn_credentials WHERE identity_id = $1
             )",
        )
        .bind(identity_id)
        .fetch_one(&mut *transaction)
        .await?;
        mfa.disable_in(&mut transaction, identity_id).await?;
        let passkeys = self
            .credentials
            .delete_all_in(&mut transaction, identity_id)
            .await?;
        crate::webauthn::delete_challenges_in(&mut transaction, identity_id).await?;
        let revoked = self
            .sessions
            .revoke_all_in(&mut transaction, identity_id, "admin mfa reset")
            .await?;
        let resource = identity_id.to_string();
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(actor),
                None,
                "admin.user.mfa.reset",
                Some(&resource),
                request_id,
                &serde_json::json!({
                    "user_id": identity_id,
                    "mfa_was_enabled": was_enabled,
                    "passkeys_removed": passkeys,
                    "revoked_sessions": revoked,
                }),
            )
            .await?;
        transaction.commit().await?;
        self.send_security_notice(
            identity_id,
            "Segundo factor desactivado por un administrador",
            "Un administrador de la plataforma ha desactivado tu verificación en dos pasos. \
             Vuelve a configurarla y cambia tu contraseña si no lo solicitaste.\n"
                .to_owned(),
        )
        .await;
        Ok(revoked)
    }

    /// Computes what a tenant requires from an identity and assurance level.
    ///
    /// This is the single policy decision used by login, tenant switching and
    /// every tenant-scoped request, so a client cannot pick a different rule by
    /// choosing a different entry point.
    pub async fn tenant_mfa_requirement(
        &self,
        identity_id: Uuid,
        aal: i16,
        organization_id: Uuid,
    ) -> Result<MfaRequirement, AuthnError> {
        let organization = self
            .organizations
            .find_by_id(organization_id)
            .await?
            .ok_or(AuthnError::InvalidCredentials)?;
        if organization.status != OrganizationStatus::Active {
            return Err(AuthnError::InvalidCredentials);
        }
        self.mfa_requirement_for(&organization, identity_id, aal)
            .await
    }

    async fn mfa_requirement_for(
        &self,
        organization: &neoid_organizations::Organization,
        identity_id: Uuid,
        aal: i16,
    ) -> Result<MfaRequirement, AuthnError> {
        if !organization.policy.mfa_required {
            return Ok(MfaRequirement::None);
        }
        let has_factor = self.has_second_factor(identity_id).await?;
        Ok(if !has_factor {
            MfaRequirement::Enrollment
        } else if aal < 2 {
            MfaRequirement::Verification
        } else {
            MfaRequirement::None
        })
    }

    /// Validates a session token and derives the active tenant's policy.
    ///
    /// This is the single place where a stored session becomes an effective
    /// one. If the active organization requires a second factor:
    ///
    /// - an identity without a confirmed factor gets an enrollment-restricted
    ///   session, even if the policy was enabled after the session was created;
    /// - an identity with a factor but a session below `aal = 2` gets
    ///   `mfa_verification_required`, so the gate only allows completing the
    ///   step-up or leaving the tenant.
    ///
    /// A missing, inactive or no-longer-member organization is dropped from the
    /// returned context instead of keeping a stale tenant selected. The stored
    /// flag is not mutated; the next switch or login resolves the real state.
    pub async fn session(&self, token: &str) -> Result<crate::session::SessionContext, AuthnError> {
        let context = self.sessions.validate(token).await;
        let mut context = match context {
            Ok(context) => context,
            Err(error) => {
                if matches!(error, crate::session::SessionError::Invalid) {
                    let hash = token::hash(token);
                    let expired: Option<Uuid> = sqlx::query_scalar(
                        "SELECT identity_id FROM sessions
                          WHERE token_hash = $1
                            AND (idle_expires_at <= now() OR absolute_expires_at <= now())",
                    )
                    .bind(hash.as_slice())
                    .fetch_optional(&self.pool)
                    .await?;
                    if let Some(identity_id) = expired {
                        self.audit_allowed(identity_id, "session.expired", None, None)
                            .await;
                    }
                }
                return Err(error.into());
            }
        };
        if let Some(organization_id) = context.organization_id {
            let membership = self
                .membership
                .membership_status(organization_id, context.identity_id)
                .await?;
            if membership == Some(MembershipStatus::Active) {
                match self
                    .tenant_mfa_requirement(context.identity_id, context.aal, organization_id)
                    .await?
                {
                    MfaRequirement::None => {
                        context.mfa_enrollment_required = false;
                        context.mfa_verification_required = false;
                    }
                    MfaRequirement::Enrollment => {
                        context.mfa_enrollment_required = true;
                        context.mfa_verification_required = false;
                    }
                    MfaRequirement::Verification => {
                        // The identity has a factor now (possibly enrolled from
                        // another device), so this session needs a step-up, not
                        // a new enrollment.
                        context.mfa_enrollment_required = false;
                        context.mfa_verification_required = true;
                    }
                }
            } else {
                // The membership disappeared while the session was alive. Drop
                // the stale tenant and its restriction instead of locking the
                // session to it.
                context.organization_id = None;
                context.mfa_enrollment_required = false;
                context.mfa_verification_required = false;
            }
        }
        Ok(context)
    }

    /// Changes the active organization and rotates the token.
    ///
    /// The destination policy is evaluated before the rotation, in the domain
    /// layer:
    ///
    /// - a tenant that does not require MFA keeps the current assurance;
    /// - a tenant that requires MFA and an identity without a factor rotates
    ///   into a restricted enrollment session;
    /// - a tenant that requires MFA and an identity with a factor but
    ///   `aal < 2` refuses the switch with `StepUpRequired` and leaves the
    ///   previous tenant selected, so an unverified session never carries the
    ///   new tenant.
    pub async fn switch_organization(
        &self,
        token: &str,
        organization_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<SessionToken, AuthnError> {
        let session = self.sessions.validate(token).await?;
        self.membership
            .switch_organization(session.identity_id, organization_id, request_id)
            .await?;
        let organization = self
            .organizations
            .find_by_id(organization_id)
            .await?
            .ok_or(AuthnError::InvalidCredentials)?;
        if organization.status != OrganizationStatus::Active {
            return Err(AuthnError::Tenant(MembershipError::NotAMember));
        }
        let limits = SessionLimits {
            idle_seconds: organization.policy.session_idle_seconds,
            absolute_seconds: organization.policy.session_absolute_seconds,
        };
        let mfa_enrollment_required = match self
            .mfa_requirement_for(&organization, session.identity_id, session.aal)
            .await?
        {
            MfaRequirement::None => false,
            MfaRequirement::Enrollment => true,
            MfaRequirement::Verification => return Err(AuthnError::StepUpRequired),
        };
        let rotated = self
            .sessions
            .rotate_with_organization(token, organization_id, limits, mfa_enrollment_required)
            .await?;
        let resource = organization_id.to_string();
        self.audit_allowed(
            session.identity_id,
            "tenant.switched",
            Some(&resource),
            request_id,
        )
        .await;
        if mfa_enrollment_required {
            self.audit_allowed(
                session.identity_id,
                "auth.mfa.enrollment_required",
                Some(&resource),
                request_id,
            )
            .await;
        }
        Ok(rotated)
    }

    /// Replaces the recovery codes after a fresh step-up.
    ///
    /// The step-up is consumed inside the same transaction that replaces the
    /// codes, so a double submission or a concurrent request cannot reuse the
    /// elevation. Old codes stop working as soon as this commits.
    pub async fn regenerate_recovery_codes(
        &self,
        session: &SessionContext,
        request_id: Option<&str>,
    ) -> Result<Vec<String>, AuthnError> {
        self.require_step_up(session).await?;
        let mfa = self.mfa.as_ref().ok_or(AuthnError::MfaNotConfigured)?;
        let mut transaction = self.pool.begin().await?;
        if !self
            .sessions
            .consume_step_up_in(&mut transaction, session.session_id)
            .await?
        {
            return Err(AuthnError::StepUpRequired);
        }
        let codes = mfa
            .regenerate_recovery_codes_in(&mut transaction, session.identity_id)
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(session.identity_id),
                None,
                "auth.mfa.recovery_codes.regenerated",
                Some("totp"),
                request_id,
                &serde_json::json!({ "count": codes.len() }),
            )
            .await?;
        transaction.commit().await?;
        self.send_security_notice(
            session.identity_id,
            "Códigos de recuperación regenerados",
            "Se han generado códigos de recuperación nuevos y los anteriores ya no funcionan.\n\n\
             Guárdalos en un lugar seguro. Si no has sido tú, cambia tu contraseña.\n"
                .to_owned(),
        )
        .await;
        Ok(codes)
    }

    /// Requests a password reset. Always succeeds to avoid enumeration.
    pub async fn request_password_reset(
        &self,
        email: &EmailAddress,
        ip: Option<&str>,
    ) -> Result<(), AuthnError> {
        let ip_key = ip.unwrap_or("unknown");
        let mut transaction = self.pool.begin().await?;
        self.reset_throttle
            .lock_account_in(&mut transaction, email.normalized())
            .await?;
        self.reset_throttle
            .lock_ip_in(&mut transaction, ip_key)
            .await?;
        if self
            .reset_throttle
            .check_in(&mut transaction, email.normalized(), ip_key)
            .await?
            .is_some()
        {
            // Same response as a real request: never reveal throttling.
            transaction.rollback().await?;
            return Ok(());
        }
        self.reset_throttle
            .record_failure_in(&mut transaction, email.normalized(), ip_key)
            .await?;
        transaction.commit().await?;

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
        let mut token_transaction = self.pool.begin().await?;
        sqlx::query(
            "UPDATE email_tokens SET used_at = now()
              WHERE identity_id = $1
                AND purpose = 'reset_password'
                AND used_at IS NULL",
        )
        .bind(identity_id)
        .execute(&mut *token_transaction)
        .await?;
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
        .execute(&mut *token_transaction)
        .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut token_transaction,
                Some(identity_id),
                None,
                "auth.recovery.requested",
                None,
                None,
                &serde_json::json!({}),
            )
            .await?;
        token_transaction.commit().await?;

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
    #[allow(clippy::too_many_lines)]
    pub async fn confirm_password_reset(
        &self,
        reset_token: &str,
        new_password: &str,
    ) -> Result<(), AuthnError> {
        let hash = token::hash(reset_token);
        let identity_hint: Option<Uuid> = sqlx::query_scalar(
            "SELECT identity_id FROM email_tokens
              WHERE token_hash = $1
                AND purpose = 'reset_password'
                AND used_at IS NULL
                AND expires_at > now()",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(identity_hint) = identity_hint else {
            return Err(AuthnError::InvalidCredentials);
        };
        // Resolve the policy before opening the transaction to avoid a nested
        // pool acquisition while the reset row and identity are locked.
        let policy = self.password_policy(identity_hint).await?;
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
        let locked: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
                .bind(identity_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if locked.is_none() {
            return Err(AuthnError::NotFound);
        }

        policy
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
        sqlx::query(
            "UPDATE mfa_challenges SET consumed_at = now()
              WHERE identity_id = $1 AND consumed_at IS NULL",
        )
        .bind(identity_id)
        .execute(&mut *transaction)
        .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(identity_id),
                None,
                "auth.recovery.completed",
                None,
                None,
                &serde_json::json!({}),
            )
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(identity_id),
                None,
                "session.revoked",
                Some("all"),
                None,
                &serde_json::json!({}),
            )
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

/// Traceable context supplied by the break-glass CLI.
///
/// The operator identity is deliberately not accepted as a free-form value: the
/// CLI has no authenticated principal, and recording a spoofable UUID would be
/// worse than recording `operator = "cli"`.
pub struct OperatorContext<'a> {
    /// Host or execution environment where the command ran.
    pub host: &'a str,
    /// Deployment environment (development, production, ...).
    pub environment: &'a str,
    /// Human-provided reason for the operation.
    pub reason: &'a str,
    /// Correlation id for logs and audit.
    pub request_id: &'a str,
}

/// Break-glass MFA reset invoked from the operator CLI.
///
/// This path is intentionally separate from [`AuthnService::reset_mfa`]: it has
/// no authenticated actor, so the audit event records `operator = "cli"` and no
/// identity. It still disables the factor, deletes recovery codes and
/// challenges, revokes every session and commits the audit event in the same
/// transaction.
pub async fn reset_mfa_for_operator(
    pool: PgPool,
    ring: MasterKeyRing,
    identity_id: Uuid,
    context: &OperatorContext<'_>,
) -> Result<u64, AuthnError> {
    let mfa = MfaService::new(pool.clone(), ring);
    let sessions = SessionService::new(pool.clone(), SessionConfig::default());
    let credentials = WebauthnCredentialService::new(pool.clone());
    let audit = AuditService::new(pool.clone());
    let mut transaction = pool.begin().await?;
    let identity =
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
            .bind(identity_id)
            .fetch_optional(&mut *transaction)
            .await?;
    if identity.is_none() {
        return Err(AuthnError::NotFound);
    }
    let was_enabled: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM totp_factors
              WHERE identity_id = $1
                AND confirmed_at IS NOT NULL
                AND disabled_at IS NULL
         ) OR EXISTS (
             SELECT 1 FROM webauthn_credentials WHERE identity_id = $1
         )",
    )
    .bind(identity_id)
    .fetch_one(&mut *transaction)
    .await?;
    mfa.disable_in(&mut transaction, identity_id).await?;
    let passkeys = credentials
        .delete_all_in(&mut transaction, identity_id)
        .await?;
    crate::webauthn::delete_challenges_in(&mut transaction, identity_id).await?;
    let revoked = sessions
        .revoke_all_in(&mut transaction, identity_id, "cli admin mfa reset")
        .await?;
    let resource = identity_id.to_string();
    audit
        .record_allowed_with_metadata_in(
            &mut transaction,
            None,
            None,
            "admin.user.mfa.reset",
            Some(&resource),
            Some(context.request_id),
            &serde_json::json!({
                "operator": "cli",
                "operator_identity_id": null,
                "host": context.host,
                "environment": context.environment,
                "reason": context.reason,
                "operation_id": context.request_id,
                "result": "completed",
                "user_id": identity_id,
                "mfa_was_enabled": was_enabled,
                "passkeys_removed": passkeys,
                "revoked_sessions": revoked,
            }),
        )
        .await?;
    transaction.commit().await?;
    Ok(revoked)
}
