//! WebAuthn/passkey ceremonies.
//!
//! The ceremony state is stored server-side in `webauthn_challenges` and bound
//! to the identity. A login ceremony also references the existing
//! `mfa_challenges` row, so completing the passkey assertion consumes the same
//! single-use challenge as TOTP. User verification is required and checked
//! again on the authentication result.

use std::sync::Arc;
use std::time::Duration;

use neoid_identity::{
    IdentityError, PasskeySummary, StoredWebauthnCredential, WebauthnCredentialService,
};
use sqlx::{PgConnection, PgPool, Row as _};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Webauthn,
    WebauthnBuilder, WebauthnError as WebauthnCoreError,
};

use crate::throttle::{DbThrottle, ThrottleConfig};

/// WebAuthn ceremony lifetime in seconds.
pub const WEBAUTHN_CHALLENGE_TTL_SECONDS: f64 = 300.0;
/// Attempts before a WebAuthn challenge is burned.
pub const MAX_WEBAUTHN_ATTEMPTS: i16 = 5;

/// A started registration ceremony.
#[derive(Debug, Clone)]
pub struct RegistrationStart {
    /// Identifier required to finish the ceremony.
    pub challenge_id: Uuid,
    /// Public-key credential creation options for the browser.
    pub options: CreationChallengeResponse,
}

/// A started authentication ceremony.
#[derive(Debug, Clone)]
pub struct AuthenticationStart {
    /// Identifier required to finish the ceremony.
    pub challenge_id: Uuid,
    /// Public-key request options for the browser.
    pub options: RequestChallengeResponse,
}

/// Result of a successful assertion.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedWebauthn {
    /// Identity that proved possession of the passkey.
    pub identity_id: Uuid,
    /// Credential row that was used.
    pub credential_row_id: Uuid,
}

/// WebAuthn failures.
#[derive(Debug, thiserror::Error)]
pub enum WebauthnError {
    /// The deployment has no relying-party configuration.
    #[error("webauthn is not configured")]
    Disabled,
    /// The identity has no registered passkeys.
    #[error("no passkey is registered")]
    NotEnabled,
    /// The challenge is unknown, expired, consumed or of the wrong kind.
    #[error("invalid webauthn challenge")]
    InvalidChallenge,
    /// The assertion or attestation is invalid.
    #[error("invalid webauthn credential")]
    InvalidCredential,
    /// The authenticator did not perform user verification.
    #[error("user verification is required")]
    UserVerificationRequired,
    /// The credential id is already registered.
    #[error("passkey is already registered")]
    DuplicateCredential,
    /// A throttle lock is active.
    #[error("too many attempts")]
    Locked(Duration),
    /// A stored credential is corrupt or belongs to another identity.
    #[error("stored passkey is invalid")]
    CorruptCredential,
    /// The relying-party configuration is invalid.
    #[error(transparent)]
    Core(#[from] WebauthnCoreError),
    /// Identity storage failed.
    #[error(transparent)]
    Identity(#[from] IdentityError),
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// The serialized ceremony state is invalid.
    #[error(transparent)]
    Serialization(#[from] serde_json::Error),
}

/// WebAuthn ceremonies and their server-side state.
#[derive(Clone)]
pub struct WebauthnService {
    webauthn: Webauthn,
    pool: PgPool,
    credentials: WebauthnCredentialService,
    login_throttle: Arc<DbThrottle>,
    step_up_throttle: Arc<DbThrottle>,
}

impl WebauthnService {
    /// Builds the relying party from validated configuration.
    pub fn new(
        pool: PgPool,
        rp_id: &str,
        rp_origin: &Url,
        rp_name: &str,
    ) -> Result<Self, WebauthnError> {
        let webauthn = WebauthnBuilder::new(rp_id, rp_origin)?
            .rp_name(rp_name)
            .allow_any_port(false)
            .build()?;
        Ok(Self {
            webauthn,
            credentials: WebauthnCredentialService::new(pool.clone()),
            // Shares the login-MFA scope and account key with TOTP, so failures
            // across both factors count against the same identity.
            login_throttle: Arc::new(DbThrottle::new(
                pool.clone(),
                ThrottleConfig {
                    base_backoff: Duration::ZERO,
                    max_backoff: Duration::ZERO,
                    ..ThrottleConfig::default()
                },
                "mfa-login",
            )),
            // Shares the TOTP step-up counters: both methods protect the same
            // account and must not be alternated to bypass the lock.
            step_up_throttle: Arc::new(DbThrottle::new(
                pool.clone(),
                ThrottleConfig::default(),
                "mfa-step-up",
            )),
            pool,
        })
    }

    /// Whether the identity has at least one passkey.
    pub async fn has_credentials(&self, identity_id: Uuid) -> Result<bool, WebauthnError> {
        Ok(self.credentials.has_credentials(identity_id).await?)
    }

    /// Whether the identity has a passkey inside a caller's transaction.
    pub(crate) async fn has_credentials_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<bool, WebauthnError> {
        Ok(self
            .credentials
            .has_credentials_in(connection, identity_id)
            .await?)
    }

    /// Starts registration for an authenticated identity.
    pub async fn start_registration(
        &self,
        identity_id: Uuid,
        account: &str,
    ) -> Result<RegistrationStart, WebauthnError> {
        let exclude = self.credentials.credential_ids(identity_id).await?;
        let (options, state) = self.webauthn.start_passkey_registration(
            identity_id,
            account,
            account,
            Some(exclude),
        )?;
        let state = serde_json::to_value(&state)?;
        let challenge_id = Uuid::now_v7();
        let mut transaction = self.pool.begin().await?;
        self.expire_live_in(&mut transaction, identity_id, "registration")
            .await?;
        sqlx::query(
            "INSERT INTO webauthn_challenges
                (id, identity_id, kind, state, expires_at)
             VALUES ($1, $2, 'registration', $3,
                     now() + make_interval(secs => $4))",
        )
        .bind(challenge_id)
        .bind(identity_id)
        .bind(state)
        .bind(WEBAUTHN_CHALLENGE_TTL_SECONDS)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(RegistrationStart {
            challenge_id,
            options,
        })
    }

    /// Completes registration and stores the passkey.
    ///
    /// The caller owns the transaction so it can rotate the session and write
    /// the audit event atomically.
    pub async fn consume_registration_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        challenge_id: Uuid,
        credential: &RegisterPublicKeyCredential,
        name: &str,
    ) -> Result<PasskeySummary, WebauthnError> {
        let row = sqlx::query(
            "SELECT id, state
               FROM webauthn_challenges
              WHERE id = $1
                AND identity_id = $2
                AND kind = 'registration'
                AND consumed_at IS NULL
                AND expires_at > now()
              FOR UPDATE",
        )
        .bind(challenge_id)
        .bind(identity_id)
        .fetch_optional(&mut *connection)
        .await?
        .ok_or(WebauthnError::InvalidChallenge)?;
        let state: PasskeyRegistration = serde_json::from_value(row.try_get("state")?)?;
        let passkey = match self
            .webauthn
            .finish_passkey_registration(credential, &state)
        {
            Ok(passkey) => passkey,
            Err(error) => {
                self.record_attempt_failure_in(connection, challenge_id)
                    .await?;
                return Err(error.into());
            }
        };
        let passkey_json = serde_json::to_value(&passkey)?;
        let id = match self
            .credentials
            .insert_in(
                connection,
                identity_id,
                passkey.cred_id(),
                &passkey_json,
                name,
            )
            .await
        {
            Ok(id) => id,
            Err(IdentityError::WebauthnDuplicate) => {
                self.record_attempt_failure_in(connection, challenge_id)
                    .await?;
                return Err(WebauthnError::DuplicateCredential);
            }
            Err(error) => return Err(error.into()),
        };
        sqlx::query("UPDATE webauthn_challenges SET consumed_at = now() WHERE id = $1")
            .bind(challenge_id)
            .execute(&mut *connection)
            .await?;
        let row = sqlx::query(
            "SELECT id, name,
                    to_char(created_at, 'YYYY-MM-DD HH24:MI') AS created_at,
                    to_char(last_used_at, 'YYYY-MM-DD HH24:MI') AS last_used_at
               FROM webauthn_credentials
              WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&mut *connection)
        .await?;
        Ok(PasskeySummary {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            created_at: row.try_get("created_at")?,
            last_used_at: row.try_get("last_used_at")?,
        })
    }

    /// Starts an assertion for a login challenge.
    pub async fn start_login_authentication(
        &self,
        login_challenge: &str,
        ip: Option<&str>,
    ) -> Result<AuthenticationStart, WebauthnError> {
        let hash = neoid_identity::token::hash(login_challenge);
        let row = sqlx::query(
            "SELECT id, identity_id
               FROM mfa_challenges
              WHERE token_hash = $1
                AND consumed_at IS NULL
                AND expires_at > now()",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?
        .ok_or(WebauthnError::InvalidChallenge)?;
        let mfa_challenge_id: Uuid = row.try_get("id")?;
        let identity_id: Uuid = row.try_get("identity_id")?;
        let passkeys = self.credentials.passkeys(identity_id).await?;
        if passkeys.is_empty() {
            return Err(WebauthnError::NotEnabled);
        }
        let passkeys = passkeys
            .iter()
            .map(passkey_from_stored)
            .collect::<Result<Vec<_>, _>>()?;
        let (options, state) = self.webauthn.start_passkey_authentication(&passkeys)?;
        let state = serde_json::to_value(&state)?;
        let challenge_id = Uuid::now_v7();
        let mut transaction = self.pool.begin().await?;
        self.expire_live_in(&mut transaction, identity_id, "authentication")
            .await?;
        sqlx::query(
            "INSERT INTO webauthn_challenges
                (id, identity_id, kind, mfa_challenge_id, state, ip, expires_at)
             VALUES ($1, $2, 'authentication', $3, $4, CAST($5 AS inet),
                     now() + make_interval(secs => $6))",
        )
        .bind(challenge_id)
        .bind(identity_id)
        .bind(mfa_challenge_id)
        .bind(state)
        .bind(ip)
        .bind(WEBAUTHN_CHALLENGE_TTL_SECONDS)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(AuthenticationStart {
            challenge_id,
            options,
        })
    }

    /// Starts a step-up assertion for an authenticated identity.
    pub async fn start_step_up(
        &self,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<AuthenticationStart, WebauthnError> {
        let passkeys = self.credentials.passkeys(identity_id).await?;
        if passkeys.is_empty() {
            return Err(WebauthnError::NotEnabled);
        }
        let passkeys = passkeys
            .iter()
            .map(passkey_from_stored)
            .collect::<Result<Vec<_>, _>>()?;
        let (options, state) = self.webauthn.start_passkey_authentication(&passkeys)?;
        let state = serde_json::to_value(&state)?;
        let challenge_id = Uuid::now_v7();
        let mut transaction = self.pool.begin().await?;
        self.expire_live_in(&mut transaction, identity_id, "step_up")
            .await?;
        sqlx::query(
            "INSERT INTO webauthn_challenges
                (id, identity_id, kind, state, ip, expires_at)
             VALUES ($1, $2, 'step_up', $3, CAST($4 AS inet),
                     now() + make_interval(secs => $5))",
        )
        .bind(challenge_id)
        .bind(identity_id)
        .bind(state)
        .bind(ip)
        .bind(WEBAUTHN_CHALLENGE_TTL_SECONDS)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(AuthenticationStart {
            challenge_id,
            options,
        })
    }

    /// Returns the identity waiting for a passkey assertion.
    pub(crate) async fn challenge_identity(
        &self,
        challenge_id: Uuid,
    ) -> Result<Uuid, WebauthnError> {
        sqlx::query_scalar(
            "SELECT identity_id FROM webauthn_challenges
              WHERE id = $1
                AND kind = 'authentication'
                AND consumed_at IS NULL
                AND expires_at > now()",
        )
        .bind(challenge_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(WebauthnError::InvalidChallenge)
    }

    /// Returns the identity waiting for a step-up assertion.
    pub(crate) async fn step_up_challenge_identity(
        &self,
        challenge_id: Uuid,
    ) -> Result<Uuid, WebauthnError> {
        sqlx::query_scalar(
            "SELECT identity_id FROM webauthn_challenges
              WHERE id = $1
                AND kind = 'step_up'
                AND consumed_at IS NULL
                AND expires_at > now()",
        )
        .bind(challenge_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(WebauthnError::InvalidChallenge)
    }

    /// Completes an assertion inside the caller's transaction.
    ///
    /// A failed assertion increments the attempt counter and the caller commits
    /// it, so repeated failures burn the challenge and feed the login throttle.
    pub(crate) async fn consume_authentication_in(
        &self,
        connection: &mut PgConnection,
        challenge_id: Uuid,
        credential: &PublicKeyCredential,
    ) -> Result<VerifiedWebauthn, WebauthnError> {
        let row = sqlx::query(
            "SELECT id, identity_id, mfa_challenge_id, state
               FROM webauthn_challenges
              WHERE id = $1
                AND kind = 'authentication'
                AND consumed_at IS NULL
                AND expires_at > now()
              FOR UPDATE",
        )
        .bind(challenge_id)
        .fetch_optional(&mut *connection)
        .await?
        .ok_or(WebauthnError::InvalidChallenge)?;
        let identity_id: Uuid = row.try_get("identity_id")?;
        let mfa_challenge_id: Uuid = row.try_get("mfa_challenge_id")?;
        // Lock the login challenge before validating the assertion. A
        // concurrent TOTP verification therefore cannot consume the same
        // challenge and create a second session.
        let login_live: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM mfa_challenges
              WHERE id = $1 AND consumed_at IS NULL AND expires_at > now()
              FOR UPDATE",
        )
        .bind(mfa_challenge_id)
        .fetch_optional(&mut *connection)
        .await?;
        if login_live.is_none() {
            self.record_attempt_failure_in(connection, challenge_id)
                .await?;
            return Err(WebauthnError::InvalidChallenge);
        }

        let stored = match self
            .verify_assertion_in(connection, identity_id, row.try_get("state")?, credential)
            .await
        {
            Ok(stored) => stored,
            Err(error) => {
                self.record_attempt_failure_in(connection, challenge_id)
                    .await?;
                return Err(error);
            }
        };

        sqlx::query("UPDATE webauthn_challenges SET consumed_at = now() WHERE id = $1")
            .bind(challenge_id)
            .execute(&mut *connection)
            .await?;
        let consumed = sqlx::query(
            "UPDATE mfa_challenges SET consumed_at = now()
              WHERE id = $1 AND consumed_at IS NULL",
        )
        .bind(mfa_challenge_id)
        .execute(&mut *connection)
        .await?;
        if consumed.rows_affected() != 1 {
            return Err(WebauthnError::InvalidChallenge);
        }
        Ok(VerifiedWebauthn {
            identity_id,
            credential_row_id: stored.id,
        })
    }

    /// Completes a step-up assertion inside the caller's transaction.
    pub(crate) async fn consume_step_up_in(
        &self,
        connection: &mut PgConnection,
        challenge_id: Uuid,
        identity_id: Uuid,
        credential: &PublicKeyCredential,
    ) -> Result<VerifiedWebauthn, WebauthnError> {
        let row = sqlx::query(
            "SELECT id, identity_id, state
               FROM webauthn_challenges
              WHERE id = $1
                AND kind = 'step_up'
                AND consumed_at IS NULL
                AND expires_at > now()
              FOR UPDATE",
        )
        .bind(challenge_id)
        .fetch_optional(&mut *connection)
        .await?
        .ok_or(WebauthnError::InvalidChallenge)?;
        if row.try_get::<Uuid, _>("identity_id")? != identity_id {
            self.record_attempt_failure_in(connection, challenge_id)
                .await?;
            return Err(WebauthnError::CorruptCredential);
        }

        let stored = match self
            .verify_assertion_in(connection, identity_id, row.try_get("state")?, credential)
            .await
        {
            Ok(stored) => stored,
            Err(error) => {
                self.record_attempt_failure_in(connection, challenge_id)
                    .await?;
                return Err(error);
            }
        };
        sqlx::query("UPDATE webauthn_challenges SET consumed_at = now() WHERE id = $1")
            .bind(challenge_id)
            .execute(&mut *connection)
            .await?;
        Ok(VerifiedWebauthn {
            identity_id,
            credential_row_id: stored.id,
        })
    }

    async fn verify_assertion_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        state: serde_json::Value,
        credential: &PublicKeyCredential,
    ) -> Result<StoredWebauthnCredential, WebauthnError> {
        let state: PasskeyAuthentication = serde_json::from_value(state)?;
        let result = self
            .webauthn
            .finish_passkey_authentication(credential, &state)?;
        if !result.user_verified() {
            return Err(WebauthnError::UserVerificationRequired);
        }
        let Some(stored) = self
            .credentials
            .find_by_credential_id_in(connection, result.cred_id())
            .await?
        else {
            return Err(WebauthnError::InvalidCredential);
        };
        if stored.identity_id != identity_id {
            return Err(WebauthnError::CorruptCredential);
        }

        let mut passkey: Passkey = serde_json::from_value(stored.passkey.clone())
            .map_err(|_| WebauthnError::CorruptCredential)?;
        if passkey.update_credential(&result) == Some(true) {
            let updated = serde_json::to_value(&passkey)?;
            self.credentials
                .update_passkey_in(connection, stored.id, identity_id, &updated)
                .await?;
        }
        self.credentials
            .mark_used_in(connection, stored.id, identity_id)
            .await?;
        Ok(stored)
    }

    /// Invalidates live challenges of an identity inside a caller's transaction.
    pub(crate) async fn invalidate_identity_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<(), WebauthnError> {
        sqlx::query(
            "UPDATE webauthn_challenges SET consumed_at = now()
              WHERE identity_id = $1 AND consumed_at IS NULL",
        )
        .bind(identity_id)
        .execute(&mut *connection)
        .await?;
        Ok(())
    }

    pub(crate) async fn lock_login_throttle_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), WebauthnError> {
        let account = format!("login-mfa:{identity_id}");
        self.login_throttle
            .lock_account_in(connection, &account)
            .await?;
        self.login_throttle
            .lock_ip_in(connection, ip.unwrap_or("unknown"))
            .await?;
        Ok(())
    }

    pub(crate) async fn check_login_throttle_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), WebauthnError> {
        let account = format!("login-mfa:{identity_id}");
        match self
            .login_throttle
            .check_in(connection, &account, ip.unwrap_or("unknown"))
            .await?
        {
            Some(retry_after) => Err(WebauthnError::Locked(retry_after)),
            None => Ok(()),
        }
    }

    pub(crate) async fn record_login_success_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<(), WebauthnError> {
        let account = format!("login-mfa:{identity_id}");
        self.login_throttle
            .record_success_in(connection, &account)
            .await?;
        Ok(())
    }

    pub(crate) async fn record_login_failure_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), WebauthnError> {
        let account = format!("login-mfa:{identity_id}");
        self.login_throttle
            .record_failure_in(connection, &account, ip.unwrap_or("unknown"))
            .await?;
        Ok(())
    }

    pub(crate) async fn lock_step_up_throttle_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), WebauthnError> {
        let account = identity_id.to_string();
        self.step_up_throttle
            .lock_account_in(connection, &account)
            .await?;
        self.step_up_throttle
            .lock_ip_in(connection, ip.unwrap_or("unknown"))
            .await?;
        Ok(())
    }

    pub(crate) async fn check_step_up_throttle_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), WebauthnError> {
        let account = identity_id.to_string();
        match self
            .step_up_throttle
            .check_in(connection, &account, ip.unwrap_or("unknown"))
            .await?
        {
            Some(retry_after) => Err(WebauthnError::Locked(retry_after)),
            None => Ok(()),
        }
    }

    pub(crate) async fn record_step_up_success_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<(), WebauthnError> {
        self.step_up_throttle
            .record_success_in(connection, &identity_id.to_string())
            .await?;
        Ok(())
    }

    pub(crate) async fn record_step_up_failure_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), WebauthnError> {
        self.step_up_throttle
            .record_failure_in(
                connection,
                &identity_id.to_string(),
                ip.unwrap_or("unknown"),
            )
            .await?;
        Ok(())
    }

    async fn record_attempt_failure_in(
        &self,
        connection: &mut PgConnection,
        challenge_id: Uuid,
    ) -> Result<(), WebauthnError> {
        sqlx::query(
            "UPDATE webauthn_challenges
                SET attempts = attempts + 1,
                    consumed_at = CASE WHEN attempts + 1 >= $2
                                       THEN now() ELSE consumed_at END
              WHERE id = $1",
        )
        .bind(challenge_id)
        .bind(MAX_WEBAUTHN_ATTEMPTS)
        .execute(&mut *connection)
        .await?;
        Ok(())
    }

    async fn expire_live_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        kind: &str,
    ) -> Result<(), WebauthnError> {
        sqlx::query(
            "UPDATE webauthn_challenges SET consumed_at = now()
              WHERE identity_id = $1 AND kind = $2 AND consumed_at IS NULL",
        )
        .bind(identity_id)
        .bind(kind)
        .execute(&mut *connection)
        .await?;
        Ok(())
    }
}

/// Deletes every WebAuthn challenge of an identity inside a transaction.
pub(crate) async fn delete_challenges_in(
    connection: &mut PgConnection,
    identity_id: Uuid,
) -> Result<(), WebauthnError> {
    sqlx::query("DELETE FROM webauthn_challenges WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Converts a stored credential into a `webauthn-rs` passkey.
pub fn passkey_from_stored(stored: &StoredWebauthnCredential) -> Result<Passkey, WebauthnError> {
    serde_json::from_value(stored.passkey.clone()).map_err(|_| WebauthnError::CorruptCredential)
}

/// Parses a browser registration credential without exposing `webauthn-rs`
/// types to the HTTP layer.
pub fn parse_registration_credential(
    value: serde_json::Value,
) -> Result<RegisterPublicKeyCredential, WebauthnError> {
    serde_json::from_value(value).map_err(WebauthnError::Serialization)
}

/// Parses a browser authentication credential without exposing `webauthn-rs`
/// types to the HTTP layer.
pub fn parse_authentication_credential(
    value: serde_json::Value,
) -> Result<PublicKeyCredential, WebauthnError> {
    serde_json::from_value(value).map_err(WebauthnError::Serialization)
}

#[cfg(test)]
mod tests {
    use webauthn_rs::prelude::WebauthnBuilder;

    use url::Url;
    use uuid::Uuid;

    #[test]
    fn registration_start_exposes_the_inner_options() {
        let origin = Url::parse("https://id.example.com").expect("origin");
        let webauthn = WebauthnBuilder::new("id.example.com", &origin)
            .expect("builder")
            .build()
            .expect("webauthn");
        let (options, _) = webauthn
            .start_passkey_registration(Uuid::now_v7(), "user@example.com", "User", None)
            .expect("challenge");
        let value = serde_json::to_value(options.public_key).expect("json");
        assert!(value.get("challenge").is_some());
        assert!(value.get("user").is_some());
        assert!(value.get("publicKey").is_none());
    }
}
