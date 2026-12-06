//! TOTP (RFC 6238), recovery codes and login challenges.
//!
//! The factor secret is encrypted with AES-256-GCM and bound to the factor id
//! as additional authenticated data. Verification is replay-safe: the accepted
//! time step is persisted and a code can never be accepted twice.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use hmac::{Hmac, Mac as _};
use neoid_core::crypto::{
    CURRENT_CRYPTO_VERSION, CryptoError, MasterKeyRing, hkdf_sha256, supports_crypto_version,
};
use qrcode::QrCode;
use qrcode::render::svg;
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::throttle::{DbThrottle, ThrottleConfig};

/// Number of recovery codes issued with a factor.
pub const RECOVERY_CODE_COUNT: usize = 10;
/// Challenge lifetime in seconds.
pub const CHALLENGE_TTL_SECONDS: f64 = 300.0;
/// Attempts before a challenge is burned.
pub const MAX_CHALLENGE_ATTEMPTS: i16 = 5;
/// RFC 6238 defaults.
pub const TOTP_DIGITS: u32 = 6;
/// RFC 6238 time step.
pub const TOTP_PERIOD: u64 = 30;
/// Accepted clock drift, in steps.
pub const TOTP_WINDOW: u64 = 1;

const SECRET_BYTES: usize = 20;
const RECOVERY_BYTES: usize = 16;

/// A pending TOTP enrollment.
#[derive(Debug, Clone)]
pub struct Enrollment {
    /// Factor identifier used to confirm the enrollment.
    pub factor_id: Uuid,
    /// Base32 secret for manual entry.
    pub secret: String,
    /// `otpauth://` URI for authenticator applications.
    pub otpauth_uri: String,
    /// QR rendered as an SVG `data:` URI.
    pub qr_data_uri: String,
}

/// Current second-factor state of an identity.
#[derive(Debug, Clone)]
pub struct MfaStatus {
    /// Whether a confirmed factor exists.
    pub enabled: bool,
    /// Active factor identifier.
    pub factor_id: Option<Uuid>,
    /// Confirmation timestamp, formatted for display.
    pub confirmed_at: Option<String>,
    /// Recovery codes that have not been consumed.
    pub recovery_remaining: i64,
}

/// Result of a successful second-factor check.
#[derive(Debug, Clone, Copy)]
pub struct Verified {
    /// Identity that proved possession of the factor.
    pub identity_id: Uuid,
    /// Method recorded in `amr`: `totp` or `recovery`.
    pub method: &'static str,
}

/// Second-factor failures.
#[derive(Debug, thiserror::Error)]
pub enum MfaError {
    /// A confirmed factor already exists.
    #[error("second factor is already enabled")]
    AlreadyEnabled,
    /// No confirmed factor exists.
    #[error("second factor is not enabled")]
    NotEnabled,
    /// The code is wrong, expired or belongs to another step.
    #[error("invalid verification code")]
    InvalidCode,
    /// The code was accepted before.
    #[error("verification code was already used")]
    Replayed,
    /// Too many attempts; retry after the given duration.
    #[error("too many attempts")]
    Locked(Duration),
    /// Secure randomness failed.
    #[error("secure randomness is unavailable")]
    Random,
    /// The QR could not be rendered.
    #[error("cannot render the enrollment QR")]
    Qr,
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// The factor secret cannot be decrypted with the configured master keys.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

impl From<neoid_identity::token::TokenError> for MfaError {
    fn from(_: neoid_identity::token::TokenError) -> Self {
        Self::Random
    }
}

/// TOTP factors, recovery codes and challenges.
#[derive(Clone)]
pub struct MfaService {
    pool: PgPool,
    ring: MasterKeyRing,
    issuer: String,
    throttle: Arc<DbThrottle>,
    mfa_login_throttle: Arc<DbThrottle>,
}

impl MfaService {
    /// Builds the service from the instance key ring.
    #[must_use]
    pub fn new(pool: PgPool, ring: MasterKeyRing) -> Self {
        Self {
            pool: pool.clone(),
            ring,
            issuer: "NeoID".to_owned(),
            throttle: Arc::new(DbThrottle::new(
                pool.clone(),
                ThrottleConfig::default(),
                "mfa-step-up",
            )),
            // Login MFA failures are tracked across challenges. Exponential
            // backoff is disabled; only the account/IP lock applies.
            mfa_login_throttle: Arc::new(DbThrottle::new(
                pool,
                ThrottleConfig {
                    base_backoff: Duration::ZERO,
                    max_backoff: Duration::ZERO,
                    ..ThrottleConfig::default()
                },
                "mfa-login",
            )),
        }
    }

    /// Sets the label shown by authenticator applications.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = issuer.into();
        self
    }

    fn encrypt(
        &self,
        value: &[u8],
        factor_id: Uuid,
        identity_id: Uuid,
    ) -> Result<(Vec<u8>, Vec<u8>, i16, i16), MfaError> {
        let key_version = self.ring.active_version();
        let crypto_version = CURRENT_CRYPTO_VERSION;
        let key = Zeroizing::new(derive_key(self.ring.active_key(), crypto_version)?);
        let aad = factor_aad(crypto_version, factor_id, identity_id);
        let (ciphertext, nonce) = encrypt_value(&key, value, &aad)?;
        Ok((ciphertext, nonce, key_version, crypto_version))
    }

    fn decrypt(
        &self,
        ciphertext: &[u8],
        nonce: &[u8],
        key_version: i16,
        crypto_version: i16,
        factor_id: Uuid,
        identity_id: Uuid,
    ) -> Result<Vec<u8>, MfaError> {
        if !supports_crypto_version(crypto_version) {
            return Err(CryptoError::UnsupportedVersion(crypto_version).into());
        }
        let key = Zeroizing::new(derive_key(self.ring.key_for(key_version)?, crypto_version)?);
        let aad = factor_aad(crypto_version, factor_id, identity_id);
        Ok(decrypt_value(&key, ciphertext, nonce, &aad)?)
    }

    /// Whether the identity has a confirmed, enabled factor.
    pub async fn has_active_factor(&self, identity_id: Uuid) -> Result<bool, MfaError> {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM totp_factors
                  WHERE identity_id = $1
                    AND confirmed_at IS NOT NULL
                    AND disabled_at IS NULL
             )",
        )
        .bind(identity_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(active)
    }

    /// Reads the current factor state.
    pub async fn status(&self, identity_id: Uuid) -> Result<MfaStatus, MfaError> {
        let row = sqlx::query(
            "SELECT id,
                    to_char(confirmed_at, 'YYYY-MM-DD HH24:MI') AS confirmed_at,
                    (SELECT count(*) FROM recovery_codes r
                      WHERE r.identity_id = $1 AND r.used_at IS NULL) AS remaining
               FROM totp_factors
              WHERE identity_id = $1
                AND confirmed_at IS NOT NULL
                AND disabled_at IS NULL",
        )
        .bind(identity_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(MfaStatus {
                enabled: false,
                factor_id: None,
                confirmed_at: None,
                recovery_remaining: 0,
            });
        };
        Ok(MfaStatus {
            enabled: true,
            factor_id: Some(row.try_get("id")?),
            confirmed_at: row.try_get("confirmed_at")?,
            recovery_remaining: row.try_get("remaining")?,
        })
    }

    /// Starts an enrollment and returns the secret, URI and QR.
    pub async fn start_enrollment(
        &self,
        identity_id: Uuid,
        account: &str,
    ) -> Result<Enrollment, MfaError> {
        if self.has_active_factor(identity_id).await? {
            return Err(MfaError::AlreadyEnabled);
        }
        sqlx::query(
            "UPDATE totp_factors SET disabled_at = now()
              WHERE identity_id = $1 AND confirmed_at IS NULL AND disabled_at IS NULL",
        )
        .bind(identity_id)
        .execute(&self.pool)
        .await?;

        let factor_id = Uuid::now_v7();
        let secret = random_secret()?;
        let (ciphertext, nonce, key_version, crypto_version) =
            self.encrypt(secret.as_bytes(), factor_id, identity_id)?;
        sqlx::query(
            "INSERT INTO totp_factors
                (id, identity_id, secret_ciphertext, secret_nonce,
                 secret_key_version, secret_crypto_version)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(factor_id)
        .bind(identity_id)
        .bind(ciphertext)
        .bind(nonce)
        .bind(key_version)
        .bind(crypto_version)
        .execute(&self.pool)
        .await?;

        let otpauth_uri = self.otpauth_uri(account, &secret);
        let qr_data_uri = qr_data_uri(&otpauth_uri)?;
        Ok(Enrollment {
            factor_id,
            secret,
            otpauth_uri,
            qr_data_uri,
        })
    }

    fn otpauth_uri(&self, account: &str, secret: &str) -> String {
        let issuer = percent_encode(&self.issuer);
        let account = percent_encode(account);
        format!(
            "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}\
             &algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD}"
        )
    }

    /// Confirmes a pending factor and returns the recovery codes once.
    pub async fn confirm_enrollment(
        &self,
        identity_id: Uuid,
        factor_id: Uuid,
        code: &str,
    ) -> Result<Vec<String>, MfaError> {
        let mut transaction = self.pool.begin().await?;
        let codes = self
            .confirm_enrollment_in(&mut transaction, identity_id, factor_id, code)
            .await?;
        transaction.commit().await?;
        Ok(codes)
    }

    /// Confirms enrollment inside a caller's transaction.
    pub(crate) async fn confirm_enrollment_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
        factor_id: Uuid,
        code: &str,
    ) -> Result<Vec<String>, MfaError> {
        let now = unix_now();
        let factor = sqlx::query(
            "SELECT secret_ciphertext, secret_nonce, secret_key_version,
                    secret_crypto_version, digits, period
               FROM totp_factors
              WHERE id = $1 AND identity_id = $2
                AND confirmed_at IS NULL AND disabled_at IS NULL
              FOR UPDATE",
        )
        .bind(factor_id)
        .bind(identity_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(MfaError::NotEnabled)?;

        let Some(step) = self.verify_factor_row(factor_id, identity_id, &factor, code, now)? else {
            return Err(MfaError::InvalidCode);
        };
        sqlx::query(
            "UPDATE totp_factors
                SET confirmed_at = now(), last_used_step = $2
              WHERE id = $1",
        )
        .bind(factor_id)
        .bind(step)
        .execute(&mut *transaction)
        .await?;

        let codes = generate_recovery_codes()?;
        sqlx::query("DELETE FROM recovery_codes WHERE identity_id = $1")
            .bind(identity_id)
            .execute(&mut *transaction)
            .await?;
        for code in &codes {
            let hash = code_hash(code);
            sqlx::query(
                "INSERT INTO recovery_codes (id, identity_id, code_hash)
                 VALUES ($1, $2, $3)",
            )
            .bind(Uuid::now_v7())
            .bind(identity_id)
            .bind(hash.as_slice())
            .execute(&mut *transaction)
            .await?;
        }
        Ok(codes)
    }

    /// Replaces the recovery codes inside a caller's transaction.
    ///
    /// The factor row is locked, so two concurrent regenerations serialize and
    /// only one set is valid. The caller must have verified a fresh step-up
    /// before calling this.
    pub(crate) async fn regenerate_recovery_codes_in(
        &self,
        transaction: &mut sqlx::PgConnection,
        identity_id: Uuid,
    ) -> Result<Vec<String>, MfaError> {
        let factor = sqlx::query(
            "SELECT id FROM totp_factors
              WHERE identity_id = $1
                AND confirmed_at IS NOT NULL
                AND disabled_at IS NULL
              FOR UPDATE",
        )
        .bind(identity_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if factor.is_none() {
            return Err(MfaError::NotEnabled);
        }
        let codes = generate_recovery_codes()?;
        sqlx::query("DELETE FROM recovery_codes WHERE identity_id = $1")
            .bind(identity_id)
            .execute(&mut *transaction)
            .await?;
        for code in &codes {
            let hash = code_hash(code);
            sqlx::query(
                "INSERT INTO recovery_codes (id, identity_id, code_hash)
                 VALUES ($1, $2, $3)",
            )
            .bind(Uuid::now_v7())
            .bind(identity_id)
            .bind(hash.as_slice())
            .execute(&mut *transaction)
            .await?;
        }
        Ok(codes)
    }

    /// Whether the identity has a confirmed, active factor.
    pub(crate) async fn has_active_factor_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<bool, MfaError> {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM totp_factors
                  WHERE identity_id = $1
                    AND confirmed_at IS NOT NULL
                    AND disabled_at IS NULL
             )",
        )
        .bind(identity_id)
        .fetch_one(&mut *connection)
        .await?;
        Ok(active)
    }

    /// Creates a short-lived login challenge after a valid password.
    pub async fn create_challenge(
        &self,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<String, MfaError> {
        let mut transaction = self.pool.begin().await?;
        let token = self
            .create_challenge_in(&mut transaction, identity_id, ip)
            .await?;
        transaction.commit().await?;
        Ok(token)
    }

    /// Creates a login challenge inside the caller's transaction.
    pub(crate) async fn create_challenge_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<String, MfaError> {
        create_challenge_row_in(connection, identity_id, ip).await
    }

    /// Returns the identity bound to a login challenge.
    pub(crate) async fn challenge_identity(&self, challenge: &str) -> Result<Uuid, MfaError> {
        let hash = neoid_identity::token::hash(challenge);
        sqlx::query_scalar("SELECT identity_id FROM mfa_challenges WHERE token_hash = $1")
            .bind(hash.as_slice())
            .fetch_optional(&self.pool)
            .await?
            .ok_or(MfaError::InvalidCode)
    }

    /// Serializes a login challenge attempt for the identity and address.
    pub(crate) async fn lock_login_throttle_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), MfaError> {
        let account = format!("login-mfa:{identity_id}");
        self.mfa_login_throttle
            .lock_account_in(transaction, &account)
            .await?;
        self.mfa_login_throttle
            .lock_ip_in(transaction, ip.unwrap_or("unknown"))
            .await?;
        Ok(())
    }

    /// Rejects a login challenge while the account or address is locked.
    pub(crate) async fn check_login_throttle_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), MfaError> {
        let account = format!("login-mfa:{identity_id}");
        match self
            .mfa_login_throttle
            .check_in(transaction, &account, ip.unwrap_or("unknown"))
            .await?
        {
            Some(retry_after) => Err(MfaError::Locked(retry_after)),
            None => Ok(()),
        }
    }

    /// Clears the account failures after a successful login.
    pub(crate) async fn record_login_success_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<(), MfaError> {
        let account = format!("login-mfa:{identity_id}");
        self.mfa_login_throttle
            .record_success_in(transaction, &account)
            .await?;
        Ok(())
    }

    /// Records a failed login challenge.
    pub(crate) async fn record_login_failure_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
        ip: Option<&str>,
    ) -> Result<(), MfaError> {
        let account = format!("login-mfa:{identity_id}");
        self.mfa_login_throttle
            .record_failure_in(transaction, &account, ip.unwrap_or("unknown"))
            .await?;
        Ok(())
    }

    /// Consumes a login challenge with a TOTP or recovery code.
    pub async fn consume_challenge(
        &self,
        challenge: &str,
        code: &str,
        now: u64,
        ip: Option<&str>,
    ) -> Result<Verified, MfaError> {
        let identity_id = self.challenge_identity(challenge).await?;
        let mut transaction = self.pool.begin().await?;
        self.lock_login_throttle_in(&mut transaction, identity_id, ip)
            .await?;
        self.check_login_throttle_in(&mut transaction, identity_id, ip)
            .await?;
        match self
            .consume_challenge_in(&mut transaction, challenge, code, now)
            .await
        {
            Ok(verified) => {
                self.record_login_success_in(&mut transaction, identity_id)
                    .await?;
                transaction.commit().await?;
                Ok(verified)
            }
            Err(error @ MfaError::Crypto(_)) => {
                // A broken key is an operational failure, not a wrong code.
                // Leave the challenge and the throttle untouched.
                transaction.rollback().await?;
                Err(error)
            }
            Err(error) => {
                self.record_login_failure_in(&mut transaction, identity_id, ip)
                    .await?;
                transaction.commit().await?;
                Err(error)
            }
        }
    }

    /// Consumes a challenge inside the caller's transaction.
    ///
    /// The caller owns commit/rollback and the throttle bookkeeping, so the
    /// identity lock, challenge consumption and session insert can share one
    /// database connection.
    pub(crate) async fn consume_challenge_in(
        &self,
        transaction: &mut PgConnection,
        challenge: &str,
        code: &str,
        now: u64,
    ) -> Result<Verified, MfaError> {
        let hash = neoid_identity::token::hash(challenge);
        let row = sqlx::query(
            "SELECT id, identity_id
               FROM mfa_challenges
              WHERE token_hash = $1
                AND consumed_at IS NULL
                AND expires_at > now()
              FOR UPDATE",
        )
        .bind(hash.as_slice())
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(MfaError::InvalidCode)?;
        let challenge_id: Uuid = row.try_get("id")?;
        let identity_id: Uuid = row.try_get("identity_id")?;

        match self
            .verify_identity_code_in(transaction, identity_id, code, now)
            .await
        {
            Ok(method) => {
                sqlx::query("UPDATE mfa_challenges SET consumed_at = now() WHERE id = $1")
                    .bind(challenge_id)
                    .execute(&mut *transaction)
                    .await?;
                Ok(Verified {
                    identity_id,
                    method,
                })
            }
            Err(error @ MfaError::Crypto(_)) => Err(error),
            Err(error) => {
                sqlx::query(
                    "UPDATE mfa_challenges
                        SET attempts = attempts + 1,
                            consumed_at = CASE WHEN attempts + 1 >= $2
                                               THEN now() ELSE consumed_at END
                      WHERE id = $1",
                )
                .bind(challenge_id)
                .bind(MAX_CHALLENGE_ATTEMPTS)
                .execute(&mut *transaction)
                .await?;
                Err(error)
            }
        }
    }

    /// Verifies a code for an authenticated session (step-up).
    pub async fn verify_identity_code(
        &self,
        identity_id: Uuid,
        code: &str,
        ip: Option<&str>,
    ) -> Result<&'static str, MfaError> {
        let account = identity_id.to_string();
        let ip_key = ip.unwrap_or("unknown");
        let now = unix_now();
        let mut transaction = self.pool.begin().await?;
        self.throttle
            .lock_account_in(&mut transaction, &account)
            .await?;
        self.throttle.lock_ip_in(&mut transaction, ip_key).await?;
        if let Some(retry_after) = self
            .throttle
            .check_in(&mut transaction, &account, ip_key)
            .await?
        {
            transaction.rollback().await?;
            return Err(MfaError::Locked(retry_after));
        }
        let result = self
            .verify_identity_code_in(&mut transaction, identity_id, code, now)
            .await;
        match result {
            Ok(method) => {
                self.throttle
                    .record_success_in(&mut transaction, &account)
                    .await?;
                transaction.commit().await?;
                Ok(method)
            }
            Err(error @ MfaError::Crypto(_)) => {
                transaction.rollback().await?;
                Err(error)
            }
            Err(error) => {
                self.throttle
                    .record_failure_in(&mut transaction, &account, ip_key)
                    .await?;
                transaction.commit().await?;
                Err(error)
            }
        }
    }

    async fn verify_identity_code_in(
        &self,
        transaction: &mut sqlx::PgConnection,
        identity_id: Uuid,
        code: &str,
        now: u64,
    ) -> Result<&'static str, MfaError> {
        let factor = sqlx::query(
            "SELECT id, secret_ciphertext, secret_nonce, secret_key_version,
                    secret_crypto_version, digits, period, last_used_step
               FROM totp_factors
              WHERE identity_id = $1
                AND confirmed_at IS NOT NULL
                AND disabled_at IS NULL
              FOR UPDATE",
        )
        .bind(identity_id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(MfaError::NotEnabled)?;
        let factor_id: Uuid = factor.try_get("id")?;

        // A decryption failure must not be reported as a wrong code: the user
        // still owns recovery codes, which are hashes and do not depend on the
        // master key. Try them before surfacing the operational failure.
        let mut crypto_error = None;
        match self.verify_factor_row(factor_id, identity_id, &factor, code, now) {
            Ok(Some(step)) => {
                let updated = sqlx::query(
                    "UPDATE totp_factors SET last_used_step = $2
                      WHERE id = $1
                        AND (last_used_step IS NULL OR last_used_step < $2)",
                )
                .bind(factor_id)
                .bind(step)
                .execute(&mut *transaction)
                .await?;
                if updated.rows_affected() == 0 {
                    return Err(MfaError::Replayed);
                }
                return Ok("totp");
            }
            Ok(None) => {}
            Err(error @ MfaError::Crypto(_)) => {
                tracing::error!(
                    %error,
                    %identity_id,
                    %factor_id,
                    "cannot decrypt the TOTP secret; trying recovery codes"
                );
                crypto_error = Some(error);
            }
            Err(error) => return Err(error),
        }

        let Some(hash) = recovery_hash(code) else {
            return Err(crypto_error.unwrap_or(MfaError::InvalidCode));
        };
        let used = sqlx::query(
            "UPDATE recovery_codes SET used_at = now()
              WHERE identity_id = $1 AND code_hash = $2 AND used_at IS NULL
              RETURNING id",
        )
        .bind(identity_id)
        .bind(hash.as_slice())
        .fetch_optional(&mut *transaction)
        .await?;
        if used.is_some() {
            Ok("recovery")
        } else {
            Err(crypto_error.unwrap_or(MfaError::InvalidCode))
        }
    }

    fn verify_factor_row(
        &self,
        factor_id: Uuid,
        identity_id: Uuid,
        factor: &sqlx::postgres::PgRow,
        code: &str,
        now: u64,
    ) -> Result<Option<i64>, MfaError> {
        let ciphertext: Vec<u8> = factor.try_get("secret_ciphertext")?;
        let nonce: Vec<u8> = factor.try_get("secret_nonce")?;
        let key_version: i16 = factor.try_get("secret_key_version")?;
        let crypto_version: i16 = factor.try_get("secret_crypto_version")?;
        let secret = self.decrypt(
            &ciphertext,
            &nonce,
            key_version,
            crypto_version,
            factor_id,
            identity_id,
        )?;
        let secret = Zeroizing::new(String::from_utf8(secret).map_err(|_| MfaError::InvalidCode)?);
        let secret = Zeroizing::new(
            BASE32_NOPAD
                .decode(secret.as_bytes())
                .map_err(|_| MfaError::InvalidCode)?,
        );
        let digits = u32::try_from(factor.try_get::<i16, _>("digits")?)
            .map_err(|_| MfaError::InvalidCode)?;
        let period = u64::try_from(factor.try_get::<i16, _>("period")?)
            .map_err(|_| MfaError::InvalidCode)?;
        matching_step(&secret, code, digits, period, now, TOTP_WINDOW)
            .map(|step| i64::try_from(step).map_err(|_| MfaError::InvalidCode))
            .transpose()
    }

    /// Disables the factor and deletes the recovery codes.
    pub async fn disable(&self, identity_id: Uuid) -> Result<(), MfaError> {
        let mut transaction = self.pool.begin().await?;
        self.disable_in(&mut transaction, identity_id).await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Disables the factor inside a caller's transaction.
    pub(crate) async fn disable_in(
        &self,
        transaction: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<(), MfaError> {
        sqlx::query(
            "UPDATE totp_factors SET disabled_at = now()
              WHERE identity_id = $1 AND disabled_at IS NULL",
        )
        .bind(identity_id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query("DELETE FROM recovery_codes WHERE identity_id = $1")
            .bind(identity_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query("DELETE FROM mfa_challenges WHERE identity_id = $1")
            .bind(identity_id)
            .execute(&mut *transaction)
            .await?;
        Ok(())
    }
}

/// Creates the single-use login challenge row.
///
/// Shared by the TOTP service and by passkey-only deployments, where no TOTP
/// factor service is configured but the WebAuthn ceremony still needs a login
/// challenge to consume.
pub(crate) async fn create_challenge_row_in(
    connection: &mut PgConnection,
    identity_id: Uuid,
    ip: Option<&str>,
) -> Result<String, MfaError> {
    let token = neoid_identity::token::PlainToken::generate()?;
    let hash = neoid_identity::token::hash(token.expose());
    sqlx::query(
        "UPDATE mfa_challenges SET consumed_at = now()
          WHERE identity_id = $1 AND consumed_at IS NULL",
    )
    .bind(identity_id)
    .execute(&mut *connection)
    .await?;
    sqlx::query(
        "INSERT INTO mfa_challenges
            (id, identity_id, token_hash, ip, expires_at)
         VALUES ($1, $2, $3, CAST($4 AS inet),
                 now() + make_interval(secs => $5))",
    )
    .bind(Uuid::now_v7())
    .bind(identity_id)
    .bind(hash.as_slice())
    .bind(ip)
    .bind(CHALLENGE_TTL_SECONDS)
    .execute(&mut *connection)
    .await?;
    Ok(token.expose().to_owned())
}

fn derive_key(master_key: &str, crypto_version: i16) -> Result<[u8; 32], CryptoError> {
    if !supports_crypto_version(crypto_version) {
        return Err(CryptoError::UnsupportedVersion(crypto_version));
    }
    if crypto_version >= 2 {
        return hkdf_sha256(master_key, b"neoid/mfa/v2");
    }
    let mut hasher = Sha256::new();
    hasher.update(master_key.as_bytes());
    hasher.update(b"neoid.mfa.v1");
    Ok(hasher.finalize().into())
}

fn factor_aad(crypto_version: i16, factor_id: Uuid, identity_id: Uuid) -> Vec<u8> {
    if crypto_version >= 2 {
        let mut aad = Vec::with_capacity(32);
        aad.extend_from_slice(factor_id.as_bytes());
        aad.extend_from_slice(identity_id.as_bytes());
        aad
    } else {
        factor_id.as_bytes().to_vec()
    }
}

fn encrypt_value(
    key: &[u8; 32],
    value: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Encrypt)?;
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: value, aad })
        .map_err(|_| CryptoError::Encrypt)?;
    Ok((ciphertext, nonce.to_vec()))
}

fn decrypt_value(
    key: &[u8; 32],
    ciphertext: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let nonce: &[u8; 12] = nonce.try_into().map_err(|_| CryptoError::InvalidNonce)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Decrypt)?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
}

/// Re-encrypts every TOTP secret with the active master key.
///
/// Rows already at the active version are skipped, so the operation is
/// idempotent and can resume after an interruption. Each batch is a separate
/// transaction and locks only the rows it reads.
pub async fn reencrypt_totp_secrets(
    pool: &PgPool,
    ring: &MasterKeyRing,
    target_version: i16,
    batch_size: i64,
) -> Result<u64, MfaError> {
    reencrypt_totp_secrets_scoped(pool, ring, target_version, batch_size, None).await
}

/// Re-encrypts the TOTP secrets of one identity. Useful for targeted recovery
/// and for tests that must not touch factors created by other scenarios.
pub async fn reencrypt_totp_secrets_for_identity(
    pool: &PgPool,
    ring: &MasterKeyRing,
    target_version: i16,
    identity_id: Uuid,
) -> Result<u64, MfaError> {
    reencrypt_totp_secrets_scoped(pool, ring, target_version, 100, Some(identity_id)).await
}

async fn reencrypt_totp_secrets_scoped(
    pool: &PgPool,
    ring: &MasterKeyRing,
    target_version: i16,
    batch_size: i64,
    scope: Option<Uuid>,
) -> Result<u64, MfaError> {
    let batch = batch_size.clamp(1, 1_000);
    let target_crypto_version = CURRENT_CRYPTO_VERSION;
    let target_key = Zeroizing::new(derive_key(
        ring.key_for(target_version)?,
        target_crypto_version,
    )?);
    let mut total = 0_u64;
    loop {
        let mut transaction = pool.begin().await?;
        let rows = sqlx::query(
            "SELECT id, identity_id, secret_ciphertext, secret_nonce,
                    secret_key_version, secret_crypto_version
               FROM totp_factors
              WHERE (secret_key_version <> $1 OR secret_crypto_version <> $4)
                AND ($3::uuid IS NULL OR identity_id = $3)
              ORDER BY id
              LIMIT $2
              FOR UPDATE SKIP LOCKED",
        )
        .bind(target_version)
        .bind(batch)
        .bind(scope)
        .bind(target_crypto_version)
        .fetch_all(&mut *transaction)
        .await?;
        if rows.is_empty() {
            transaction.commit().await?;
            break;
        }
        for row in &rows {
            let id: Uuid = row.try_get("id")?;
            let identity_id: Uuid = row.try_get("identity_id")?;
            let ciphertext: Vec<u8> = row.try_get("secret_ciphertext")?;
            let nonce: Vec<u8> = row.try_get("secret_nonce")?;
            let key_version: i16 = row.try_get("secret_key_version")?;
            let crypto_version: i16 = row.try_get("secret_crypto_version")?;
            if !supports_crypto_version(crypto_version) {
                return Err(CryptoError::UnsupportedVersion(crypto_version).into());
            }
            let old_key = Zeroizing::new(derive_key(ring.key_for(key_version)?, crypto_version)?);
            let old_aad = factor_aad(crypto_version, id, identity_id);
            let secret = Zeroizing::new(decrypt_value(&old_key, &ciphertext, &nonce, &old_aad)?);
            let new_aad = factor_aad(target_crypto_version, id, identity_id);
            let (ciphertext, nonce) = encrypt_value(&target_key, &secret, &new_aad)?;
            let updated = sqlx::query(
                "UPDATE totp_factors
                    SET secret_ciphertext = $2, secret_nonce = $3,
                        secret_key_version = $4, secret_crypto_version = $5
                  WHERE id = $1 AND secret_key_version = $6
                    AND secret_crypto_version = $7",
            )
            .bind(id)
            .bind(ciphertext)
            .bind(nonce)
            .bind(target_version)
            .bind(target_crypto_version)
            .bind(key_version)
            .bind(crypto_version)
            .execute(&mut *transaction)
            .await?;
            total += updated.rows_affected();
        }
        transaction.commit().await?;
    }
    Ok(total)
}

/// Checks that every TOTP secret decrypts and uses the active generation.
pub async fn verify_totp_secrets(pool: &PgPool, ring: &MasterKeyRing) -> Result<u64, MfaError> {
    verify_totp_secrets_scoped(pool, ring, None).await
}

/// Verifies the TOTP secrets of one identity.
pub async fn verify_totp_secrets_for_identity(
    pool: &PgPool,
    ring: &MasterKeyRing,
    identity_id: Uuid,
) -> Result<u64, MfaError> {
    verify_totp_secrets_scoped(pool, ring, Some(identity_id)).await
}

async fn verify_totp_secrets_scoped(
    pool: &PgPool,
    ring: &MasterKeyRing,
    scope: Option<Uuid>,
) -> Result<u64, MfaError> {
    let rows = sqlx::query(
        "SELECT id, identity_id, secret_ciphertext, secret_nonce,
                secret_key_version, secret_crypto_version
           FROM totp_factors
          WHERE ($1::uuid IS NULL OR identity_id = $1)",
    )
    .bind(scope)
    .fetch_all(pool)
    .await?;
    let mut total = 0_u64;
    for row in &rows {
        let id: Uuid = row.try_get("id")?;
        let identity_id: Uuid = row.try_get("identity_id")?;
        let ciphertext: Vec<u8> = row.try_get("secret_ciphertext")?;
        let nonce: Vec<u8> = row.try_get("secret_nonce")?;
        let key_version: i16 = row.try_get("secret_key_version")?;
        let crypto_version: i16 = row.try_get("secret_crypto_version")?;
        if key_version != ring.active_version() {
            return Err(MfaError::Crypto(CryptoError::PendingRotation(key_version)));
        }
        if crypto_version != CURRENT_CRYPTO_VERSION {
            return Err(MfaError::Crypto(CryptoError::PendingRotation(
                crypto_version,
            )));
        }
        let key = Zeroizing::new(derive_key(ring.key_for(key_version)?, crypto_version)?);
        let aad = factor_aad(crypto_version, id, identity_id);
        decrypt_value(&key, &ciphertext, &nonce, &aad)?;
        total += 1;
    }
    Ok(total)
}

/// Current Unix time in seconds.
#[must_use]
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Time step for an instant.
#[must_use]
pub fn time_step(unix_seconds: u64, period: u64) -> u64 {
    if period == 0 {
        0
    } else {
        unix_seconds / period
    }
}

/// HOTP value for a counter, as a zero-padded string (RFC 4226).
#[must_use]
pub fn code_at(secret: &[u8], step: u64, digits: u32) -> Option<String> {
    if !(6..=8).contains(&digits) {
        return None;
    }
    let mut mac = <Hmac<Sha1> as hmac::Mac>::new_from_slice(secret).ok()?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = usize::from(digest[19] & 0x0f);
    let binary = u32::from_be_bytes(digest[offset..offset + 4].try_into().ok()?) & 0x7fff_ffff;
    let modulo = 10_u32.pow(digits);
    Some(format!(
        "{:0width$}",
        binary % modulo,
        width = digits as usize
    ))
}

/// Returns the step whose code matches, allowing the given clock drift.
#[must_use]
pub fn matching_step(
    secret: &[u8],
    code: &str,
    digits: u32,
    period: u64,
    now: u64,
    window: u64,
) -> Option<u64> {
    let candidate = code.trim().replace(' ', "");
    if candidate.len() != digits as usize || !candidate.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let current = time_step(now, period);
    let mut steps = std::iter::once(current).chain(
        (1..=window)
            .flat_map(|delta| [current.saturating_sub(delta), current.saturating_add(delta)]),
    );
    steps.find(|&step| code_at(secret, step, digits).as_deref() == Some(candidate.as_str()))
}

fn random_secret() -> Result<String, MfaError> {
    let mut bytes = [0_u8; SECRET_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| MfaError::Random)?;
    Ok(BASE32_NOPAD.encode(&bytes))
}

fn generate_recovery_codes() -> Result<Vec<String>, MfaError> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    for _ in 0..RECOVERY_CODE_COUNT {
        let mut bytes = [0_u8; RECOVERY_BYTES];
        getrandom::fill(&mut bytes).map_err(|_| MfaError::Random)?;
        let hex = HEXLOWER.encode(&bytes);
        let grouped = hex
            .as_bytes()
            .chunks(4)
            .map(|chunk| String::from_utf8_lossy(chunk).to_uppercase())
            .collect::<Vec<_>>()
            .join("-");
        codes.push(grouped);
    }
    Ok(codes)
}

fn normalize_recovery_code(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn recovery_hash(code: &str) -> Option<[u8; 32]> {
    let normalized = normalize_recovery_code(code);
    if normalized.len() != RECOVERY_BYTES * 2 {
        return None;
    }
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hash = [0_u8; 32];
    hash.copy_from_slice(&digest);
    Some(hash)
}

fn code_hash(code: &str) -> [u8; 32] {
    recovery_hash(code).expect("generated recovery codes are 32 hex characters")
}

fn qr_data_uri(contents: &str) -> Result<String, MfaError> {
    let code = QrCode::new(contents.as_bytes()).map_err(|_| MfaError::Qr)?;
    let svg = code.render::<svg::Color>().min_dimensions(192, 192).build();
    Ok(format!(
        "data:image/svg+xml;base64,{}",
        STANDARD.encode(svg)
    ))
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            let _ = std::fmt::Write::write_fmt(&mut encoded, format_args!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::{
        CURRENT_CRYPTO_VERSION, CryptoError, RECOVERY_CODE_COUNT, code_at, decrypt_value,
        derive_key, encrypt_value, factor_aad, generate_recovery_codes, matching_step,
        normalize_recovery_code, recovery_hash, reencrypt_totp_secrets_for_identity,
        verify_totp_secrets_for_identity,
    };
    use neoid_core::MasterKeyRing;
    use uuid::Uuid;

    // RFC 6238 appendix B, SHA-1, 8 digits, 30 second period.
    #[test]
    fn matches_rfc_6238_vectors() {
        let secret = b"12345678901234567890";
        let vectors = [
            (59_u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ];
        for (instant, expected) in vectors {
            let step = instant / 30;
            assert_eq!(code_at(secret, step, 8).as_deref(), Some(expected));
        }
    }

    #[test]
    fn six_digit_codes_keep_leading_zeroes() {
        let secret = b"12345678901234567890";
        let code = code_at(secret, 1, 6).expect("code");
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
    }

    #[test]
    fn accepts_only_the_configured_window() {
        let secret = b"12345678901234567890";
        let now = 1_700_000_000;
        let step = now / 30;
        for target in [step - 1, step, step + 1] {
            let code = code_at(secret, target, 6).expect("code");
            assert_eq!(matching_step(secret, &code, 6, 30, now, 1), Some(target));
        }
        let outside = code_at(secret, step + 2, 6).expect("code");
        assert_eq!(matching_step(secret, &outside, 6, 30, now, 1), None);
        assert_eq!(matching_step(secret, "abcdef", 6, 30, now, 1), None);
        assert_eq!(matching_step(secret, "12345", 6, 30, now, 1), None);
    }

    #[test]
    fn recovery_codes_are_unique_and_grouped() {
        let codes = generate_recovery_codes().expect("codes");
        assert_eq!(codes.len(), RECOVERY_CODE_COUNT);
        assert_eq!(codes[0].len(), 32 + 7);
        let normalized = normalize_recovery_code(&codes[0]);
        assert_eq!(normalized.len(), 32);
        assert!(recovery_hash(&codes[0]).is_some());
        assert!(recovery_hash("short").is_none());
        assert_ne!(codes[0], codes[1]);
    }

    #[test]
    fn factor_secret_binds_the_factor_and_the_identity() {
        let key = derive_key("master-key", CURRENT_CRYPTO_VERSION).expect("derive");
        let factor = Uuid::now_v7();
        let identity = Uuid::now_v7();
        let aad = factor_aad(CURRENT_CRYPTO_VERSION, factor, identity);
        let (ciphertext, nonce) = encrypt_value(&key, b"secret", &aad).expect("encrypt");
        assert_eq!(
            decrypt_value(&key, &ciphertext, &nonce, &aad).expect("decrypt"),
            b"secret"
        );
        let other_identity = factor_aad(CURRENT_CRYPTO_VERSION, factor, Uuid::now_v7());
        assert!(decrypt_value(&key, &ciphertext, &nonce, &other_identity).is_err());
        assert!(matches!(
            decrypt_value(&key, &ciphertext, &[0_u8; 11], &aad),
            Err(CryptoError::InvalidNonce)
        ));
    }

    #[test]
    fn legacy_v1_factor_secrets_still_decrypt() {
        let key = derive_key("master-key", 1).expect("legacy derive");
        let factor = Uuid::now_v7();
        let aad = factor_aad(1, factor, Uuid::now_v7());
        let (ciphertext, nonce) = encrypt_value(&key, b"secret", &aad).expect("encrypt");
        assert_eq!(
            decrypt_value(&key, &ciphertext, &nonce, &aad).expect("decrypt"),
            b"secret"
        );
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn reencrypt_upgrades_legacy_rows_to_the_current_format() {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .expect("connect");
        let identity = Uuid::now_v7();
        let factor = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO identities (id, status, display_name)
             VALUES ($1, 'active', 'legacy-format')",
        )
        .bind(identity)
        .execute(&pool)
        .await
        .expect("identity");
        let legacy_key = derive_key("legacy-upgrade-key", 1).expect("legacy key");
        let aad = factor_aad(1, factor, identity);
        let (ciphertext, nonce) =
            encrypt_value(&legacy_key, b"legacy-secret", &aad).expect("encrypt");
        sqlx::query(
            "INSERT INTO totp_factors
                (id, identity_id, secret_ciphertext, secret_nonce,
                 secret_key_version, secret_crypto_version, confirmed_at)
             VALUES ($1, $2, $3, $4, 1, 1, now())",
        )
        .bind(factor)
        .bind(identity)
        .bind(ciphertext)
        .bind(nonce)
        .execute(&pool)
        .await
        .expect("factor");

        let ring = MasterKeyRing::single(1, "legacy-upgrade-key");
        assert_eq!(
            reencrypt_totp_secrets_for_identity(&pool, &ring, 1, identity)
                .await
                .expect("upgrade"),
            1
        );
        let (key_version, crypto_version): (i16, i16) = sqlx::query_as(
            "SELECT secret_key_version, secret_crypto_version
               FROM totp_factors WHERE id = $1",
        )
        .bind(factor)
        .fetch_one(&pool)
        .await
        .expect("row");
        assert_eq!(key_version, 1);
        assert_eq!(crypto_version, CURRENT_CRYPTO_VERSION);
        assert_eq!(
            verify_totp_secrets_for_identity(&pool, &ring, identity)
                .await
                .expect("verify"),
            1
        );
        sqlx::query("DELETE FROM identities WHERE id = $1")
            .bind(identity)
            .execute(&pool)
            .await
            .expect("cleanup");
    }
}
