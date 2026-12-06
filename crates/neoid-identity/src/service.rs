//! Identity registration and email verification.

use std::sync::Arc;

use sqlx::{PgPool, Postgres, Row as _, Transaction};
use uuid::Uuid;

use crate::email::{EmailAddress, EmailError};
use crate::mailer::{Mailer, MailerError};
use crate::token::{self, PlainToken};

/// How long a verification token remains valid.
const VERIFICATION_TTL_HOURS: i32 = 24;

/// Data needed to register a pending identity.
#[derive(Debug, Clone)]
pub struct Registration {
    /// Address that will become the primary email.
    pub email: EmailAddress,
    /// Public display name; may be empty until onboarding completes.
    pub display_name: String,
    /// BCP 47 language tag.
    pub locale: String,
}

impl Registration {
    /// Builds a registration with an empty display name and Spanish locale.
    #[must_use]
    pub fn new(email: EmailAddress) -> Self {
        Self {
            email,
            display_name: String::new(),
            locale: "es".to_owned(),
        }
    }
}

/// Identity failures. Variants are stable for API mapping.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    /// The normalized email already belongs to an identity.
    #[error("email is already registered")]
    EmailTaken,
    /// The token is unknown, expired or already used.
    #[error("invalid or expired token")]
    InvalidToken,
    /// Profile values violate their limits.
    #[error("invalid profile: {0}")]
    Profile(&'static str),
    /// The passkey credential id is already registered.
    #[error("passkey is already registered")]
    WebauthnDuplicate,
    /// The passkey label is empty or too long.
    #[error("invalid passkey name: {0}")]
    WebauthnName(&'static str),
    /// The email itself is invalid.
    #[error(transparent)]
    Email(#[from] EmailError),
    /// Email delivery failed after the identity was committed.
    #[error(transparent)]
    Mailer(#[from] MailerError),
    /// Secure randomness failed.
    #[error(transparent)]
    Token(#[from] token::TokenError),
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Identity use cases backed by PostgreSQL.
#[derive(Clone)]
pub struct IdentityService {
    pool: PgPool,
    mailer: Arc<dyn Mailer>,
}

impl IdentityService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool, mailer: Arc<dyn Mailer>) -> Self {
        Self { pool, mailer }
    }

    /// Creates a `pending` identity with a primary email and sends a
    /// verification token. The token is stored only as a hash.
    pub async fn register(&self, registration: Registration) -> Result<Uuid, IdentityError> {
        if registration.display_name.chars().count() > 200 {
            return Err(IdentityError::Profile("display name is too long"));
        }
        if !(2..=35).contains(&registration.locale.chars().count()) {
            return Err(IdentityError::Profile("locale must be a language tag"));
        }

        let id = Uuid::now_v7();
        let email_id = Uuid::now_v7();
        let token_id = Uuid::now_v7();
        let plaintext = PlainToken::generate()?;
        let token_hash = token::hash(plaintext.expose());
        let normalized = registration.email.normalized();

        let mut transaction = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO identities (id, status, display_name, locale)
             VALUES ($1, 'pending', $2, $3)",
        )
        .bind(id)
        .bind(registration.display_name.trim())
        .bind(registration.locale.as_str())
        .execute(&mut *transaction)
        .await?;

        let inserted = sqlx::query(
            "INSERT INTO identity_emails
                (id, identity_id, email, email_normalized, is_primary)
             VALUES ($1, $2, $3, $4, true)",
        )
        .bind(email_id)
        .bind(id)
        .bind(registration.email.original())
        .bind(normalized)
        .execute(&mut *transaction)
        .await;

        if let Err(error) = inserted {
            if is_unique_violation(&error, "identity_emails_email_normalized_key") {
                return Err(IdentityError::EmailTaken);
            }
            return Err(IdentityError::Database(error));
        }

        sqlx::query(
            "INSERT INTO email_tokens
                (id, identity_id, purpose, token_hash, email, expires_at)
             VALUES ($1, $2, 'verify_email', $3, $4, now() + make_interval(hours => $5))",
        )
        .bind(token_id)
        .bind(id)
        .bind(token_hash.as_slice())
        .bind(normalized)
        .bind(VERIFICATION_TTL_HOURS)
        .execute(&mut *transaction)
        .await?;

        transaction.commit().await?;
        self.mailer
            .send_verification(registration.email.original(), plaintext.expose())?;
        Ok(id)
    }

    /// Reads the saved theme.
    pub async fn theme(&self, identity_id: Uuid) -> Result<String, IdentityError> {
        let theme: Option<String> =
            sqlx::query_scalar("SELECT theme FROM identities WHERE id = $1")
                .bind(identity_id)
                .fetch_optional(&self.pool)
                .await?;
        theme.ok_or(IdentityError::Profile("identity not found"))
    }

    /// Persists `light`, `dark` or `system`.
    pub async fn set_theme(&self, identity_id: Uuid, theme: &str) -> Result<(), IdentityError> {
        if !matches!(theme, "light" | "dark" | "system") {
            return Err(IdentityError::Profile("invalid theme"));
        }
        let updated =
            sqlx::query("UPDATE identities SET theme = $2, updated_at = now() WHERE id = $1")
                .bind(identity_id)
                .bind(theme)
                .execute(&self.pool)
                .await?;
        if updated.rows_affected() == 0 {
            return Err(IdentityError::Profile("identity not found"));
        }
        Ok(())
    }

    /// Primary email of an identity.
    pub async fn primary_email(&self, identity_id: Uuid) -> Result<String, IdentityError> {
        let email: Option<String> = sqlx::query_scalar(
            "SELECT email FROM identity_emails WHERE identity_id = $1 AND is_primary",
        )
        .bind(identity_id)
        .fetch_optional(&self.pool)
        .await?;
        email.ok_or(IdentityError::Profile("identity not found"))
    }

    /// Reads the preferred language tag.
    pub async fn locale(&self, identity_id: Uuid) -> Result<String, IdentityError> {
        let locale: Option<String> =
            sqlx::query_scalar("SELECT locale FROM identities WHERE id = $1")
                .bind(identity_id)
                .fetch_optional(&self.pool)
                .await?;
        locale.ok_or(IdentityError::Profile("identity not found"))
    }

    /// Persists the preferred language tag.
    pub async fn set_locale(&self, identity_id: Uuid, locale: &str) -> Result<(), IdentityError> {
        let locale = locale.trim();
        if !(2..=35).contains(&locale.chars().count()) {
            return Err(IdentityError::Profile("invalid locale"));
        }
        let updated =
            sqlx::query("UPDATE identities SET locale = $2, updated_at = now() WHERE id = $1")
                .bind(identity_id)
                .bind(locale)
                .execute(&self.pool)
                .await?;
        if updated.rows_affected() == 0 {
            return Err(IdentityError::Profile("identity not found"));
        }
        Ok(())
    }

    /// Reads the preferred IANA time zone.
    pub async fn timezone(&self, identity_id: Uuid) -> Result<String, IdentityError> {
        let timezone: Option<String> =
            sqlx::query_scalar("SELECT timezone FROM identities WHERE id = $1")
                .bind(identity_id)
                .fetch_optional(&self.pool)
                .await?;
        timezone.ok_or(IdentityError::Profile("identity not found"))
    }

    /// Persists an IANA time zone after checking it against the tz database.
    pub async fn set_timezone(
        &self,
        identity_id: Uuid,
        timezone: &str,
    ) -> Result<(), IdentityError> {
        let timezone = timezone.trim();
        if jiff::tz::TimeZone::get(timezone).is_err() {
            return Err(IdentityError::Profile("invalid timezone"));
        }
        let updated =
            sqlx::query("UPDATE identities SET timezone = $2, updated_at = now() WHERE id = $1")
                .bind(identity_id)
                .bind(timezone)
                .execute(&self.pool)
                .await?;
        if updated.rows_affected() == 0 {
            return Err(IdentityError::Profile("identity not found"));
        }
        Ok(())
    }

    /// Whether the identity receives security notices by email.
    pub async fn security_notifications(&self, identity_id: Uuid) -> Result<bool, IdentityError> {
        let enabled: Option<bool> =
            sqlx::query_scalar("SELECT notify_security_email FROM identities WHERE id = $1")
                .bind(identity_id)
                .fetch_optional(&self.pool)
                .await?;
        enabled.ok_or(IdentityError::Profile("identity not found"))
    }

    /// Enables or disables security notices.
    pub async fn set_security_notifications(
        &self,
        identity_id: Uuid,
        enabled: bool,
    ) -> Result<(), IdentityError> {
        let updated = sqlx::query(
            "UPDATE identities SET notify_security_email = $2, updated_at = now() WHERE id = $1",
        )
        .bind(identity_id)
        .bind(enabled)
        .execute(&self.pool)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(IdentityError::Profile("identity not found"));
        }
        Ok(())
    }

    /// Current avatar token, if the identity has a profile image.
    pub async fn avatar_token(&self, identity_id: Uuid) -> Result<Option<String>, IdentityError> {
        let token: Option<Option<String>> =
            sqlx::query_scalar("SELECT avatar_token FROM identities WHERE id = $1")
                .bind(identity_id)
                .fetch_optional(&self.pool)
                .await?;
        token.ok_or(IdentityError::Profile("identity not found"))
    }

    /// Whether `token` is still the current avatar of some identity.
    pub async fn avatar_token_exists(&self, token: &str) -> Result<bool, IdentityError> {
        let exists: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM identities WHERE avatar_token = $1")
                .bind(token)
                .fetch_optional(&self.pool)
                .await?;
        Ok(exists.is_some())
    }

    /// Stores the metadata of a new avatar and returns the previous token.
    pub async fn set_avatar(
        &self,
        identity_id: Uuid,
        token: &str,
        content_type: &str,
        size_bytes: usize,
    ) -> Result<Option<String>, IdentityError> {
        let previous: Option<Option<String>> =
            sqlx::query_scalar("SELECT avatar_token FROM identities WHERE id = $1")
                .bind(identity_id)
                .fetch_optional(&self.pool)
                .await?;
        let previous = previous.ok_or(IdentityError::Profile("identity not found"))?;
        let size_bytes =
            i32::try_from(size_bytes).map_err(|_| IdentityError::Profile("avatar is too large"))?;
        let updated = sqlx::query(
            "UPDATE identities
                SET avatar_token = $2,
                    avatar_content_type = $3,
                    avatar_size_bytes = $4,
                    avatar_updated_at = now(),
                    updated_at = now()
              WHERE id = $1",
        )
        .bind(identity_id)
        .bind(token)
        .bind(content_type)
        .bind(size_bytes)
        .execute(&self.pool)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(IdentityError::Profile("identity not found"));
        }
        Ok(previous)
    }

    /// Removes the avatar metadata and returns the token that was current.
    pub async fn clear_avatar(&self, identity_id: Uuid) -> Result<Option<String>, IdentityError> {
        let previous: Option<Option<String>> =
            sqlx::query_scalar("SELECT avatar_token FROM identities WHERE id = $1")
                .bind(identity_id)
                .fetch_optional(&self.pool)
                .await?;
        let previous = previous.ok_or(IdentityError::Profile("identity not found"))?;
        sqlx::query(
            "UPDATE identities
                SET avatar_token = NULL,
                    avatar_content_type = NULL,
                    avatar_size_bytes = NULL,
                    avatar_updated_at = NULL,
                    updated_at = now()
              WHERE id = $1",
        )
        .bind(identity_id)
        .execute(&self.pool)
        .await?;
        Ok(previous)
    }

    /// Consumes a verification token and activates the identity.
    pub async fn verify_email(&self, token: &str) -> Result<Uuid, IdentityError> {
        let token_hash = token::hash(token);
        let mut transaction = self.pool.begin().await?;

        let row = sqlx::query(
            "SELECT id, identity_id, email
               FROM email_tokens
              WHERE token_hash = $1
                AND purpose = 'verify_email'
                AND used_at IS NULL
                AND expires_at > now()
              FOR UPDATE",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(IdentityError::InvalidToken)?;

        let token_id: Uuid = row.try_get("id")?;
        let identity_id: Uuid = row.try_get("identity_id")?;
        let email: String = row.try_get("email")?;

        mark_token_used(&mut transaction, token_id).await?;

        sqlx::query(
            "UPDATE identity_emails
                SET verified_at = COALESCE(verified_at, now())
              WHERE identity_id = $1 AND email_normalized = $2",
        )
        .bind(identity_id)
        .bind(email.as_str())
        .execute(&mut *transaction)
        .await?;

        sqlx::query(
            "UPDATE identities
                SET status = CASE WHEN status = 'pending' THEN 'active' ELSE status END,
                    updated_at = now()
              WHERE id = $1",
        )
        .bind(identity_id)
        .execute(&mut *transaction)
        .await?;

        transaction.commit().await?;
        Ok(identity_id)
    }

    /// Reissues a verification token for an unverified primary email.
    ///
    /// Unknown or already verified addresses succeed without sending anything,
    /// so callers can answer uniformly. A token is never reissued more than
    /// once per minute.
    pub async fn resend_verification(&self, email: &EmailAddress) -> Result<(), IdentityError> {
        let normalized = email.normalized();
        let row = sqlx::query(
            "SELECT identity_id, email
               FROM identity_emails
              WHERE email_normalized = $1
                AND verified_at IS NULL
                AND is_primary",
        )
        .bind(normalized)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(());
        };
        let identity_id: Uuid = row.try_get("identity_id")?;
        let mut transaction = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!("verify-email:{identity_id}"))
            .execute(&mut *transaction)
            .await?;
        let recent: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM email_tokens
                  WHERE identity_id = $1
                    AND purpose = 'verify_email'
                    AND used_at IS NULL
                    AND created_at > now() - interval '60 seconds'
             )",
        )
        .bind(identity_id)
        .fetch_one(&mut *transaction)
        .await?;
        if recent {
            transaction.rollback().await?;
            return Ok(());
        }
        let plaintext = PlainToken::generate()?;
        let token_hash = token::hash(plaintext.expose());
        sqlx::query(
            "INSERT INTO email_tokens
                (id, identity_id, purpose, token_hash, email, expires_at)
             VALUES ($1, $2, 'verify_email', $3, $4, now() + make_interval(hours => $5))",
        )
        .bind(Uuid::now_v7())
        .bind(identity_id)
        .bind(token_hash.as_slice())
        .bind(normalized)
        .bind(VERIFICATION_TTL_HOURS)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        let mailer = Arc::clone(&self.mailer);
        let to = email.original().to_owned();
        let token = plaintext.expose().to_owned();
        tokio::task::spawn_blocking(move || {
            if let Err(error) = mailer.send_verification(&to, &token) {
                tracing::error!(%error, "cannot send verification email");
            }
        });
        Ok(())
    }
}

async fn mark_token_used(
    transaction: &mut Transaction<'_, Postgres>,
    token_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE email_tokens SET used_at = now() WHERE id = $1")
        .bind(token_id)
        .execute(&mut **transaction)
        .await?;
    Ok(())
}

fn is_unique_violation(error: &sqlx::Error, constraint: &str) -> bool {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::constraint)
        .is_some_and(|name| name == constraint)
}
