//! Passkey credentials owned by an identity.
//!
//! The WebAuthn ceremony and its challenge live in `neoid-authn`; this module
//! only stores the public credential returned by `webauthn-rs` and exposes
//! transaction-aware accessors so the ceremony can consume its state and persist
//! the credential atomically.

use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;

use crate::service::IdentityError;

/// Maximum passkey label length.
pub const MAX_PASSKEY_NAME: usize = 100;

/// A stored passkey without its public credential.
#[derive(Debug, Clone)]
pub struct PasskeySummary {
    /// Credential row identifier.
    pub id: Uuid,
    /// User-provided label.
    pub name: String,
    /// Registration time formatted for display.
    pub created_at: String,
    /// Last successful authentication, formatted for display.
    pub last_used_at: Option<String>,
}

/// A stored passkey including the serialized public credential.
#[derive(Debug, Clone)]
pub struct StoredWebauthnCredential {
    /// Credential row identifier.
    pub id: Uuid,
    /// Owner identity.
    pub identity_id: Uuid,
    /// User-provided label.
    pub name: String,
    /// Registration time formatted for display.
    pub created_at: String,
    /// Last successful authentication, formatted for display.
    pub last_used_at: Option<String>,
    /// Raw WebAuthn credential id.
    pub credential_id: Vec<u8>,
    /// `webauthn-rs` `Passkey` serialized as JSON.
    pub passkey: serde_json::Value,
}

/// Passkey persistence.
#[derive(Clone)]
pub struct WebauthnCredentialService {
    pool: PgPool,
}

impl WebauthnCredentialService {
    /// Builds the repository.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Whether the identity has at least one registered passkey.
    pub async fn has_credentials(&self, identity_id: Uuid) -> Result<bool, IdentityError> {
        let mut connection = self.pool.acquire().await?;
        self.has_credentials_in(&mut connection, identity_id).await
    }

    /// Whether the identity has at least one registered passkey, using a
    /// caller-owned connection.
    pub async fn has_credentials_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<bool, IdentityError> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM webauthn_credentials WHERE identity_id = $1
             )",
        )
        .bind(identity_id)
        .fetch_one(&mut *connection)
        .await?;
        Ok(exists)
    }

    /// Number of passkeys registered by an identity inside a transaction.
    pub async fn count_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<i64, IdentityError> {
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM webauthn_credentials WHERE identity_id = $1")
                .bind(identity_id)
                .fetch_one(&mut *connection)
                .await?;
        Ok(count)
    }

    /// Registered credential ids, used to exclude duplicates during enrollment.
    pub async fn credential_ids(&self, identity_id: Uuid) -> Result<Vec<Vec<u8>>, IdentityError> {
        let rows = sqlx::query(
            "SELECT credential_id FROM webauthn_credentials
              WHERE identity_id = $1
              ORDER BY created_at",
        )
        .bind(identity_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| row.try_get("credential_id").map_err(IdentityError::from))
            .collect()
    }

    /// Lists the passkeys of an identity.
    pub async fn list(&self, identity_id: Uuid) -> Result<Vec<PasskeySummary>, IdentityError> {
        let rows = sqlx::query(
            "SELECT id, name,
                    to_char(created_at, 'YYYY-MM-DD HH24:MI') AS created_at,
                    to_char(last_used_at, 'YYYY-MM-DD HH24:MI') AS last_used_at
               FROM webauthn_credentials
              WHERE identity_id = $1
              ORDER BY created_at",
        )
        .bind(identity_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(summary_from_row).collect()
    }

    /// Loads every passkey needed to start an authentication ceremony.
    pub async fn passkeys(
        &self,
        identity_id: Uuid,
    ) -> Result<Vec<StoredWebauthnCredential>, IdentityError> {
        let rows = sqlx::query(
            "SELECT id, identity_id, name,
                    to_char(created_at, 'YYYY-MM-DD HH24:MI') AS created_at,
                    to_char(last_used_at, 'YYYY-MM-DD HH24:MI') AS last_used_at,
                    credential_id, passkey
               FROM webauthn_credentials
              WHERE identity_id = $1
              ORDER BY created_at",
        )
        .bind(identity_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(credential_from_row).collect()
    }

    /// Finds a credential by its raw WebAuthn id inside a transaction.
    pub async fn find_by_credential_id_in(
        &self,
        connection: &mut PgConnection,
        credential_id: &[u8],
    ) -> Result<Option<StoredWebauthnCredential>, IdentityError> {
        let row = sqlx::query(
            "SELECT id, identity_id, name,
                    to_char(created_at, 'YYYY-MM-DD HH24:MI') AS created_at,
                    to_char(last_used_at, 'YYYY-MM-DD HH24:MI') AS last_used_at,
                    credential_id, passkey
               FROM webauthn_credentials
              WHERE credential_id = $1
              FOR UPDATE",
        )
        .bind(credential_id)
        .fetch_optional(&mut *connection)
        .await?;
        row.as_ref().map(credential_from_row).transpose()
    }

    /// Inserts a credential, returning its row id.
    pub async fn insert_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        credential_id: &[u8],
        passkey: &serde_json::Value,
        name: &str,
    ) -> Result<Uuid, IdentityError> {
        let name = validate_passkey_name(name)?;
        let id = Uuid::now_v7();
        let inserted = sqlx::query(
            "INSERT INTO webauthn_credentials
                (id, identity_id, credential_id, passkey, name)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(identity_id)
        .bind(credential_id)
        .bind(passkey)
        .bind(name)
        .execute(&mut *connection)
        .await;
        match inserted {
            Ok(_) => Ok(id),
            Err(error) => {
                if is_unique_violation(&error, "webauthn_credentials_credential_id_key") {
                    Err(IdentityError::WebauthnDuplicate)
                } else {
                    Err(IdentityError::Database(error))
                }
            }
        }
    }

    /// Replaces the serialized public credential after a counter/backup update.
    pub async fn update_passkey_in(
        &self,
        connection: &mut PgConnection,
        id: Uuid,
        identity_id: Uuid,
        passkey: &serde_json::Value,
    ) -> Result<bool, IdentityError> {
        let updated = sqlx::query(
            "UPDATE webauthn_credentials
                SET passkey = $3
              WHERE id = $1 AND identity_id = $2",
        )
        .bind(id)
        .bind(identity_id)
        .bind(passkey)
        .execute(&mut *connection)
        .await?;
        Ok(updated.rows_affected() == 1)
    }

    /// Marks a credential as successfully used.
    pub async fn mark_used_in(
        &self,
        connection: &mut PgConnection,
        id: Uuid,
        identity_id: Uuid,
    ) -> Result<(), IdentityError> {
        sqlx::query(
            "UPDATE webauthn_credentials
                SET last_used_at = now()
              WHERE id = $1 AND identity_id = $2",
        )
        .bind(id)
        .bind(identity_id)
        .execute(&mut *connection)
        .await?;
        Ok(())
    }

    /// Renames a passkey inside a transaction.
    pub async fn rename_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        id: Uuid,
        name: &str,
    ) -> Result<Option<PasskeySummary>, IdentityError> {
        let name = validate_passkey_name(name)?;
        let row = sqlx::query(
            "UPDATE webauthn_credentials
                SET name = $3
              WHERE id = $1 AND identity_id = $2
              RETURNING id, name,
                        to_char(created_at, 'YYYY-MM-DD HH24:MI') AS created_at,
                        to_char(last_used_at, 'YYYY-MM-DD HH24:MI') AS last_used_at",
        )
        .bind(id)
        .bind(identity_id)
        .bind(name)
        .fetch_optional(&mut *connection)
        .await?;
        row.as_ref().map(summary_from_row).transpose()
    }

    /// Renames a passkey in its own transaction.
    pub async fn rename(
        &self,
        identity_id: Uuid,
        id: Uuid,
        name: &str,
    ) -> Result<Option<PasskeySummary>, IdentityError> {
        let mut connection = self.pool.acquire().await?;
        self.rename_in(&mut connection, identity_id, id, name).await
    }

    /// Deletes a passkey inside a transaction.
    pub async fn delete_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
        id: Uuid,
    ) -> Result<bool, IdentityError> {
        let deleted = sqlx::query(
            "DELETE FROM webauthn_credentials
              WHERE id = $1 AND identity_id = $2",
        )
        .bind(id)
        .bind(identity_id)
        .execute(&mut *connection)
        .await?;
        Ok(deleted.rows_affected() == 1)
    }

    /// Deletes a passkey in its own transaction.
    pub async fn delete(&self, identity_id: Uuid, id: Uuid) -> Result<bool, IdentityError> {
        let mut connection = self.pool.acquire().await?;
        self.delete_in(&mut connection, identity_id, id).await
    }

    /// Deletes every passkey of an identity, used by the factor reset paths.
    pub async fn delete_all_in(
        &self,
        connection: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<u64, IdentityError> {
        let deleted = sqlx::query("DELETE FROM webauthn_credentials WHERE identity_id = $1")
            .bind(identity_id)
            .execute(&mut *connection)
            .await?;
        Ok(deleted.rows_affected())
    }
}

/// Validates and trims a passkey label.
pub fn validate_passkey_name(name: &str) -> Result<&str, IdentityError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(IdentityError::WebauthnName("name is required"));
    }
    if trimmed.chars().count() > MAX_PASSKEY_NAME {
        return Err(IdentityError::WebauthnName("name is too long"));
    }
    Ok(trimmed)
}

fn summary_from_row(row: &sqlx::postgres::PgRow) -> Result<PasskeySummary, IdentityError> {
    Ok(PasskeySummary {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        created_at: row.try_get("created_at")?,
        last_used_at: row.try_get("last_used_at")?,
    })
}

fn credential_from_row(
    row: &sqlx::postgres::PgRow,
) -> Result<StoredWebauthnCredential, IdentityError> {
    Ok(StoredWebauthnCredential {
        id: row.try_get("id")?,
        identity_id: row.try_get("identity_id")?,
        name: row.try_get("name")?,
        created_at: row.try_get("created_at")?,
        last_used_at: row.try_get("last_used_at")?,
        credential_id: row.try_get("credential_id")?,
        passkey: row.try_get("passkey")?,
    })
}

fn is_unique_violation(error: &sqlx::Error, constraint: &str) -> bool {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::constraint)
        .is_some_and(|name| name == constraint)
}

#[cfg(test)]
mod tests {
    use super::{MAX_PASSKEY_NAME, validate_passkey_name};
    use crate::IdentityError;

    #[test]
    fn passkey_names_are_trimmed_and_bounded() {
        assert_eq!(
            validate_passkey_name("  Mi móvil ").expect("valid"),
            "Mi móvil"
        );
        assert!(matches!(
            validate_passkey_name("   "),
            Err(IdentityError::WebauthnName(_))
        ));
        assert!(matches!(
            validate_passkey_name(&"x".repeat(MAX_PASSKEY_NAME + 1)),
            Err(IdentityError::WebauthnName(_))
        ));
    }
}
