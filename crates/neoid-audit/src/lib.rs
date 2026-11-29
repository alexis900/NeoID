//! Security audit trail with a verifiable hash chain.

use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row as _};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

const CHAIN_VERSION: &str = "neoid.audit.chain.v1";
const GENESIS_HASH: [u8; 32] = [0; 32];

/// Audit outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The action was authorized and completed.
    Allowed,
    /// The action was refused.
    Denied,
}

impl Outcome {
    /// Database representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
        }
    }
}

/// Audit failures.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// An event could not be serialized canonically.
    #[error("cannot encode the audit event")]
    Encoding,
    /// The chain has both legacy and hashed events.
    #[error("audit chain mixes legacy and hashed events; run `neoid-server migrate`")]
    MixedChain,
    /// An event has no hash.
    #[error("audit event {id} has no hash; run `neoid-server migrate`")]
    MissingHash {
        /// Event id.
        id: i64,
    },
    /// The chain is broken at an event.
    #[error("audit chain is broken at event {id}")]
    ChainBroken {
        /// Event id.
        id: i64,
    },
}

/// Filters for an audit query.
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// Organization scope. `None` is only valid for platform auditors.
    pub organization_id: Option<Uuid>,
    /// Actor identity.
    pub actor_identity_id: Option<Uuid>,
    /// Exact action.
    pub action: Option<String>,
    /// Exact resource.
    pub resource: Option<String>,
    /// Allowed or denied.
    pub outcome: Option<Outcome>,
    /// Inclusive lower bound, canonical RFC 3339.
    pub from: Option<String>,
    /// Inclusive upper bound, canonical RFC 3339.
    pub to: Option<String>,
    /// Return events with `id < before`.
    pub before: Option<i64>,
    /// Maximum rows, capped by the caller.
    pub limit: i64,
}

/// One audit event returned by a query.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    /// Event id.
    pub id: i64,
    /// Canonical UTC timestamp.
    pub occurred_at: String,
    /// Actor identity.
    pub actor_identity_id: Option<Uuid>,
    /// Organization.
    pub organization_id: Option<Uuid>,
    /// Action.
    pub action: String,
    /// Resource.
    pub resource: Option<String>,
    /// Outcome.
    pub outcome: Outcome,
    /// Request id.
    pub request_id: Option<String>,
    /// Event metadata.
    pub metadata: Value,
}

/// Appends events to `audit_events` and verifies their chain.
#[derive(Clone)]
pub struct AuditService {
    pool: PgPool,
}

impl AuditService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Records an allowed administrative action.
    pub async fn record_allowed(
        &self,
        actor_identity_id: Option<Uuid>,
        organization_id: Option<Uuid>,
        action: &str,
        resource: Option<&str>,
        request_id: Option<&str>,
    ) -> Result<(), AuditError> {
        self.append(
            actor_identity_id,
            organization_id,
            action,
            resource,
            Outcome::Allowed,
            request_id,
            &serde_json::json!({}),
        )
        .await
    }

    /// Records an allowed action with structured, non-secret metadata.
    pub async fn record_allowed_with_metadata(
        &self,
        actor_identity_id: Option<Uuid>,
        organization_id: Option<Uuid>,
        action: &str,
        resource: Option<&str>,
        request_id: Option<&str>,
        metadata: &Value,
    ) -> Result<(), AuditError> {
        self.append(
            actor_identity_id,
            organization_id,
            action,
            resource,
            Outcome::Allowed,
            request_id,
            metadata,
        )
        .await
    }

    /// Records a denial. Failures are returned so the caller can log them,
    /// but they never change the authorization decision.
    pub async fn record_denied(
        &self,
        actor_identity_id: Option<Uuid>,
        organization_id: Option<Uuid>,
        action: &str,
        resource: Option<&str>,
        request_id: Option<&str>,
    ) -> Result<(), AuditError> {
        self.append(
            actor_identity_id,
            organization_id,
            action,
            resource,
            Outcome::Denied,
            request_id,
            &serde_json::json!({}),
        )
        .await
    }

    /// Records an allowed action with structured metadata inside a caller's
    /// transaction. Use this when the audit event and the domain change must
    /// commit or roll back together.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_allowed_with_metadata_in(
        &self,
        transaction: &mut sqlx::PgConnection,
        actor_identity_id: Option<Uuid>,
        organization_id: Option<Uuid>,
        action: &str,
        resource: Option<&str>,
        request_id: Option<&str>,
        metadata: &Value,
    ) -> Result<(), AuditError> {
        self.append_in(
            transaction,
            actor_identity_id,
            organization_id,
            action,
            resource,
            Outcome::Allowed,
            request_id,
            metadata,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn append(
        &self,
        actor_identity_id: Option<Uuid>,
        organization_id: Option<Uuid>,
        action: &str,
        resource: Option<&str>,
        outcome: Outcome,
        request_id: Option<&str>,
        metadata: &Value,
    ) -> Result<(), AuditError> {
        let mut transaction = self.pool.begin().await?;
        self.append_in(
            &mut transaction,
            actor_identity_id,
            organization_id,
            action,
            resource,
            outcome,
            request_id,
            metadata,
        )
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn append_in(
        &self,
        transaction: &mut sqlx::PgConnection,
        actor_identity_id: Option<Uuid>,
        organization_id: Option<Uuid>,
        action: &str,
        resource: Option<&str>,
        outcome: Outcome,
        request_id: Option<&str>,
        metadata: &Value,
    ) -> Result<(), AuditError> {
        lock_chain(transaction).await?;
        let previous: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT hash FROM audit_events
              WHERE hash IS NOT NULL
              ORDER BY id DESC
              LIMIT 1",
        )
        .fetch_optional(&mut *transaction)
        .await?;
        let id: i64 =
            sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('audit_events', 'id'))")
                .fetch_one(&mut *transaction)
                .await?;
        let occurred_at = timestamp_text(transaction).await?;
        let hash = chain_hash(
            previous.as_deref(),
            id,
            &occurred_at,
            actor_identity_id,
            organization_id,
            action,
            resource,
            outcome,
            request_id,
            metadata,
        )?;
        sqlx::query(
            "INSERT INTO audit_events
                (id, occurred_at, actor_identity_id, organization_id, action, resource,
                 outcome, request_id, metadata, prev_hash, hash)
             VALUES ($1, $2::timestamptz, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(id)
        .bind(&occurred_at)
        .bind(actor_identity_id)
        .bind(organization_id)
        .bind(action)
        .bind(resource)
        .bind(outcome.as_str())
        .bind(request_id)
        .bind(metadata)
        .bind(previous.as_deref())
        .bind(&hash)
        .execute(&mut *transaction)
        .await?;
        Ok(())
    }

    /// Lists events in descending id order.
    pub async fn list(&self, filter: &AuditFilter) -> Result<Vec<AuditEvent>, AuditError> {
        let rows = sqlx::query(
            "SELECT id,
                    to_char(occurred_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at,
                    actor_identity_id, organization_id, action, resource, outcome,
                    request_id, metadata
               FROM audit_events
              WHERE ($1::uuid IS NULL OR organization_id = $1)
                AND ($2::uuid IS NULL OR actor_identity_id = $2)
                AND ($3::text IS NULL OR action = $3)
                AND ($4::text IS NULL OR resource = $4)
                AND ($5::text IS NULL OR outcome = $5)
                AND ($6::timestamptz IS NULL OR occurred_at >= $6::timestamptz)
                AND ($7::timestamptz IS NULL OR occurred_at <= $7::timestamptz)
                AND ($8::bigint IS NULL OR id < $8)
              ORDER BY id DESC
              LIMIT $9",
        )
        .bind(filter.organization_id)
        .bind(filter.actor_identity_id)
        .bind(filter.action.as_deref())
        .bind(filter.resource.as_deref())
        .bind(filter.outcome.map(Outcome::as_str))
        .bind(filter.from.as_deref())
        .bind(filter.to.as_deref())
        .bind(filter.before)
        .bind(filter.limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                let outcome = parse_outcome(&row.try_get::<String, _>("outcome")?)?;
                Ok(AuditEvent {
                    id: row.try_get("id")?,
                    occurred_at: row.try_get("occurred_at")?,
                    actor_identity_id: row.try_get("actor_identity_id")?,
                    organization_id: row.try_get("organization_id")?,
                    action: row.try_get("action")?,
                    resource: row.try_get("resource")?,
                    outcome,
                    request_id: row.try_get("request_id")?,
                    metadata: row.try_get("metadata")?,
                })
            })
            .collect()
    }

    /// Backfills `prev_hash`/`hash` for legacy rows. Idempotent.
    ///
    /// This runs with the migration role, not the application role, because
    /// `audit_events` is append-only for `neoid_app`.
    pub async fn backfill_chain(&self) -> Result<u64, AuditError> {
        let (total, nulls): (i64, i64) = sqlx::query_as(
            "SELECT count(*), count(*) FILTER (WHERE hash IS NULL) FROM audit_events",
        )
        .fetch_one(&self.pool)
        .await?;
        if total == 0 || nulls == 0 {
            self.ensure_hash_not_null().await?;
            return Ok(0);
        }
        if nulls < total {
            return Err(AuditError::MixedChain);
        }

        let mut transaction = self.pool.begin().await?;
        sqlx::query("SET LOCAL statement_timeout = 0")
            .execute(&mut *transaction)
            .await?;
        sqlx::query("SET LOCAL lock_timeout = 0")
            .execute(&mut *transaction)
            .await?;
        lock_chain(&mut transaction).await?;
        let rows = sqlx::query(
            "SELECT id,
                    to_char(occurred_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at,
                    actor_identity_id, organization_id, action, resource, outcome,
                    request_id, metadata
               FROM audit_events
              ORDER BY id",
        )
        .fetch_all(&mut *transaction)
        .await?;
        let mut previous: Option<Vec<u8>> = None;
        for row in &rows {
            let id: i64 = row.try_get("id")?;
            let occurred_at: String = row.try_get("occurred_at")?;
            let metadata: Value = row.try_get("metadata")?;
            let action: String = row.try_get("action")?;
            let outcome = parse_outcome(&row.try_get::<String, _>("outcome")?)?;
            let hash = chain_hash(
                previous.as_deref(),
                id,
                &occurred_at,
                row.try_get("actor_identity_id")?,
                row.try_get("organization_id")?,
                &action,
                row.try_get::<Option<String>, _>("resource")?.as_deref(),
                outcome,
                row.try_get::<Option<String>, _>("request_id")?.as_deref(),
                &metadata,
            )?;
            sqlx::query("UPDATE audit_events SET prev_hash = $2, hash = $3 WHERE id = $1")
                .bind(id)
                .bind(previous.as_deref())
                .bind(&hash)
                .execute(&mut *transaction)
                .await?;
            previous = Some(hash);
        }
        transaction.commit().await?;
        self.ensure_hash_not_null().await?;
        u64::try_from(total).map_err(|_| AuditError::Encoding)
    }

    async fn ensure_hash_not_null(&self) -> Result<(), AuditError> {
        let nullable: bool = sqlx::query_scalar(
            "SELECT NOT attnotnull
               FROM pg_attribute
              WHERE attrelid = 'audit_events'::regclass AND attname = 'hash'",
        )
        .fetch_one(&self.pool)
        .await?;
        if nullable {
            let mut transaction = self.pool.begin().await?;
            sqlx::query("SET LOCAL statement_timeout = 0")
                .execute(&mut *transaction)
                .await?;
            sqlx::query("ALTER TABLE audit_events ALTER COLUMN hash SET NOT NULL")
                .execute(&mut *transaction)
                .await?;
            transaction.commit().await?;
        }
        Ok(())
    }

    /// Verifies the whole chain in id order. Returns the number of events.
    pub async fn verify_chain(&self) -> Result<u64, AuditError> {
        let mut transaction = self.pool.begin().await?;
        sqlx::query("SET LOCAL statement_timeout = 0")
            .execute(&mut *transaction)
            .await?;
        let rows = sqlx::query(
            "SELECT id,
                    to_char(occurred_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS occurred_at,
                    actor_identity_id, organization_id, action, resource, outcome,
                    request_id, metadata, prev_hash, hash
               FROM audit_events
              ORDER BY id",
        )
        .fetch_all(&mut *transaction)
        .await?;
        let mut expected_previous: Option<Vec<u8>> = None;
        for row in &rows {
            let id: i64 = row.try_get("id")?;
            let stored_hash: Option<Vec<u8>> = row.try_get("hash")?;
            let Some(stored_hash) = stored_hash else {
                return Err(AuditError::MissingHash { id });
            };
            let stored_previous: Option<Vec<u8>> = row.try_get("prev_hash")?;
            if stored_previous.as_deref() != expected_previous.as_deref() {
                return Err(AuditError::ChainBroken { id });
            }
            let occurred_at: String = row.try_get("occurred_at")?;
            let metadata: Value = row.try_get("metadata")?;
            let action: String = row.try_get("action")?;
            let outcome = parse_outcome(&row.try_get::<String, _>("outcome")?)?;
            let computed = chain_hash(
                stored_previous.as_deref(),
                id,
                &occurred_at,
                row.try_get("actor_identity_id")?,
                row.try_get("organization_id")?,
                &action,
                row.try_get::<Option<String>, _>("resource")?.as_deref(),
                outcome,
                row.try_get::<Option<String>, _>("request_id")?.as_deref(),
                &metadata,
            )?;
            if !bool::from(computed.ct_eq(&stored_hash)) {
                return Err(AuditError::ChainBroken { id });
            }
            expected_previous = Some(stored_hash);
        }
        transaction.commit().await?;
        u64::try_from(rows.len()).map_err(|_| AuditError::Encoding)
    }
}

async fn lock_chain(transaction: &mut sqlx::PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(CHAIN_VERSION)
        .execute(&mut *transaction)
        .await?;
    Ok(())
}

async fn timestamp_text(transaction: &mut sqlx::PgConnection) -> Result<String, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT to_char(clock_timestamp() AT TIME ZONE 'UTC',
                        'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
    )
    .fetch_one(&mut *transaction)
    .await
}

fn parse_outcome(value: &str) -> Result<Outcome, AuditError> {
    match value {
        "allowed" => Ok(Outcome::Allowed),
        "denied" => Ok(Outcome::Denied),
        _ => Err(AuditError::Encoding),
    }
}

#[allow(clippy::too_many_arguments)]
fn chain_hash(
    previous: Option<&[u8]>,
    id: i64,
    occurred_at: &str,
    actor_identity_id: Option<Uuid>,
    organization_id: Option<Uuid>,
    action: &str,
    resource: Option<&str>,
    outcome: Outcome,
    request_id: Option<&str>,
    metadata: &Value,
) -> Result<Vec<u8>, AuditError> {
    let payload = serde_json::json!({
        "version": 1,
        "id": id,
        "occurred_at": occurred_at,
        "actor_identity_id": actor_identity_id.map(|value| value.to_string()),
        "organization_id": organization_id.map(|value| value.to_string()),
        "action": action,
        "resource": resource,
        "outcome": outcome.as_str(),
        "request_id": request_id,
        "metadata": metadata,
    });
    let encoded = serde_json::to_vec(&payload).map_err(|_| AuditError::Encoding)?;
    let mut hasher = Sha256::new();
    hasher.update(CHAIN_VERSION.as_bytes());
    hasher.update(b"\0");
    hasher.update(previous.unwrap_or(&GENESIS_HASH));
    hasher.update(encoded);
    Ok(hasher.finalize().to_vec())
}

#[cfg(test)]
mod tests {
    use super::{Outcome, chain_hash};
    use serde_json::json;

    #[test]
    fn chain_hash_is_deterministic_and_depends_on_the_previous_hash() {
        let metadata = json!({});
        let first = chain_hash(
            None,
            1,
            "2026-11-28T10:00:00.000000Z",
            None,
            None,
            "test.action",
            Some("resource"),
            Outcome::Allowed,
            Some("request"),
            &metadata,
        )
        .expect("hash");
        let second = chain_hash(
            None,
            1,
            "2026-11-28T10:00:00.000000Z",
            None,
            None,
            "test.action",
            Some("resource"),
            Outcome::Allowed,
            Some("request"),
            &metadata,
        )
        .expect("hash");
        assert_eq!(first, second);
        let chained = chain_hash(
            Some(&first),
            2,
            "2026-11-28T10:00:00.000001Z",
            None,
            None,
            "test.action",
            Some("resource"),
            Outcome::Allowed,
            Some("request"),
            &metadata,
        )
        .expect("hash");
        assert_ne!(first, chained);
    }
}
