//! Security audit trail.

use sqlx::PgPool;
use uuid::Uuid;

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

/// Appends events to `audit_events`. It never receives secrets or payloads.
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
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO audit_events
                (actor_identity_id, organization_id, action, resource, outcome, request_id)
             VALUES ($1, $2, $3, $4, 'allowed', $5)",
        )
        .bind(actor_identity_id)
        .bind(organization_id)
        .bind(action)
        .bind(resource)
        .bind(request_id)
        .execute(&self.pool)
        .await?;
        Ok(())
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
    ) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO audit_events
                (actor_identity_id, organization_id, action, resource, outcome, request_id)
             VALUES ($1, $2, $3, $4, 'denied', $5)",
        )
        .bind(actor_identity_id)
        .bind(organization_id)
        .bind(action)
        .bind(resource)
        .bind(request_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
