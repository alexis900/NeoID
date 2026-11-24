//! Organization creation and lookup.

use sqlx::{PgPool, Row as _};
use uuid::Uuid;

use crate::policy::{OrganizationPolicy, PolicyError};
use crate::slug::Slug;

/// Organization lifecycle states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrganizationStatus {
    /// Normal operation.
    Active,
    /// Login and administration are blocked.
    Suspended,
    /// Read-only historical state.
    Archived,
}

impl OrganizationStatus {
    /// Database representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Archived => "archived",
        }
    }

    /// Parses the database value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "suspended" => Some(Self::Suspended),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }
}

/// An organization as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Organization {
    /// Primary key.
    pub id: Uuid,
    /// Immutable public slug.
    pub slug: Slug,
    /// Display name.
    pub name: String,
    /// Lifecycle state.
    pub status: OrganizationStatus,
    /// Security policy.
    pub policy: OrganizationPolicy,
}

/// Summary of an organization for navigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationSummary {
    /// Identifier.
    pub id: Uuid,
    /// Public slug.
    pub slug: String,
    /// Display name.
    pub name: String,
}

/// Data required to create an organization.
#[derive(Debug, Clone)]
pub struct NewOrganization {
    /// Immutable public slug.
    pub slug: Slug,
    /// Display name.
    pub name: String,
    /// Policy to validate and store.
    pub policy: OrganizationPolicy,
}

/// Organization failures.
#[derive(Debug, thiserror::Error)]
pub enum OrganizationError {
    /// The slug is already taken.
    #[error("slug is already taken")]
    SlugTaken,
    /// The name is empty or too long.
    #[error("name must be between 1 and 120 characters")]
    Name,
    /// The policy is invalid.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// Stored data does not match the expected shape.
    #[error("stored organization is inconsistent")]
    Corrupt,
}

/// Organization use cases backed by PostgreSQL.
#[derive(Clone)]
pub struct OrganizationService {
    pool: PgPool,
}

impl OrganizationService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Creates an organization with a validated policy.
    pub async fn create(&self, input: NewOrganization) -> Result<Organization, OrganizationError> {
        let name = input.name.trim();
        if name.is_empty() || name.chars().count() > 120 {
            return Err(OrganizationError::Name);
        }
        let policy = input.policy.validate()?;
        let id = Uuid::now_v7();

        let result = sqlx::query(
            "INSERT INTO organizations
                (id, slug, name, mfa_required, session_idle_seconds,
                 session_absolute_seconds, password_min_length, allowed_email_domains)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(id)
        .bind(input.slug.as_str())
        .bind(name)
        .bind(policy.mfa_required)
        .bind(i32::try_from(policy.session_idle_seconds).unwrap_or(i32::MAX))
        .bind(i32::try_from(policy.session_absolute_seconds).unwrap_or(i32::MAX))
        .bind(i16::from(policy.password_min_length))
        .bind(policy.allowed_email_domains.as_slice())
        .execute(&self.pool)
        .await;

        if let Err(error) = result {
            if error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::constraint)
                .is_some_and(|constraint| constraint == "organizations_slug_key")
            {
                return Err(OrganizationError::SlugTaken);
            }
            return Err(OrganizationError::Database(error));
        }

        Ok(Organization {
            id,
            slug: input.slug,
            name: name.to_owned(),
            status: OrganizationStatus::Active,
            policy,
        })
    }

    /// Lists organizations where the identity has an active membership.
    pub async fn active_for_identity(
        &self,
        identity_id: Uuid,
    ) -> Result<Vec<OrganizationSummary>, OrganizationError> {
        let rows = sqlx::query(
            "SELECT o.id, o.slug, o.name
               FROM organizations o
               JOIN memberships m ON m.organization_id = o.id
              WHERE m.identity_id = $1 AND m.status = 'active'
              ORDER BY o.name",
        )
        .bind(identity_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| {
                Ok(OrganizationSummary {
                    id: row.try_get("id")?,
                    slug: row.try_get("slug")?,
                    name: row.try_get("name")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?)
    }

    /// Looks up an organization by slug.
    pub async fn find_by_slug(
        &self,
        slug: &Slug,
    ) -> Result<Option<Organization>, OrganizationError> {
        let row = sqlx::query(
            "SELECT id, slug, name, status, mfa_required, session_idle_seconds,
                    session_absolute_seconds, password_min_length, allowed_email_domains
               FROM organizations
              WHERE slug = $1",
        )
        .bind(slug.as_str())
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };

        let status: String = row.try_get("status")?;
        Ok(Some(Organization {
            id: row.try_get("id")?,
            slug: Slug::parse(row.try_get("slug")?).map_err(|_| OrganizationError::Corrupt)?,
            name: row.try_get("name")?,
            status: OrganizationStatus::parse(&status).ok_or(OrganizationError::Corrupt)?,
            policy: OrganizationPolicy {
                mfa_required: row.try_get("mfa_required")?,
                session_idle_seconds: u32::try_from(row.try_get::<i32, _>("session_idle_seconds")?)
                    .map_err(|_| OrganizationError::Corrupt)?,
                session_absolute_seconds: u32::try_from(
                    row.try_get::<i32, _>("session_absolute_seconds")?,
                )
                .map_err(|_| OrganizationError::Corrupt)?,
                password_min_length: u8::try_from(row.try_get::<i16, _>("password_min_length")?)
                    .map_err(|_| OrganizationError::Corrupt)?,
                allowed_email_domains: row.try_get("allowed_email_domains")?,
            },
        }))
    }
}
