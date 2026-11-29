//! Memberships and invitations.

use std::sync::Arc;

use neoid_audit::AuditService;
use neoid_identity::email::EmailAddress;
use neoid_identity::mailer::{Mailer, MailerError};
use neoid_identity::token::{self, PlainToken};
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

/// Invitation lifetime.
const INVITATION_TTL_DAYS: i32 = 7;
/// Maximum invitations one actor can create per organization in an hour.
const INVITATION_LIMIT_PER_HOUR: i64 = 10;

/// Proof that an identity is an active member of an organization.
///
/// The field is private and the only constructor is crate-private, so other
/// crates cannot fabricate a scope from a client-supplied identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantScope {
    organization_id: Uuid,
}

impl TenantScope {
    /// Organization this scope is bound to.
    #[must_use]
    pub fn organization_id(&self) -> Uuid {
        self.organization_id
    }

    pub(crate) fn new(organization_id: Uuid) -> Self {
        Self { organization_id }
    }
}

/// Membership lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembershipStatus {
    /// Invited but not yet accepted.
    Invited,
    /// Full member.
    Active,
    /// Temporarily blocked.
    Suspended,
    /// Removed from the organization.
    Removed,
}

impl MembershipStatus {
    /// Database representation.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invited => "invited",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Removed => "removed",
        }
    }

    /// Parses a database value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "invited" => Some(Self::Invited),
            "active" => Some(Self::Active),
            "suspended" => Some(Self::Suspended),
            "removed" => Some(Self::Removed),
            _ => None,
        }
    }
}

/// A member as shown in the console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Membership identifier.
    pub id: Uuid,
    /// Identity behind the membership.
    pub identity_id: Uuid,
    /// Display name from the identity.
    pub display_name: String,
    /// Primary email.
    pub email: String,
    /// Current status.
    pub status: MembershipStatus,
}

/// Public information of a live invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvitationInfo {
    /// Organization name.
    pub organization_name: String,
    /// Invited email.
    pub email: String,
}

/// A live invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingInvitation {
    /// Invitation id.
    pub id: Uuid,
    /// Invited address.
    pub email: String,
}

/// Result of accepting an invitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedInvitation {
    /// Membership created or reactivated.
    pub membership_id: Uuid,
    /// Organization the membership belongs to.
    pub organization_id: Uuid,
}

/// Membership failures.
#[derive(Debug, thiserror::Error)]
pub enum MembershipError {
    /// The organization does not exist.
    #[error("organization not found")]
    OrganizationNotFound,
    /// There is already a live invitation for this address.
    #[error("an invitation is already pending")]
    AlreadyInvited,
    /// The token is unknown, expired, revoked or already used.
    #[error("invalid or expired invitation")]
    InvalidInvitation,
    /// The identity's verified email does not match the invitation.
    #[error("the identity does not own the invited email")]
    EmailMismatch,
    /// The identity is already an active member.
    #[error("identity is already a member")]
    AlreadyMember,
    /// The membership is suspended or removed and needs an explicit readmission.
    #[error("the membership is not eligible for invitation acceptance")]
    InactiveMembership,
    /// The invitation does not exist for this organization.
    #[error("invitation not found")]
    InvitationNotFound,
    /// The identity is not an active member. Deliberately indistinguishable
    /// from a missing organization.
    #[error("organization not found")]
    NotAMember,
    /// The actor exceeded the invitation rate limit.
    #[error("too many invitations")]
    RateLimited,
    /// Secure randomness failed.
    #[error(transparent)]
    Token(#[from] token::TokenError),
    /// Email delivery failed after the invitation was stored.
    #[error(transparent)]
    Mailer(#[from] MailerError),
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Memberships and invitations backed by PostgreSQL.
#[derive(Clone)]
pub struct MembershipService {
    pool: PgPool,
    mailer: Arc<dyn Mailer>,
    audit: AuditService,
}

impl MembershipService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool, mailer: Arc<dyn Mailer>) -> Self {
        let audit = AuditService::new(pool.clone());
        Self {
            pool,
            mailer,
            audit,
        }
    }

    /// Invites an email to an organization. Expired invitations for the same
    /// address are revoked first; a live one returns [`MembershipError::AlreadyInvited`].
    pub async fn invite(
        &self,
        organization_id: Uuid,
        email: &EmailAddress,
        invited_by: Option<Uuid>,
    ) -> Result<Uuid, MembershipError> {
        let organization: Option<String> = sqlx::query_scalar(
            "SELECT name FROM organizations WHERE id = $1 AND status = 'active'",
        )
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(organization) = organization else {
            return Err(MembershipError::OrganizationNotFound);
        };

        let invitation_id = Uuid::now_v7();
        let plaintext = PlainToken::generate()?;
        let token_hash = token::hash(plaintext.expose());

        let mut transaction = self.pool.begin().await?;
        if let Some(actor) = invited_by {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(format!("invite:{organization_id}:{actor}"))
                .execute(&mut *transaction)
                .await?;
            let recent: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM organization_invitations
                  WHERE organization_id = $1
                    AND invited_by = $2
                    AND created_at > now() - interval '1 hour'",
            )
            .bind(organization_id)
            .bind(actor)
            .fetch_one(&mut *transaction)
            .await?;
            if recent >= INVITATION_LIMIT_PER_HOUR {
                return Err(MembershipError::RateLimited);
            }
        }
        sqlx::query(
            "UPDATE organization_invitations
                SET revoked_at = now()
              WHERE organization_id = $1
                AND email_normalized = $2
                AND accepted_at IS NULL
                AND revoked_at IS NULL
                AND expires_at <= now()",
        )
        .bind(organization_id)
        .bind(email.normalized())
        .execute(&mut *transaction)
        .await?;

        let inserted = sqlx::query(
            "INSERT INTO organization_invitations
                (id, organization_id, email, email_normalized, token_hash,
                 expires_at, invited_by)
             VALUES ($1, $2, $3, $4, $5,
                     now() + make_interval(days => $6), $7)",
        )
        .bind(invitation_id)
        .bind(organization_id)
        .bind(email.original())
        .bind(email.normalized())
        .bind(token_hash.as_slice())
        .bind(INVITATION_TTL_DAYS)
        .bind(invited_by)
        .execute(&mut *transaction)
        .await;

        if let Err(error) = inserted {
            if is_unique_violation(&error, "organization_invitations_live") {
                return Err(MembershipError::AlreadyInvited);
            }
            return Err(MembershipError::Database(error));
        }

        transaction.commit().await?;
        self.mailer
            .send_invitation(email.original(), plaintext.expose(), &organization)?;
        Ok(invitation_id)
    }

    /// Reads an invitation by token. Expired, revoked and used tokens are indistinguishable.
    pub async fn invitation_info(
        &self,
        token: &str,
    ) -> Result<Option<InvitationInfo>, MembershipError> {
        let hash = token::hash(token);
        let row = sqlx::query(
            "SELECT o.name AS organization_name, i.email
               FROM organization_invitations i
               JOIN organizations o ON o.id = i.organization_id
              WHERE i.token_hash = $1
                AND i.accepted_at IS NULL
                AND i.revoked_at IS NULL
                AND i.expires_at > now()",
        )
        .bind(hash.as_slice())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(InvitationInfo {
            organization_name: row.try_get("organization_name")?,
            email: row.try_get("email")?,
        }))
    }

    /// Accepts an invitation for an identity whose verified email matches.
    #[allow(clippy::too_many_lines)]
    pub async fn accept(
        &self,
        token: &str,
        identity_id: Uuid,
    ) -> Result<AcceptedInvitation, MembershipError> {
        let token_hash = token::hash(token);
        let mut transaction = self.pool.begin().await?;

        let row = sqlx::query(
            "SELECT i.id, i.organization_id, i.email_normalized
               FROM organization_invitations i
               JOIN organizations o ON o.id = i.organization_id
              WHERE i.token_hash = $1
                AND i.accepted_at IS NULL
                AND i.revoked_at IS NULL
                AND i.expires_at > now()
                AND o.status = 'active'
              FOR UPDATE",
        )
        .bind(token_hash.as_slice())
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(MembershipError::InvalidInvitation)?;

        let invitation_id: Uuid = row.try_get("id")?;
        let organization_id: Uuid = row.try_get("organization_id")?;
        let email_normalized: String = row.try_get("email_normalized")?;

        let owns_email: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM identity_emails
                 WHERE identity_id = $1
                   AND email_normalized = $2
                   AND verified_at IS NOT NULL
             )",
        )
        .bind(identity_id)
        .bind(email_normalized.as_str())
        .fetch_one(&mut *transaction)
        .await?;
        if !owns_email {
            return Err(MembershipError::EmailMismatch);
        }

        let existing: Option<String> = sqlx::query_scalar(
            "SELECT status FROM memberships
              WHERE organization_id = $1 AND identity_id = $2
              FOR UPDATE",
        )
        .bind(organization_id)
        .bind(identity_id)
        .fetch_optional(&mut *transaction)
        .await?;

        let membership_id = match existing.as_deref() {
            Some("active") => return Err(MembershipError::AlreadyMember),
            Some("invited") => {
                sqlx::query_scalar(
                    "UPDATE memberships
                        SET status = 'active',
                            joined_at = COALESCE(joined_at, now())
                      WHERE organization_id = $1 AND identity_id = $2
                      RETURNING id",
                )
                .bind(organization_id)
                .bind(identity_id)
                .fetch_one(&mut *transaction)
                .await?
            }
            Some(_) => return Err(MembershipError::InactiveMembership),
            None => {
                let id = Uuid::now_v7();
                sqlx::query(
                    "INSERT INTO memberships
                        (id, organization_id, identity_id, status, joined_at)
                     VALUES ($1, $2, $3, 'active', now())",
                )
                .bind(id)
                .bind(organization_id)
                .bind(identity_id)
                .execute(&mut *transaction)
                .await?;
                id
            }
        };

        sqlx::query(
            "INSERT INTO membership_roles (organization_id, membership_id, role_id)
             SELECT $1, $2, COALESCE(
                        i.role_id,
                        o.default_role_id,
                        (SELECT id FROM roles WHERE organization_id = $1 AND key = 'member')
                    )
               FROM organization_invitations i
               JOIN organizations o ON o.id = i.organization_id
              WHERE i.id = $3
                AND COALESCE(
                        i.role_id,
                        o.default_role_id,
                        (SELECT id FROM roles WHERE organization_id = $1 AND key = 'member')
                    ) IS NOT NULL
             ON CONFLICT DO NOTHING",
        )
        .bind(organization_id)
        .bind(membership_id)
        .bind(invitation_id)
        .execute(&mut *transaction)
        .await?;

        sqlx::query("UPDATE organization_invitations SET accepted_at = now() WHERE id = $1")
            .bind(invitation_id)
            .execute(&mut *transaction)
            .await?;

        transaction.commit().await?;
        Ok(AcceptedInvitation {
            membership_id,
            organization_id,
        })
    }

    /// Revokes a live invitation.
    pub async fn revoke(
        &self,
        organization_id: Uuid,
        invitation_id: Uuid,
    ) -> Result<(), MembershipError> {
        let updated = sqlx::query(
            "UPDATE organization_invitations
                SET revoked_at = now()
              WHERE id = $1
                AND organization_id = $2
                AND accepted_at IS NULL
                AND revoked_at IS NULL",
        )
        .bind(invitation_id)
        .bind(organization_id)
        .execute(&self.pool)
        .await?;

        if updated.rows_affected() == 0 {
            return Err(MembershipError::InvitationNotFound);
        }
        Ok(())
    }

    /// Returns the membership status, if any.
    pub async fn membership_status(
        &self,
        organization_id: Uuid,
        identity_id: Uuid,
    ) -> Result<Option<MembershipStatus>, MembershipError> {
        let status: Option<String> = sqlx::query_scalar(
            "SELECT m.status FROM memberships m
               JOIN organizations o ON o.id = m.organization_id
              WHERE m.organization_id = $1
                AND m.identity_id = $2
                AND o.status = 'active'",
        )
        .bind(organization_id)
        .bind(identity_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(status.as_deref().and_then(MembershipStatus::parse))
    }

    /// Resolves a tenant scope for an active member. Every denial is audited.
    pub async fn resolve_tenant(
        &self,
        identity_id: Uuid,
        organization_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<TenantScope, MembershipError> {
        let status = self.membership_status(organization_id, identity_id).await?;
        if status == Some(MembershipStatus::Active) {
            return Ok(TenantScope::new(organization_id));
        }

        if let Err(error) = self
            .audit
            .record_denied(
                Some(identity_id),
                Some(organization_id),
                "tenant.resolve",
                Some("organization"),
                request_id,
            )
            .await
        {
            tracing::error!(%error, "cannot record tenant denial");
        }
        Err(MembershipError::NotAMember)
    }

    /// Switches the active organization after checking membership. The session
    /// that persists the choice arrives in M3; this service only authorizes it.
    pub async fn switch_organization(
        &self,
        identity_id: Uuid,
        organization_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<TenantScope, MembershipError> {
        let status = self.membership_status(organization_id, identity_id).await?;
        if status == Some(MembershipStatus::Active) {
            return Ok(TenantScope::new(organization_id));
        }

        if let Err(error) = self
            .audit
            .record_denied(
                Some(identity_id),
                Some(organization_id),
                "tenant.switch",
                Some("organization"),
                request_id,
            )
            .await
        {
            tracing::error!(%error, "cannot record switch denial");
        }
        Err(MembershipError::NotAMember)
    }

    /// Lists members of the scoped organization.
    pub async fn list_members(&self, scope: &TenantScope) -> Result<Vec<Member>, MembershipError> {
        let rows = sqlx::query(
            "SELECT m.id, m.identity_id, i.display_name, e.email, m.status
               FROM memberships m
               JOIN identities i ON i.id = m.identity_id
               JOIN identity_emails e
                 ON e.identity_id = i.id AND e.is_primary
              WHERE m.organization_id = $1
              ORDER BY m.joined_at NULLS LAST, e.email",
        )
        .bind(scope.organization_id())
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|row| {
                let status: String = row.try_get("status")?;
                Ok(Member {
                    id: row.try_get("id")?,
                    identity_id: row.try_get("identity_id")?,
                    display_name: row.try_get("display_name")?,
                    email: row.try_get("email")?,
                    status: MembershipStatus::parse(&status).ok_or(sqlx::Error::Protocol(
                        "unknown membership status".to_owned(),
                    ))?,
                })
            })
            .collect()
    }

    /// Lists live invitations of the scoped organization.
    pub async fn list_pending_invitations(
        &self,
        scope: &TenantScope,
    ) -> Result<Vec<PendingInvitation>, MembershipError> {
        let rows = sqlx::query(
            "SELECT id, email
               FROM organization_invitations
              WHERE organization_id = $1
                AND accepted_at IS NULL
                AND revoked_at IS NULL
                AND expires_at > now()
              ORDER BY created_at DESC",
        )
        .bind(scope.organization_id())
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|row| {
                Ok(PendingInvitation {
                    id: row.try_get("id")?,
                    email: row.try_get("email")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?)
    }

    /// Lists active organization ids for an identity, ordered by join date.
    pub async fn active_organizations(
        &self,
        identity_id: Uuid,
    ) -> Result<Vec<Uuid>, MembershipError> {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT organization_id FROM memberships
              WHERE identity_id = $1 AND status = 'active'
              ORDER BY joined_at NULLS LAST, created_at",
        )
        .bind(identity_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(ids)
    }
}

fn is_unique_violation(error: &sqlx::Error, constraint: &str) -> bool {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::constraint)
        .is_some_and(|name| name == constraint)
}
