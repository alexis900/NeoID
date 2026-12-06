//! Platform administration: user lifecycle and organization moves.

use neoid_audit::AuditService;
use neoid_authn::{PasswordPolicy, SessionConfig, SessionService, hash_password};
use neoid_identity::EmailAddress;
use sqlx::{PgConnection, PgPool, Row as _};
use uuid::Uuid;

/// Identity lifecycle as managed by an administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserStatus {
    /// Can sign in.
    Active,
    /// Cannot sign in; sessions revoked.
    Suspended,
    /// Removed from the platform; sessions revoked and memberships deleted.
    Deactivated,
}

impl UserStatus {
    /// Database value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Deactivated => "deactivated",
        }
    }

    /// Parses a client value.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "suspended" => Some(Self::Suspended),
            "deactivated" => Some(Self::Deactivated),
            _ => None,
        }
    }
}

/// Membership shown in the admin user list.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, utoipa::ToSchema)]
pub struct UserMembership {
    /// Organization id.
    pub organization_id: Uuid,
    /// Organization name.
    pub organization_name: String,
    /// Membership status.
    pub status: String,
    /// Join date.
    pub joined_at: Option<String>,
    /// Creation date.
    pub created_at: String,
}

/// User row for the admin console.
// A wire DTO: these flags are independent facts, not states of one machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct AdminUser {
    /// Identity id.
    pub id: Uuid,
    /// Display name.
    pub display_name: String,
    /// Primary email.
    pub email: String,
    /// Lifecycle status.
    pub status: String,
    /// Whether the primary email is verified.
    pub email_verified: bool,
    /// Normalized email used for lookups.
    pub email_normalized: String,
    /// Locale tag.
    pub locale: String,
    /// Saved theme.
    pub theme: String,
    /// Whether a password credential exists.
    pub has_password: bool,
    /// Whether a confirmed second factor is active.
    pub mfa_enabled: bool,
    /// Whether the identity has a profile image.
    pub has_avatar: bool,
    /// Whether the identity is a platform administrator.
    pub is_admin: bool,
    /// Creation date.
    pub created_at: String,
    /// Last update.
    pub updated_at: String,
    /// Deactivation date, if any.
    pub deactivated_at: Option<String>,
    /// Memberships.
    pub memberships: Vec<UserMembership>,
}

/// Administration failures.
#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    /// The identity does not exist.
    #[error("user not found")]
    NotFound,
    /// Invalid target status.
    #[error("invalid status")]
    InvalidStatus,
    /// Invalid profile values.
    #[error("invalid profile")]
    InvalidProfile,
    /// An administrator cannot disable or delete their own account.
    #[error("cannot modify your own administrator account")]
    SelfModification,
    /// The email already belongs to an identity.
    #[error("email is already registered")]
    EmailTaken,
    /// The password does not satisfy the policy.
    #[error("password does not satisfy the policy")]
    WeakPassword,
    /// Source membership missing.
    #[error("source membership not found")]
    SourceMissing,
    /// Target organization missing.
    #[error("target organization not found")]
    TargetMissing,
    /// The identity already belongs to the target organization.
    #[error("identity already belongs to the target organization")]
    AlreadyMember,
    /// The organization would lose its last active owner.
    #[error("the organization must keep an active owner")]
    LastOwner,
    /// The platform would lose its last administrator.
    #[error("the platform must keep an administrator")]
    LastAdmin,
    /// The membership still has organization roles or groups.
    #[error("the membership has roles or groups; remove them before moving")]
    MembershipAttached,
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// Session revocation failed.
    #[error(transparent)]
    Session(#[from] neoid_authn::SessionError),
    /// Audit append failed.
    #[error(transparent)]
    Audit(#[from] neoid_audit::AuditError),
}

/// Administration use cases.
#[derive(Clone)]
pub struct AdminService {
    pool: PgPool,
    sessions: SessionService,
    audit: AuditService,
}

impl AdminService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        let sessions = SessionService::new(pool.clone(), SessionConfig::default());
        let audit = AuditService::new(pool.clone());
        Self {
            pool,
            sessions,
            audit,
        }
    }

    /// Whether an identity is a platform administrator.
    pub async fn is_platform_admin(&self, identity_id: Uuid) -> Result<bool, AdminError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM platform_admins WHERE identity_id = $1)",
        )
        .bind(identity_id)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Creates an active, verified user with a password.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_user(
        &self,
        actor: Uuid,
        email: &EmailAddress,
        display_name: &str,
        locale: &str,
        password: &str,
        is_admin: bool,
        request_id: Option<&str>,
    ) -> Result<Uuid, AdminError> {
        let display_name = display_name.trim();
        let locale = locale.trim();
        if display_name.is_empty()
            || display_name.chars().count() > 200
            || !(2..=35).contains(&locale.chars().count())
        {
            return Err(AdminError::InvalidProfile);
        }
        PasswordPolicy::default()
            .validate(password, email.normalized(), display_name)
            .map_err(|_| AdminError::WeakPassword)?;
        let phc = hash_password(password).map_err(|_| AdminError::WeakPassword)?;
        let id = Uuid::now_v7();

        let mut transaction = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO identities (id, status, display_name, locale)
             VALUES ($1, 'active', $2, $3)",
        )
        .bind(id)
        .bind(display_name)
        .bind(locale)
        .execute(&mut *transaction)
        .await?;
        let inserted = sqlx::query(
            "INSERT INTO identity_emails
                (id, identity_id, email, email_normalized, verified_at, is_primary)
             VALUES ($1, $2, $3, $4, now(), true)",
        )
        .bind(Uuid::now_v7())
        .bind(id)
        .bind(email.original())
        .bind(email.normalized())
        .execute(&mut *transaction)
        .await;
        if let Err(error) = inserted {
            if error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::constraint)
                .is_some_and(|name| name == "identity_emails_email_normalized_key")
            {
                return Err(AdminError::EmailTaken);
            }
            return Err(AdminError::Database(error));
        }
        sqlx::query(
            "INSERT INTO password_credentials (identity_id, password_hash) VALUES ($1, $2)",
        )
        .bind(id)
        .bind(phc)
        .execute(&mut *transaction)
        .await?;
        if is_admin {
            sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
                .bind(id)
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;

        self.record(actor, id, "admin.user.create", "identity", request_id)
            .await;
        Ok(id)
    }

    /// Grants or revokes the platform administrator role.
    pub async fn set_admin(
        &self,
        actor: Uuid,
        identity_id: Uuid,
        enabled: bool,
        request_id: Option<&str>,
    ) -> Result<(), AdminError> {
        if identity_id == actor && !enabled {
            return Err(AdminError::SelfModification);
        }
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM identities WHERE id = $1)")
                .bind(identity_id)
                .fetch_one(&self.pool)
                .await?;
        if !exists {
            return Err(AdminError::NotFound);
        }
        let mut transaction = self.pool.begin().await?;
        sqlx::query("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
            .bind(identity_id)
            .execute(&mut *transaction)
            .await?;
        if enabled {
            sqlx::query(
                "INSERT INTO platform_admins (identity_id) VALUES ($1)
                 ON CONFLICT (identity_id) DO NOTHING",
            )
            .bind(identity_id)
            .execute(&mut *transaction)
            .await?;
        } else {
            Self::revoke_platform_admin(&mut transaction, identity_id).await?;
            self.sessions
                .revoke_all_in(&mut transaction, identity_id, "platform admin revoked")
                .await?;
        }
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(actor),
                None,
                if enabled {
                    "admin.user.grant"
                } else {
                    "admin.user.revoke"
                },
                Some(&identity_id.to_string()),
                request_id,
                &serde_json::json!({ "enabled": enabled }),
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Loads persisted platform administrators.
    pub async fn list_admins(&self) -> Result<Vec<Uuid>, AdminError> {
        Ok(
            sqlx::query_scalar("SELECT identity_id FROM platform_admins")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// Seeds environment-configured administrators on the first bootstrap.
    ///
    /// `platform_admins` is the source of truth once the one-shot bootstrap
    /// marker exists. The environment variable is applied only on the first
    /// bootstrap, so a runtime revocation via [`Self::set_admin`] is not
    /// silently undone after a restart. To re-seed deliberately, an operator
    /// deletes `platform_admin_bootstrap` and restarts.
    pub async fn ensure_admins(&self, identities: &[Uuid]) -> Result<(), AdminError> {
        let mut transaction = self.pool.begin().await?;
        // Serialize concurrent instances: the marker check, the seed and the
        // marker insert must commit or roll back together.
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtext('neoid:platform_admin_bootstrap')::bigint)",
        )
        .execute(&mut *transaction)
        .await?;
        let seeded: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM platform_admin_bootstrap)")
                .fetch_one(&mut *transaction)
                .await?;
        if seeded {
            transaction.commit().await?;
            return Ok(());
        }
        let existing: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_admins")
            .fetch_one(&mut *transaction)
            .await?;
        if existing == 0 {
            if identities.is_empty() {
                // Do not burn the one-shot marker when no administrator was
                // configured: a later deployment can still seed the variable.
                transaction.rollback().await?;
                return Ok(());
            }
            for identity in identities {
                sqlx::query(
                    "INSERT INTO platform_admins (identity_id)
                     VALUES ($1) ON CONFLICT (identity_id) DO NOTHING",
                )
                .bind(identity)
                .execute(&mut *transaction)
                .await?;
            }
        }
        sqlx::query(
            "INSERT INTO platform_admin_bootstrap (id) VALUES (true) ON CONFLICT DO NOTHING",
        )
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Lists users, optionally filtered by name or email.
    pub async fn list_users(&self, search: &str) -> Result<Vec<AdminUser>, AdminError> {
        let rows = sqlx::query(
            "SELECT i.id, i.display_name, i.status, i.locale,
                    to_char(i.created_at, 'YYYY-MM-DD HH24:MI') AS created_at,
                    to_char(i.updated_at, 'YYYY-MM-DD HH24:MI') AS updated_at,
                    to_char(i.deactivated_at, 'YYYY-MM-DD HH24:MI') AS deactivated_at,
                    i.theme,
                    COALESCE(e.verified_at IS NOT NULL, false) AS email_verified,
                    COALESCE(e.email, '') AS email,
                    COALESCE(e.email_normalized, '') AS email_normalized,
                    EXISTS (SELECT 1 FROM password_credentials c WHERE c.identity_id = i.id)
                      AS has_password,
                    EXISTS (
                      SELECT 1 FROM totp_factors f
                       WHERE f.identity_id = i.id
                         AND f.confirmed_at IS NOT NULL
                         AND f.disabled_at IS NULL
                    ) AS mfa_enabled,
                    EXISTS (SELECT 1 FROM platform_admins a WHERE a.identity_id = i.id)
                      AS is_admin,
                    i.avatar_token IS NOT NULL AS has_avatar,
                    COALESCE(
                      json_agg(
                        json_build_object(
                          'organization_id', o.id,
                          'organization_name', o.name,
                          'status', m.status,
                          'joined_at', to_char(m.joined_at, 'YYYY-MM-DD HH24:MI'),
                          'created_at', to_char(m.created_at, 'YYYY-MM-DD HH24:MI')
                        ) ORDER BY o.name
                      ) FILTER (WHERE m.id IS NOT NULL),
                      '[]'::json
                    ) AS memberships
               FROM identities i
               LEFT JOIN identity_emails e ON e.identity_id = i.id AND e.is_primary
               LEFT JOIN memberships m ON m.identity_id = i.id
               LEFT JOIN organizations o ON o.id = m.organization_id
              WHERE $1 = ''
                 OR i.display_name ILIKE '%' || $1 || '%'
                 OR e.email ILIKE '%' || $1 || '%'
              GROUP BY i.id, e.email, e.email_normalized, e.verified_at
              ORDER BY i.created_at DESC
              LIMIT 100",
        )
        .bind(search)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|row| {
                let memberships: serde_json::Value = row.try_get("memberships")?;
                let memberships = serde_json::from_value(memberships).map_err(|_| {
                    AdminError::Database(sqlx::Error::Protocol("bad memberships".to_owned()))
                })?;
                Ok(AdminUser {
                    id: row.try_get("id")?,
                    display_name: row.try_get("display_name")?,
                    email: row.try_get("email")?,
                    status: row.try_get("status")?,
                    email_verified: row.try_get("email_verified")?,
                    email_normalized: row.try_get("email_normalized")?,
                    locale: row.try_get("locale")?,
                    theme: row.try_get("theme")?,
                    has_password: row.try_get("has_password")?,
                    mfa_enabled: row.try_get("mfa_enabled")?,
                    has_avatar: row.try_get("has_avatar")?,
                    is_admin: row.try_get("is_admin")?,
                    created_at: row.try_get("created_at")?,
                    updated_at: row.try_get("updated_at")?,
                    deactivated_at: row.try_get("deactivated_at")?,
                    memberships,
                })
            })
            .collect()
    }

    /// Changes the lifecycle status and revokes sessions when leaving `active`.
    pub async fn set_status(
        &self,
        actor: Uuid,
        identity_id: Uuid,
        status: UserStatus,
        request_id: Option<&str>,
    ) -> Result<(), AdminError> {
        if identity_id == actor && status != UserStatus::Active {
            return Err(AdminError::SelfModification);
        }
        let mut transaction = self.pool.begin().await?;
        if status != UserStatus::Active {
            Self::ensure_owner_retained(&mut transaction, identity_id, None).await?;
            Self::revoke_platform_admin(&mut transaction, identity_id).await?;
        }
        let updated = sqlx::query(
            "UPDATE identities
                SET status = $2,
                    deactivated_at = CASE WHEN $2 = 'deactivated' THEN now() ELSE NULL END,
                    updated_at = now()
              WHERE id = $1",
        )
        .bind(identity_id)
        .bind(status.as_str())
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(AdminError::NotFound);
        }
        if status != UserStatus::Active {
            self.sessions
                .revoke_all_in(&mut transaction, identity_id, "administrator action")
                .await?;
        }
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(actor),
                None,
                "admin.user.status",
                Some(&identity_id.to_string()),
                request_id,
                &serde_json::json!({ "status": status.as_str() }),
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Updates the editable profile fields.
    pub async fn update_profile(
        &self,
        actor: Uuid,
        identity_id: Uuid,
        display_name: &str,
        locale: &str,
        request_id: Option<&str>,
    ) -> Result<(), AdminError> {
        let display_name = display_name.trim();
        let locale = locale.trim();
        if display_name.is_empty()
            || display_name.chars().count() > 200
            || !(2..=35).contains(&locale.chars().count())
        {
            return Err(AdminError::InvalidProfile);
        }
        let updated = sqlx::query(
            "UPDATE identities
                SET display_name = $2, locale = $3, updated_at = now()
              WHERE id = $1",
        )
        .bind(identity_id)
        .bind(display_name)
        .bind(locale)
        .execute(&self.pool)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(AdminError::NotFound);
        }
        self.record(
            actor,
            identity_id,
            "admin.user.update",
            "identity",
            request_id,
        )
        .await;
        Ok(())
    }

    /// Deactivates a user, revokes sessions and removes memberships.
    pub async fn remove(
        &self,
        actor: Uuid,
        identity_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AdminError> {
        if identity_id == actor {
            return Err(AdminError::SelfModification);
        }
        let mut transaction = self.pool.begin().await?;
        Self::ensure_owner_retained(&mut transaction, identity_id, None).await?;
        Self::revoke_platform_admin(&mut transaction, identity_id).await?;
        let updated = sqlx::query(
            "UPDATE identities
                SET status = 'deactivated', deactivated_at = now(), updated_at = now()
              WHERE id = $1",
        )
        .bind(identity_id)
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(AdminError::NotFound);
        }
        sqlx::query("DELETE FROM memberships WHERE identity_id = $1")
            .bind(identity_id)
            .execute(&mut *transaction)
            .await?;
        self.sessions
            .revoke_all_in(&mut transaction, identity_id, "account removed")
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(actor),
                None,
                "admin.user.delete",
                Some(&identity_id.to_string()),
                request_id,
                &serde_json::json!({ "status": "deactivated" }),
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Moves a membership from one organization to another.
    pub async fn move_membership(
        &self,
        actor: Uuid,
        identity_id: Uuid,
        from_organization: Uuid,
        to_organization: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AdminError> {
        let mut transaction = self.pool.begin().await?;
        let target_exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1)")
                .bind(to_organization)
                .fetch_one(&mut *transaction)
                .await?;
        if !target_exists {
            return Err(AdminError::TargetMissing);
        }
        let already: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM memberships WHERE organization_id = $1 AND identity_id = $2
             )",
        )
        .bind(to_organization)
        .bind(identity_id)
        .fetch_one(&mut *transaction)
        .await?;
        if already {
            return Err(AdminError::AlreadyMember);
        }
        Self::ensure_owner_retained(&mut transaction, identity_id, Some(from_organization)).await?;
        let membership_id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM memberships WHERE identity_id = $1 AND organization_id = $2",
        )
        .bind(identity_id)
        .bind(from_organization)
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(membership_id) = membership_id else {
            return Err(AdminError::SourceMissing);
        };
        let attached: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM membership_roles
                 WHERE organization_id = $1 AND membership_id = $2
             ) OR EXISTS (
                SELECT 1 FROM group_members
                 WHERE organization_id = $1 AND membership_id = $2
             )",
        )
        .bind(from_organization)
        .bind(membership_id)
        .fetch_one(&mut *transaction)
        .await?;
        if attached {
            return Err(AdminError::MembershipAttached);
        }
        sqlx::query(
            "UPDATE memberships SET organization_id = $3
              WHERE id = $1 AND organization_id = $2",
        )
        .bind(membership_id)
        .bind(from_organization)
        .bind(to_organization)
        .execute(&mut *transaction)
        .await?;
        self.sessions
            .revoke_all_in(&mut transaction, identity_id, "membership moved")
            .await?;
        self.audit
            .record_allowed_with_metadata_in(
                &mut transaction,
                Some(actor),
                Some(from_organization),
                "admin.membership.move",
                Some(&membership_id.to_string()),
                request_id,
                &serde_json::json!({
                    "from_organization_id": from_organization,
                    "to_organization_id": to_organization,
                }),
            )
            .await?;
        transaction.commit().await?;
        Ok(())
    }

    /// Lists every organization for move dialogs.
    pub async fn organizations(&self) -> Result<Vec<(Uuid, String)>, AdminError> {
        let rows = sqlx::query("SELECT id, name FROM organizations ORDER BY name")
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter()
            .map(|row| Ok((row.try_get("id")?, row.try_get("name")?)))
            .collect()
    }

    async fn revoke_platform_admin(
        transaction: &mut PgConnection,
        identity_id: Uuid,
    ) -> Result<(), AdminError> {
        let is_admin: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM platform_admins WHERE identity_id = $1)",
        )
        .bind(identity_id)
        .fetch_one(&mut *transaction)
        .await?;
        if !is_admin {
            return Ok(());
        }
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('platform_admins', 0))")
            .execute(&mut *transaction)
            .await?;
        let admins: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_admins")
            .fetch_one(&mut *transaction)
            .await?;
        if admins <= 1 {
            return Err(AdminError::LastAdmin);
        }
        sqlx::query("DELETE FROM platform_admins WHERE identity_id = $1")
            .bind(identity_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query("DELETE FROM platform_role_assignments WHERE identity_id = $1")
            .bind(identity_id)
            .execute(&mut *transaction)
            .await?;
        Ok(())
    }

    async fn ensure_owner_retained(
        transaction: &mut PgConnection,
        identity_id: Uuid,
        organization: Option<Uuid>,
    ) -> Result<(), AdminError> {
        let organizations: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT m.organization_id
               FROM memberships m
               JOIN membership_roles mr ON mr.membership_id = m.id
               JOIN roles r ON r.id = mr.role_id
              WHERE m.identity_id = $1
                AND m.status = 'active'
                AND r.key = 'owner'
                AND ($2::uuid IS NULL OR m.organization_id = $2)
              ORDER BY m.organization_id",
        )
        .bind(identity_id)
        .bind(organization)
        .fetch_all(&mut *transaction)
        .await?;
        for organization_id in &organizations {
            sqlx::query("SELECT id FROM organizations WHERE id = $1 FOR UPDATE")
                .bind(organization_id)
                .execute(&mut *transaction)
                .await?;
        }
        for organization_id in organizations {
            let owners: i64 = sqlx::query_scalar(
                "SELECT count(DISTINCT m.id)
                   FROM memberships m
                   JOIN identities i ON i.id = m.identity_id AND i.status = 'active'
                   JOIN membership_roles mr ON mr.membership_id = m.id
                   JOIN roles r ON r.id = mr.role_id
                  WHERE m.organization_id = $1
                    AND m.status = 'active'
                    AND r.key = 'owner'",
            )
            .bind(organization_id)
            .fetch_one(&mut *transaction)
            .await?;
            if owners <= 1 {
                return Err(AdminError::LastOwner);
            }
        }
        Ok(())
    }

    async fn record(
        &self,
        actor: Uuid,
        identity_id: Uuid,
        action: &str,
        resource: &str,
        request_id: Option<&str>,
    ) {
        if let Err(error) = self
            .audit
            .record_allowed(Some(actor), None, action, Some(resource), request_id)
            .await
        {
            tracing::error!(%error, "cannot record admin action");
        }
        tracing::info!(actor = %actor, target = %identity_id, action, "administrator action");
    }
}
