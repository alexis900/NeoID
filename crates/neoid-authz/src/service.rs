//! Role, group and authorization use cases.

use std::collections::BTreeSet;

use neoid_audit::AuditService;
use neoid_organizations::Slug;
use sqlx::{PgPool, Row as _};
use uuid::Uuid;

/// A role of an organization or the platform.
#[derive(Debug, Clone)]
pub struct Role {
    /// Identifier.
    pub id: Uuid,
    /// Owning organization; `None` for platform roles.
    pub organization_id: Option<Uuid>,
    /// Stable key.
    pub key: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Whether it is a built-in role.
    pub is_system: bool,
    /// Granted permissions.
    pub permissions: Vec<String>,
}

/// A group of an organization.
#[derive(Debug, Clone)]
pub struct Group {
    /// Identifier.
    pub id: Uuid,
    /// Public slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Number of members.
    pub member_count: i64,
}

/// A member of a group.
#[derive(Debug, Clone)]
pub struct GroupMember {
    /// Membership identifier.
    pub membership_id: Uuid,
    /// Global identity.
    pub identity_id: Uuid,
    /// Display name.
    pub display_name: String,
    /// Primary email.
    pub email: String,
}

/// Authorization failures.
#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    /// The resource does not exist or is outside the tenant.
    #[error("not found")]
    NotFound,
    /// The actor lacks the required permission.
    #[error("forbidden")]
    Forbidden,
    /// The change would remove the last active owner.
    #[error("the organization would lose its last owner")]
    LastOwner,
    /// The actor cannot grant permissions it does not hold.
    #[error("cannot grant permissions the actor does not hold")]
    Amplification,
    /// The payload is invalid.
    #[error("{0}")]
    Validation(&'static str),
    /// The key already exists.
    #[error("already exists")]
    Conflict(&'static str),
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Authorization and administration of roles and groups.
#[derive(Clone)]
pub struct AuthorizationService {
    pool: PgPool,
    audit: AuditService,
}

impl AuthorizationService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self {
            audit: AuditService::new(pool.clone()),
            pool,
        }
    }

    /// Effective permission keys of an identity inside an organization.
    pub async fn effective_permissions(
        &self,
        identity_id: Uuid,
        organization_id: Uuid,
    ) -> Result<BTreeSet<String>, AuthzError> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT rp.permission_key
               FROM memberships m
               JOIN membership_roles mr ON mr.membership_id = m.id
               JOIN role_permissions rp ON rp.role_id = mr.role_id
              WHERE m.identity_id = $1
                AND m.organization_id = $2
                AND m.status = 'active'
             UNION
             SELECT DISTINCT rp.permission_key
               FROM memberships m
               JOIN group_members gm ON gm.membership_id = m.id
               JOIN group_roles gr ON gr.group_id = gm.group_id
               JOIN role_permissions rp ON rp.role_id = gr.role_id
              WHERE m.identity_id = $1
                AND m.organization_id = $2
                AND m.status = 'active'
             UNION
             SELECT rp.permission_key
               FROM platform_role_assignments pra
               JOIN role_permissions rp ON rp.role_id = pra.role_id
               JOIN roles r ON r.id = pra.role_id
              WHERE pra.identity_id = $1 AND r.organization_id IS NULL",
        )
        .bind(identity_id)
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// Effective permissions of an identity inside an organization, read
    /// through an open transaction so callers can validate under the same
    /// organization lock as the mutation.
    async fn effective_permissions_in(
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        identity_id: Uuid,
        organization_id: Uuid,
    ) -> Result<BTreeSet<String>, AuthzError> {
        let rows: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT rp.permission_key
               FROM memberships m
               JOIN membership_roles mr ON mr.membership_id = m.id
               JOIN role_permissions rp ON rp.role_id = mr.role_id
              WHERE m.identity_id = $1
                AND m.organization_id = $2
                AND m.status = 'active'
             UNION
             SELECT DISTINCT rp.permission_key
               FROM memberships m
               JOIN group_members gm ON gm.membership_id = m.id
               JOIN group_roles gr ON gr.group_id = gm.group_id
               JOIN role_permissions rp ON rp.role_id = gr.role_id
              WHERE m.identity_id = $1
                AND m.organization_id = $2
                AND m.status = 'active'
             UNION
             SELECT rp.permission_key
               FROM platform_role_assignments pra
               JOIN role_permissions rp ON rp.role_id = pra.role_id
               JOIN roles r ON r.id = pra.role_id
              WHERE pra.identity_id = $1 AND r.organization_id IS NULL",
        )
        .bind(identity_id)
        .bind(organization_id)
        .fetch_all(&mut **transaction)
        .await?;
        Ok(rows.into_iter().collect())
    }

    /// Effective role keys and group slugs of an identity inside an organization.
    ///
    /// Role keys come from direct assignments and from roles granted to the
    /// memberships through groups. Both lists are sorted and free of duplicates.
    pub async fn role_and_group_context(
        &self,
        identity_id: Uuid,
        organization_id: Uuid,
    ) -> Result<(Vec<String>, Vec<String>), AuthzError> {
        let roles: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT r.key
               FROM memberships m
               JOIN (
                   SELECT membership_id, role_id FROM membership_roles
                   UNION
                   SELECT gm.membership_id, gr.role_id
                     FROM group_members gm
                     JOIN group_roles gr ON gr.group_id = gm.group_id
               ) assigned ON assigned.membership_id = m.id
               JOIN roles r ON r.id = assigned.role_id
              WHERE m.identity_id = $1
                AND m.organization_id = $2
                AND m.status = 'active'
              ORDER BY r.key",
        )
        .bind(identity_id)
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;
        let groups: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT g.slug
               FROM memberships m
               JOIN group_members gm ON gm.membership_id = m.id
               JOIN groups g ON g.id = gm.group_id
              WHERE m.identity_id = $1
                AND m.organization_id = $2
                AND m.status = 'active'
              ORDER BY g.slug",
        )
        .bind(identity_id)
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;
        Ok((roles, groups))
    }

    /// Whether the identity holds a platform permission through a platform role.
    pub async fn has_platform_permission(
        &self,
        identity_id: Uuid,
        permission: &str,
    ) -> Result<bool, AuthzError> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1
                  FROM platform_role_assignments pra
                  JOIN role_permissions rp ON rp.role_id = pra.role_id
                  JOIN roles r ON r.id = pra.role_id
                 WHERE pra.identity_id = $1
                   AND rp.permission_key = $2
                   AND r.organization_id IS NULL
             )",
        )
        .bind(identity_id)
        .bind(permission)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Ensures the identity is an active member and holds the permission.
    pub async fn require(
        &self,
        identity_id: Uuid,
        organization_id: Uuid,
        permission: &str,
        request_id: Option<&str>,
    ) -> Result<(), AuthzError> {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM memberships
                  WHERE identity_id = $1
                    AND organization_id = $2
                    AND status = 'active'
             )",
        )
        .bind(identity_id)
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await?;
        if !active {
            self.denied(identity_id, organization_id, permission, request_id)
                .await;
            return Err(AuthzError::NotFound);
        }
        let permissions = self
            .effective_permissions(identity_id, organization_id)
            .await?;
        if permissions.contains(permission) {
            Ok(())
        } else {
            self.denied(identity_id, organization_id, permission, request_id)
                .await;
            Err(AuthzError::Forbidden)
        }
    }

    async fn denied(
        &self,
        identity_id: Uuid,
        organization_id: Uuid,
        permission: &str,
        request_id: Option<&str>,
    ) {
        if let Err(error) = self
            .audit
            .record_denied(
                Some(identity_id),
                Some(organization_id),
                "access.denied",
                Some(permission),
                request_id,
            )
            .await
        {
            tracing::error!(%error, "cannot write the access denial");
        }
    }

    /// Lists the roles of an organization.
    pub async fn list_roles(&self, organization_id: Uuid) -> Result<Vec<Role>, AuthzError> {
        let rows = sqlx::query(
            "SELECT r.id, r.organization_id, r.key, r.name, r.description, r.is_system,
                    COALESCE(
                      array_agg(rp.permission_key ORDER BY rp.permission_key)
                        FILTER (WHERE rp.permission_key IS NOT NULL),
                      '{}'
                    ) AS permissions
               FROM roles r
               LEFT JOIN role_permissions rp ON rp.role_id = r.id
              WHERE r.organization_id = $1
              GROUP BY r.id
              ORDER BY r.is_system DESC, r.name",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(role_from_row).collect()
    }

    /// Creates a custom role.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_role(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        key: &str,
        name: &str,
        description: &str,
        permissions: &[String],
        request_id: Option<&str>,
    ) -> Result<Role, AuthzError> {
        validate_role_key(key)?;
        validate_name(name)?;
        self.validate_role_permissions(actor, organization_id, permissions)
            .await?;
        let id = Uuid::now_v7();
        let mut transaction = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO roles (id, organization_id, key, name, description, is_system)
             VALUES ($1, $2, $3, $4, $5, false)",
        )
        .bind(id)
        .bind(organization_id)
        .bind(key)
        .bind(name.trim())
        .bind(description.trim())
        .execute(&mut *transaction)
        .await
        .map_err(unique_error)?;
        for permission in permissions {
            sqlx::query("INSERT INTO role_permissions (role_id, permission_key) VALUES ($1, $2)")
                .bind(id)
                .bind(permission)
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
        self.allowed(
            actor,
            organization_id,
            "role.created",
            Some(key),
            request_id,
        )
        .await;
        self.role(organization_id, id).await
    }

    /// Updates a custom role.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_role(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        role_id: Uuid,
        name: &str,
        description: &str,
        permissions: &[String],
        request_id: Option<&str>,
    ) -> Result<Role, AuthzError> {
        validate_name(name)?;
        self.validate_role_permissions(actor, organization_id, permissions)
            .await?;
        let mut transaction = self.pool.begin().await?;
        lock_organization(&mut transaction, organization_id).await?;
        let updated = sqlx::query(
            "UPDATE roles SET name = $3, description = $4
              WHERE id = $1 AND organization_id = $2 AND is_system = false",
        )
        .bind(role_id)
        .bind(organization_id)
        .bind(name.trim())
        .bind(description.trim())
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(AuthzError::NotFound);
        }
        sqlx::query("DELETE FROM role_permissions WHERE role_id = $1")
            .bind(role_id)
            .execute(&mut *transaction)
            .await?;
        for permission in permissions {
            sqlx::query("INSERT INTO role_permissions (role_id, permission_key) VALUES ($1, $2)")
                .bind(role_id)
                .bind(permission)
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
        self.allowed(
            actor,
            organization_id,
            "role.updated",
            Some(&role_id.to_string()),
            request_id,
        )
        .await;
        self.role(organization_id, role_id).await
    }

    /// Deletes a custom role.
    pub async fn delete_role(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        role_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AuthzError> {
        let deleted = sqlx::query(
            "DELETE FROM roles
              WHERE id = $1 AND organization_id = $2 AND is_system = false",
        )
        .bind(role_id)
        .bind(organization_id)
        .execute(&self.pool)
        .await?;
        if deleted.rows_affected() == 0 {
            return Err(AuthzError::NotFound);
        }
        self.allowed(
            actor,
            organization_id,
            "role.deleted",
            Some(&role_id.to_string()),
            request_id,
        )
        .await;
        Ok(())
    }

    /// Returns one role with its permissions.
    pub async fn role(&self, organization_id: Uuid, role_id: Uuid) -> Result<Role, AuthzError> {
        let row = sqlx::query(
            "SELECT r.id, r.organization_id, r.key, r.name, r.description, r.is_system,
                    COALESCE(
                      array_agg(rp.permission_key ORDER BY rp.permission_key)
                        FILTER (WHERE rp.permission_key IS NOT NULL),
                      '{}'
                    ) AS permissions
               FROM roles r
               LEFT JOIN role_permissions rp ON rp.role_id = r.id
              WHERE r.id = $1 AND r.organization_id = $2
              GROUP BY r.id",
        )
        .bind(role_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthzError::NotFound)?;
        role_from_row(&row)
    }

    /// Assigns a role to a membership.
    pub async fn assign_role(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        membership_id: Uuid,
        role_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AuthzError> {
        let mut transaction = self.pool.begin().await?;
        lock_organization(&mut transaction, organization_id).await?;
        let role: Option<String> =
            sqlx::query_scalar("SELECT key FROM roles WHERE id = $1 AND organization_id = $2")
                .bind(role_id)
                .bind(organization_id)
                .fetch_optional(&mut *transaction)
                .await?;
        if role.is_none() {
            return Err(AuthzError::NotFound);
        }
        let role_permissions: BTreeSet<String> =
            sqlx::query_scalar("SELECT permission_key FROM role_permissions WHERE role_id = $1")
                .bind(role_id)
                .fetch_all(&mut *transaction)
                .await?
                .into_iter()
                .collect();
        let actor_permissions =
            Self::effective_permissions_in(&mut transaction, actor, organization_id).await?;
        if !role_permissions.is_subset(&actor_permissions) {
            transaction.rollback().await?;
            self.denied(actor, organization_id, "role.assign", request_id)
                .await;
            return Err(AuthzError::Amplification);
        }
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM memberships
                  WHERE id = $1 AND organization_id = $2 AND status = 'active'
             )",
        )
        .bind(membership_id)
        .bind(organization_id)
        .fetch_one(&mut *transaction)
        .await?;
        if !active {
            return Err(AuthzError::NotFound);
        }
        sqlx::query(
            "INSERT INTO membership_roles
                (organization_id, membership_id, role_id, granted_by)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (membership_id, role_id) DO NOTHING",
        )
        .bind(organization_id)
        .bind(membership_id)
        .bind(role_id)
        .bind(actor)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        self.allowed(
            actor,
            organization_id,
            "role.assigned",
            Some(&role_id.to_string()),
            request_id,
        )
        .await;
        Ok(())
    }

    /// Removes a role from a membership, protecting the last owner.
    pub async fn unassign_role(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        membership_id: Uuid,
        role_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AuthzError> {
        let mut transaction = self.pool.begin().await?;
        lock_organization(&mut transaction, organization_id).await?;
        let key: Option<String> =
            sqlx::query_scalar("SELECT key FROM roles WHERE id = $1 AND organization_id = $2")
                .bind(role_id)
                .bind(organization_id)
                .fetch_optional(&mut *transaction)
                .await?;
        let Some(key) = key else {
            return Err(AuthzError::NotFound);
        };
        if key == "owner" && owner_count(&mut transaction, organization_id).await? <= 1 {
            return Err(AuthzError::LastOwner);
        }
        let role_permissions: BTreeSet<String> =
            sqlx::query_scalar("SELECT permission_key FROM role_permissions WHERE role_id = $1")
                .bind(role_id)
                .fetch_all(&mut *transaction)
                .await?
                .into_iter()
                .collect();
        let actor_permissions =
            Self::effective_permissions_in(&mut transaction, actor, organization_id).await?;
        if !role_permissions.is_subset(&actor_permissions) {
            transaction.rollback().await?;
            self.denied(actor, organization_id, "role.unassign", request_id)
                .await;
            return Err(AuthzError::Amplification);
        }
        let deleted = sqlx::query(
            "DELETE FROM membership_roles
              WHERE organization_id = $1 AND membership_id = $2 AND role_id = $3",
        )
        .bind(organization_id)
        .bind(membership_id)
        .bind(role_id)
        .execute(&mut *transaction)
        .await?;
        if deleted.rows_affected() == 0 {
            return Err(AuthzError::NotFound);
        }
        transaction.commit().await?;
        self.allowed(
            actor,
            organization_id,
            "role.unassigned",
            Some(&role_id.to_string()),
            request_id,
        )
        .await;
        Ok(())
    }

    /// Roles directly assigned to a membership.
    pub async fn membership_roles(
        &self,
        organization_id: Uuid,
        membership_id: Uuid,
    ) -> Result<Vec<Role>, AuthzError> {
        let rows = sqlx::query(
            "SELECT r.id, r.organization_id, r.key, r.name, r.description, r.is_system,
                    COALESCE(
                      array_agg(rp.permission_key ORDER BY rp.permission_key)
                        FILTER (WHERE rp.permission_key IS NOT NULL),
                      '{}'
                    ) AS permissions
               FROM membership_roles mr
               JOIN roles r ON r.id = mr.role_id
               LEFT JOIN role_permissions rp ON rp.role_id = r.id
              WHERE mr.organization_id = $1 AND mr.membership_id = $2
              GROUP BY r.id
              ORDER BY r.name",
        )
        .bind(organization_id)
        .bind(membership_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(role_from_row).collect()
    }

    /// Whether suspending or removing the identity would leave an organization
    /// without an active owner.
    pub async fn is_last_owner(&self, identity_id: Uuid) -> Result<bool, AuthzError> {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*)
               FROM memberships m
               JOIN membership_roles mr ON mr.membership_id = m.id
               JOIN roles r ON r.id = mr.role_id
              WHERE m.identity_id = $1
                AND m.status = 'active'
                AND r.key = 'owner'
                AND (
                  SELECT count(DISTINCT owner_membership.id)
                    FROM membership_roles owner_mr
                    JOIN roles owner_role ON owner_role.id = owner_mr.role_id
                    JOIN memberships owner_membership
                      ON owner_membership.id = owner_mr.membership_id
                   WHERE owner_mr.organization_id = m.organization_id
                     AND owner_role.key = 'owner'
                     AND owner_membership.status = 'active'
                ) = 1",
        )
        .bind(identity_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(count > 0)
    }

    async fn validate_role_permissions(
        &self,
        actor: Uuid,
        organization_id: Uuid,
        permissions: &[String],
    ) -> Result<(), AuthzError> {
        for permission in permissions {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM permissions WHERE key = $1)")
                    .bind(permission)
                    .fetch_one(&self.pool)
                    .await?;
            if !exists {
                return Err(AuthzError::Validation("unknown permission"));
            }
            if permission.starts_with("platform.") {
                return Err(AuthzError::Validation(
                    "organization roles cannot grant platform permissions",
                ));
            }
        }
        let requested: BTreeSet<&String> = permissions.iter().collect();
        let actor_permissions = self.effective_permissions(actor, organization_id).await?;
        if !requested
            .iter()
            .all(|permission| actor_permissions.contains(*permission))
        {
            return Err(AuthzError::Amplification);
        }
        Ok(())
    }

    async fn allowed(
        &self,
        actor: Uuid,
        organization_id: Uuid,
        action: &str,
        resource: Option<&str>,
        request_id: Option<&str>,
    ) {
        if let Err(error) = self
            .audit
            .record_allowed(
                Some(actor),
                Some(organization_id),
                action,
                resource,
                request_id,
            )
            .await
        {
            tracing::error!(%error, action, "cannot write the authorization audit event");
        }
    }

    /// Lists groups with their member counts.
    pub async fn list_groups(&self, organization_id: Uuid) -> Result<Vec<Group>, AuthzError> {
        let rows = sqlx::query(
            "SELECT g.id, g.slug, g.name, g.description,
                    count(gm.membership_id) AS member_count
               FROM groups g
               LEFT JOIN group_members gm ON gm.group_id = g.id
              WHERE g.organization_id = $1
              GROUP BY g.id
              ORDER BY g.name",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(Group {
                    id: row.try_get("id")?,
                    slug: row.try_get("slug")?,
                    name: row.try_get("name")?,
                    description: row.try_get("description")?,
                    member_count: row.try_get("member_count")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(Into::into)
    }

    /// Creates a group.
    pub async fn create_group(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        slug: &str,
        name: &str,
        description: &str,
        request_id: Option<&str>,
    ) -> Result<Group, AuthzError> {
        let slug = Slug::parse(slug).map_err(|_| AuthzError::Validation("invalid slug"))?;
        validate_name(name)?;
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO groups (id, organization_id, slug, name, description)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(id)
        .bind(organization_id)
        .bind(slug.as_str())
        .bind(name.trim())
        .bind(description.trim())
        .execute(&self.pool)
        .await
        .map_err(unique_error)?;
        self.allowed(
            actor,
            organization_id,
            "group.created",
            Some(slug.as_str()),
            request_id,
        )
        .await;
        self.group(organization_id, id).await
    }

    /// Returns one group.
    pub async fn group(&self, organization_id: Uuid, group_id: Uuid) -> Result<Group, AuthzError> {
        let row = sqlx::query(
            "SELECT g.id, g.slug, g.name, g.description,
                    count(gm.membership_id) AS member_count
               FROM groups g
               LEFT JOIN group_members gm ON gm.group_id = g.id
              WHERE g.id = $1 AND g.organization_id = $2
              GROUP BY g.id",
        )
        .bind(group_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(AuthzError::NotFound)?;
        Ok(Group {
            id: row.try_get("id")?,
            slug: row.try_get("slug")?,
            name: row.try_get("name")?,
            description: row.try_get("description")?,
            member_count: row.try_get("member_count")?,
        })
    }

    /// Updates a group.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_group(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        group_id: Uuid,
        name: &str,
        description: &str,
        request_id: Option<&str>,
    ) -> Result<Group, AuthzError> {
        validate_name(name)?;
        let updated = sqlx::query(
            "UPDATE groups SET name = $3, description = $4
              WHERE id = $1 AND organization_id = $2",
        )
        .bind(group_id)
        .bind(organization_id)
        .bind(name.trim())
        .bind(description.trim())
        .execute(&self.pool)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(AuthzError::NotFound);
        }
        self.allowed(
            actor,
            organization_id,
            "group.updated",
            Some(&group_id.to_string()),
            request_id,
        )
        .await;
        self.group(organization_id, group_id).await
    }

    /// Deletes a group.
    pub async fn delete_group(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        group_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AuthzError> {
        let deleted = sqlx::query("DELETE FROM groups WHERE id = $1 AND organization_id = $2")
            .bind(group_id)
            .bind(organization_id)
            .execute(&self.pool)
            .await?;
        if deleted.rows_affected() == 0 {
            return Err(AuthzError::NotFound);
        }
        self.allowed(
            actor,
            organization_id,
            "group.deleted",
            Some(&group_id.to_string()),
            request_id,
        )
        .await;
        Ok(())
    }

    /// Lists the members of a group.
    pub async fn group_members(
        &self,
        organization_id: Uuid,
        group_id: Uuid,
    ) -> Result<Vec<GroupMember>, AuthzError> {
        let rows = sqlx::query(
            "SELECT m.id AS membership_id, m.identity_id, i.display_name,
                    COALESCE(e.email, '') AS email
               FROM group_members gm
               JOIN memberships m ON m.id = gm.membership_id
               JOIN identities i ON i.id = m.identity_id
               LEFT JOIN identity_emails e ON e.identity_id = i.id AND e.is_primary
              WHERE gm.organization_id = $1 AND gm.group_id = $2
              ORDER BY i.display_name",
        )
        .bind(organization_id)
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(GroupMember {
                    membership_id: row.try_get("membership_id")?,
                    identity_id: row.try_get("identity_id")?,
                    display_name: row.try_get("display_name")?,
                    email: row.try_get("email")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(Into::into)
    }

    /// Adds a membership to a group.
    ///
    /// The actor cannot acquire permissions they do not already hold through
    /// the group's roles. The check and the insert share a transaction and a
    /// row lock on the group.
    pub async fn add_group_member(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        group_id: Uuid,
        membership_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AuthzError> {
        let mut transaction = self.pool.begin().await?;
        let group_exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM groups WHERE id = $1 AND organization_id = $2 FOR UPDATE",
        )
        .bind(group_id)
        .bind(organization_id)
        .fetch_optional(&mut *transaction)
        .await?;
        if group_exists.is_none() {
            return Err(AuthzError::NotFound);
        }

        let role_permissions: BTreeSet<String> = sqlx::query_scalar(
            "SELECT DISTINCT rp.permission_key
               FROM group_roles gr
               JOIN role_permissions rp ON rp.role_id = gr.role_id
              WHERE gr.organization_id = $1 AND gr.group_id = $2",
        )
        .bind(organization_id)
        .bind(group_id)
        .fetch_all(&mut *transaction)
        .await?
        .into_iter()
        .collect();

        let actor_permissions: BTreeSet<String> = sqlx::query_scalar(
            "SELECT DISTINCT rp.permission_key
               FROM memberships m
               JOIN membership_roles mr ON mr.membership_id = m.id
               JOIN role_permissions rp ON rp.role_id = mr.role_id
              WHERE m.identity_id = $1
                AND m.organization_id = $2
                AND m.status = 'active'
             UNION
             SELECT DISTINCT rp.permission_key
               FROM memberships m
               JOIN group_members gm ON gm.membership_id = m.id
               JOIN group_roles gr ON gr.group_id = gm.group_id
               JOIN role_permissions rp ON rp.role_id = gr.role_id
              WHERE m.identity_id = $1
                AND m.organization_id = $2
                AND m.status = 'active'
             UNION
             SELECT rp.permission_key
               FROM platform_role_assignments pra
               JOIN role_permissions rp ON rp.role_id = pra.role_id
               JOIN roles r ON r.id = pra.role_id
              WHERE pra.identity_id = $1 AND r.organization_id IS NULL",
        )
        .bind(actor)
        .bind(organization_id)
        .fetch_all(&mut *transaction)
        .await?
        .into_iter()
        .collect();

        if !role_permissions.is_subset(&actor_permissions) {
            transaction.rollback().await?;
            self.denied(actor, organization_id, "group.member_add", request_id)
                .await;
            return Err(AuthzError::Amplification);
        }

        let inserted = sqlx::query(
            "INSERT INTO group_members
                (organization_id, group_id, membership_id, added_by)
             SELECT $1, $2, m.id, $4
               FROM memberships m
              WHERE m.id = $3 AND m.organization_id = $1 AND m.status = 'active'
             ON CONFLICT (group_id, membership_id) DO NOTHING",
        )
        .bind(organization_id)
        .bind(group_id)
        .bind(membership_id)
        .bind(actor)
        .execute(&mut *transaction)
        .await?;
        if inserted.rows_affected() == 0 {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = $1 AND membership_id = $2)",
            )
            .bind(group_id)
            .bind(membership_id)
            .fetch_one(&mut *transaction)
            .await?;
            if !exists {
                return Err(AuthzError::NotFound);
            }
        }
        transaction.commit().await?;
        self.allowed(
            actor,
            organization_id,
            "group.member_added",
            Some(&group_id.to_string()),
            request_id,
        )
        .await;
        Ok(())
    }

    /// Removes a membership from a group.
    pub async fn remove_group_member(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        group_id: Uuid,
        membership_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AuthzError> {
        let mut transaction = self.pool.begin().await?;
        lock_organization(&mut transaction, organization_id).await?;
        let group_permissions: BTreeSet<String> = sqlx::query_scalar(
            "SELECT DISTINCT rp.permission_key
               FROM group_roles gr
               JOIN role_permissions rp ON rp.role_id = gr.role_id
              WHERE gr.organization_id = $1 AND gr.group_id = $2",
        )
        .bind(organization_id)
        .bind(group_id)
        .fetch_all(&mut *transaction)
        .await?
        .into_iter()
        .collect();
        let actor_permissions =
            Self::effective_permissions_in(&mut transaction, actor, organization_id).await?;
        if !group_permissions.is_subset(&actor_permissions) {
            transaction.rollback().await?;
            self.denied(actor, organization_id, "group.member_remove", request_id)
                .await;
            return Err(AuthzError::Amplification);
        }
        let deleted = sqlx::query(
            "DELETE FROM group_members
              WHERE organization_id = $1 AND group_id = $2 AND membership_id = $3",
        )
        .bind(organization_id)
        .bind(group_id)
        .bind(membership_id)
        .execute(&mut *transaction)
        .await?;
        if deleted.rows_affected() == 0 {
            return Err(AuthzError::NotFound);
        }
        transaction.commit().await?;
        self.allowed(
            actor,
            organization_id,
            "group.member_removed",
            Some(&group_id.to_string()),
            request_id,
        )
        .await;
        Ok(())
    }

    /// Assigns a role to a group.
    pub async fn assign_group_role(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        group_id: Uuid,
        role_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AuthzError> {
        let mut transaction = self.pool.begin().await?;
        lock_organization(&mut transaction, organization_id).await?;
        let key: Option<String> =
            sqlx::query_scalar("SELECT key FROM roles WHERE id = $1 AND organization_id = $2")
                .bind(role_id)
                .bind(organization_id)
                .fetch_optional(&mut *transaction)
                .await?;
        let Some(key) = key else {
            return Err(AuthzError::NotFound);
        };
        if key == "owner" {
            return Err(AuthzError::Validation(
                "the owner role cannot be granted through a group",
            ));
        }
        let role_permissions: BTreeSet<String> =
            sqlx::query_scalar("SELECT permission_key FROM role_permissions WHERE role_id = $1")
                .bind(role_id)
                .fetch_all(&mut *transaction)
                .await?
                .into_iter()
                .collect();
        let actor_permissions =
            Self::effective_permissions_in(&mut transaction, actor, organization_id).await?;
        if !role_permissions.is_subset(&actor_permissions) {
            transaction.rollback().await?;
            self.denied(actor, organization_id, "group.role_assign", request_id)
                .await;
            return Err(AuthzError::Amplification);
        }
        let inserted = sqlx::query(
            "INSERT INTO group_roles (organization_id, group_id, role_id, granted_by)
             SELECT $1, g.id, $3, $4 FROM groups g
              WHERE g.id = $2 AND g.organization_id = $1
             ON CONFLICT (group_id, role_id) DO NOTHING",
        )
        .bind(organization_id)
        .bind(group_id)
        .bind(role_id)
        .bind(actor)
        .execute(&mut *transaction)
        .await?;
        if inserted.rows_affected() == 0 {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM group_roles WHERE group_id = $1 AND role_id = $2)",
            )
            .bind(group_id)
            .bind(role_id)
            .fetch_one(&mut *transaction)
            .await?;
            if !exists {
                return Err(AuthzError::NotFound);
            }
        }
        transaction.commit().await?;
        self.allowed(
            actor,
            organization_id,
            "group.role_assigned",
            Some(&group_id.to_string()),
            request_id,
        )
        .await;
        Ok(())
    }

    /// Removes a role from a group.
    pub async fn unassign_group_role(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        group_id: Uuid,
        role_id: Uuid,
        request_id: Option<&str>,
    ) -> Result<(), AuthzError> {
        let mut transaction = self.pool.begin().await?;
        lock_organization(&mut transaction, organization_id).await?;
        let role_permissions: BTreeSet<String> = sqlx::query_scalar(
            "SELECT rp.permission_key
               FROM role_permissions rp
               JOIN roles r ON r.id = rp.role_id
              WHERE rp.role_id = $1 AND r.organization_id = $2",
        )
        .bind(role_id)
        .bind(organization_id)
        .fetch_all(&mut *transaction)
        .await?
        .into_iter()
        .collect();
        let actor_permissions =
            Self::effective_permissions_in(&mut transaction, actor, organization_id).await?;
        if !role_permissions.is_subset(&actor_permissions) {
            transaction.rollback().await?;
            self.denied(actor, organization_id, "group.role_unassign", request_id)
                .await;
            return Err(AuthzError::Amplification);
        }
        let deleted = sqlx::query(
            "DELETE FROM group_roles
              WHERE organization_id = $1 AND group_id = $2 AND role_id = $3",
        )
        .bind(organization_id)
        .bind(group_id)
        .bind(role_id)
        .execute(&mut *transaction)
        .await?;
        if deleted.rows_affected() == 0 {
            return Err(AuthzError::NotFound);
        }
        transaction.commit().await?;
        self.allowed(
            actor,
            organization_id,
            "group.role_unassigned",
            Some(&group_id.to_string()),
            request_id,
        )
        .await;
        Ok(())
    }

    /// Roles granted through a group.
    pub async fn group_roles(
        &self,
        organization_id: Uuid,
        group_id: Uuid,
    ) -> Result<Vec<Role>, AuthzError> {
        let rows = sqlx::query(
            "SELECT r.id, r.organization_id, r.key, r.name, r.description, r.is_system,
                    COALESCE(
                      array_agg(rp.permission_key ORDER BY rp.permission_key)
                        FILTER (WHERE rp.permission_key IS NOT NULL),
                      '{}'
                    ) AS permissions
               FROM group_roles gr
               JOIN roles r ON r.id = gr.role_id
               LEFT JOIN role_permissions rp ON rp.role_id = r.id
              WHERE gr.organization_id = $1 AND gr.group_id = $2
              GROUP BY r.id
              ORDER BY r.name",
        )
        .bind(organization_id)
        .bind(group_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(role_from_row).collect()
    }
}

fn role_from_row(row: &sqlx::postgres::PgRow) -> Result<Role, AuthzError> {
    Ok(Role {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        key: row.try_get("key")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        is_system: row.try_get("is_system")?,
        permissions: row.try_get("permissions")?,
    })
}

fn validate_role_key(key: &str) -> Result<(), AuthzError> {
    if key.is_empty()
        || key.len() > 63
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || key.starts_with('-')
        || key.ends_with('-')
    {
        return Err(AuthzError::Validation("invalid role key"));
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), AuthzError> {
    let length = name.trim().chars().count();
    if !(1..=120).contains(&length) {
        return Err(AuthzError::Validation("invalid name"));
    }
    Ok(())
}

fn unique_error(error: sqlx::Error) -> AuthzError {
    if let sqlx::Error::Database(database) = &error
        && database.code().as_deref() == Some("23505")
    {
        return AuthzError::Conflict("already exists");
    }
    AuthzError::Database(error)
}

async fn lock_organization(
    transaction: &mut sqlx::PgConnection,
    organization_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
        .bind(organization_id)
        .execute(&mut *transaction)
        .await?;
    Ok(())
}

async fn owner_count(
    transaction: &mut sqlx::PgConnection,
    organization_id: Uuid,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(DISTINCT m.id)
           FROM memberships m
           JOIN membership_roles mr ON mr.membership_id = m.id
           JOIN roles r ON r.id = mr.role_id
          WHERE m.organization_id = $1
            AND m.status = 'active'
            AND r.organization_id = $1
            AND r.key = 'owner'",
    )
    .bind(organization_id)
    .fetch_one(&mut *transaction)
    .await
}
