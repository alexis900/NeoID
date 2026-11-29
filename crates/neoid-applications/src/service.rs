//! Application and OAuth client service.

use std::collections::BTreeSet;

use neoid_audit::AuditService;
use neoid_identity::token::{self, PlainToken};
use sqlx::{PgPool, Row as _};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::model::{
    AccessPolicy, Application, ApplicationError, ClientType, CreatedClient, NewApplication,
    NewClient, OAuthClient, TokenEndpointAuthMethod,
};
use crate::validation::{
    application_from_row, client_from_row, reserved_slug, unique_error, valid_client_id,
    valid_permission, valid_slug, validate_redirect_uri,
};

/// Applications and clients backed by PostgreSQL.
#[derive(Clone)]
pub struct ApplicationService {
    pool: PgPool,
    audit: AuditService,
}

impl ApplicationService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        let audit = AuditService::new(pool.clone());
        Self { pool, audit }
    }

    /// Creates an application and its application permissions/scopes.
    #[allow(clippy::too_many_lines)]
    pub async fn create(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        application: NewApplication,
        request_id: Option<&str>,
    ) -> Result<Application, ApplicationError> {
        if !valid_slug(&application.slug) || reserved_slug(&application.slug) {
            return Err(ApplicationError::Validation("invalid slug"));
        }
        if application.name.trim().is_empty() || application.name.trim().len() > 120 {
            return Err(ApplicationError::Validation("invalid name"));
        }
        let prefix = format!("{}.", application.slug);
        let mut permissions = BTreeSet::new();
        for permission in &application.permissions {
            if !permission.starts_with(&prefix) || !valid_permission(permission) {
                return Err(ApplicationError::Validation(
                    "permissions must use the application namespace",
                ));
            }
            permissions.insert(permission.clone());
        }

        let id = Uuid::now_v7();
        let mut transaction = self.pool.begin().await?;
        let reserved_category: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM permissions WHERE category = $1)")
                .bind(&application.slug)
                .fetch_one(&mut *transaction)
                .await?;
        if reserved_category {
            return Err(ApplicationError::Validation(
                "slug collides with a permission category",
            ));
        }
        let inserted = sqlx::query(
            "INSERT INTO applications
                (id, organization_id, slug, name, description, access_policy)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (slug) DO NOTHING",
        )
        .bind(id)
        .bind(organization_id)
        .bind(&application.slug)
        .bind(application.name.trim())
        .bind(application.description.trim())
        .bind(application.access_policy.as_str())
        .execute(&mut *transaction)
        .await?;
        if inserted.rows_affected() == 0 {
            return Err(ApplicationError::Conflict);
        }

        for permission in &permissions {
            let existing: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM permissions WHERE key = $1)")
                    .bind(permission)
                    .fetch_one(&mut *transaction)
                    .await?;
            if existing {
                return Err(ApplicationError::Validation(
                    "permission key already exists",
                ));
            }
            sqlx::query(
                "INSERT INTO permissions (key, description, category)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (key) DO NOTHING",
            )
            .bind(permission)
            .bind(format!("Permiso de {}", application.slug))
            .bind(&application.slug)
            .execute(&mut *transaction)
            .await?;
            sqlx::query(
                "INSERT INTO application_permissions (application_id, permission_key)
                 VALUES ($1, $2)",
            )
            .bind(id)
            .bind(permission)
            .execute(&mut *transaction)
            .await?;
            sqlx::query(
                "INSERT INTO role_permissions (role_id, permission_key)
                 SELECT id, $2 FROM roles
                  WHERE organization_id = $1 AND key = 'owner'
                 ON CONFLICT DO NOTHING",
            )
            .bind(organization_id)
            .bind(permission)
            .execute(&mut *transaction)
            .await?;
            sqlx::query(
                "INSERT INTO scopes (key, description, claims)
                 VALUES ($1, $2, ARRAY['permissions'])
                 ON CONFLICT (key) DO NOTHING",
            )
            .bind(permission)
            .bind(format!("Permiso de {}", application.slug))
            .execute(&mut *transaction)
            .await?;
        }
        for group in &application.allowed_groups {
            sqlx::query(
                "INSERT INTO application_group_access
                    (organization_id, application_id, group_id)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (application_id, group_id) DO NOTHING",
            )
            .bind(organization_id)
            .bind(id)
            .bind(group)
            .execute(&mut *transaction)
            .await?;
        }
        for role in &application.allowed_roles {
            sqlx::query(
                "INSERT INTO application_role_access
                    (organization_id, application_id, role_id)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (application_id, role_id) DO NOTHING",
            )
            .bind(organization_id)
            .bind(id)
            .bind(role)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        if let Err(error) = self
            .audit
            .record_allowed(
                Some(actor),
                Some(organization_id),
                "application.created",
                Some(&application.slug),
                request_id,
            )
            .await
        {
            tracing::error!(%error, "cannot audit application or client change");
        }
        self.application(organization_id, id).await
    }

    /// Lists applications of an organization.
    pub async fn list(&self, organization_id: Uuid) -> Result<Vec<Application>, ApplicationError> {
        let rows = sqlx::query(
            "SELECT id, organization_id, slug, name, description, status, access_policy
               FROM applications
              WHERE organization_id = $1
              ORDER BY name",
        )
        .bind(organization_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(application_from_row).collect()
    }

    /// Returns one application of an organization.
    pub async fn application(
        &self,
        organization_id: Uuid,
        application_id: Uuid,
    ) -> Result<Application, ApplicationError> {
        let row = sqlx::query(
            "SELECT id, organization_id, slug, name, description, status, access_policy
               FROM applications
              WHERE id = $1 AND organization_id = $2",
        )
        .bind(application_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ApplicationError::NotFound)?;
        application_from_row(&row)
    }

    /// Returns one application by slug.
    pub async fn application_by_slug(&self, slug: &str) -> Result<Application, ApplicationError> {
        let row = sqlx::query(
            "SELECT id, organization_id, slug, name, description, status, access_policy
               FROM applications
              WHERE slug = $1",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ApplicationError::NotFound)?;
        application_from_row(&row)
    }

    /// Returns one application by internal id.
    pub async fn application_by_id(
        &self,
        application_id: Uuid,
    ) -> Result<Application, ApplicationError> {
        let row = sqlx::query(
            "SELECT id, organization_id, slug, name, description, status, access_policy
               FROM applications
              WHERE id = $1",
        )
        .bind(application_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ApplicationError::NotFound)?;
        application_from_row(&row)
    }

    /// Lists the declared permissions of an application.
    pub async fn permissions(&self, application_id: Uuid) -> Result<Vec<String>, ApplicationError> {
        Ok(sqlx::query_scalar(
            "SELECT permission_key FROM application_permissions
              WHERE application_id = $1
              ORDER BY permission_key",
        )
        .bind(application_id)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Lists the active clients of an application.
    pub async fn list_clients(
        &self,
        application_id: Uuid,
    ) -> Result<Vec<OAuthClient>, ApplicationError> {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM oauth_clients
              WHERE application_id = $1 AND disabled_at IS NULL
              ORDER BY client_id",
        )
        .bind(application_id)
        .fetch_all(&self.pool)
        .await?;
        let mut clients = Vec::with_capacity(ids.len());
        for id in ids {
            clients.push(self.client_by_id(id).await?);
        }
        Ok(clients)
    }

    /// Creates a client for an application.
    #[allow(clippy::too_many_lines)]
    pub async fn create_client(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        client: NewClient,
        request_id: Option<&str>,
    ) -> Result<CreatedClient, ApplicationError> {
        let application = self
            .application(organization_id, client.application_id)
            .await?;
        if application.status != "active" {
            return Err(ApplicationError::Validation("application is disabled"));
        }
        if !valid_client_id(&client.client_id) {
            return Err(ApplicationError::Validation("invalid client id"));
        }
        if client.redirect_uris.is_empty() {
            return Err(ApplicationError::Validation(
                "at least one redirect uri is required",
            ));
        }
        for uri in client
            .redirect_uris
            .iter()
            .chain(client.post_logout_uris.iter())
        {
            validate_redirect_uri(uri)?;
        }
        let scopes: BTreeSet<String> = client.allowed_scopes.into_iter().collect();
        if !scopes.contains("openid") {
            return Err(ApplicationError::Validation("openid scope is required"));
        }
        self.validate_scopes(&application, &scopes).await?;
        if client.client_type == ClientType::Public && !client.require_pkce {
            return Err(ApplicationError::Validation("public clients require PKCE"));
        }

        let id = Uuid::now_v7();
        let (secret, secret_hash) = match client.client_type {
            ClientType::Public => (None, None),
            ClientType::Confidential => {
                let plaintext = PlainToken::generate().map_err(|_| ApplicationError::Random)?;
                let hash = token::hash(plaintext.expose());
                (Some(plaintext.expose().to_owned()), Some(hash.to_vec()))
            }
        };
        let auth_method = match client.client_type {
            ClientType::Public => TokenEndpointAuthMethod::None,
            ClientType::Confidential => TokenEndpointAuthMethod::ClientSecretPost,
        };
        let mut transaction = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO oauth_clients
                (id, application_id, client_id, client_secret_hash, client_type,
                 token_endpoint_auth_method, require_pkce)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(id)
        .bind(client.application_id)
        .bind(&client.client_id)
        .bind(secret_hash)
        .bind(client.client_type.as_str())
        .bind(auth_method.as_str())
        .bind(client.require_pkce)
        .execute(&mut *transaction)
        .await
        .map_err(unique_error)?;
        for uri in &client.redirect_uris {
            sqlx::query(
                "INSERT INTO client_redirect_uris (id, client_id, uri, kind)
                 VALUES ($1, $2, $3, 'redirect')",
            )
            .bind(Uuid::now_v7())
            .bind(id)
            .bind(uri)
            .execute(&mut *transaction)
            .await?;
        }
        for uri in &client.post_logout_uris {
            sqlx::query(
                "INSERT INTO client_redirect_uris (id, client_id, uri, kind)
                 VALUES ($1, $2, $3, 'post_logout')",
            )
            .bind(Uuid::now_v7())
            .bind(id)
            .bind(uri)
            .execute(&mut *transaction)
            .await?;
        }
        for scope in &scopes {
            sqlx::query(
                "INSERT INTO client_allowed_scopes (client_id, scope_key)
                 VALUES ($1, $2)",
            )
            .bind(id)
            .bind(scope)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        if let Err(error) = self
            .audit
            .record_allowed(
                Some(actor),
                Some(organization_id),
                "oauth.client.created",
                Some(&client.client_id),
                request_id,
            )
            .await
        {
            tracing::error!(%error, "cannot audit application or client change");
        }
        let client = self.client_by_id(id).await?;
        Ok(CreatedClient { client, secret })
    }

    /// Updates an application's name, policy and access lists.
    #[allow(clippy::too_many_arguments)]
    pub async fn update(
        &self,
        organization_id: Uuid,
        actor: Uuid,
        application_id: Uuid,
        name: &str,
        description: &str,
        access_policy: AccessPolicy,
        allowed_groups: &[Uuid],
        allowed_roles: &[Uuid],
        request_id: Option<&str>,
    ) -> Result<Application, ApplicationError> {
        if name.trim().is_empty() || name.trim().len() > 120 {
            return Err(ApplicationError::Validation("invalid name"));
        }
        let mut transaction = self.pool.begin().await?;
        let updated = sqlx::query(
            "UPDATE applications
                SET name = $3, description = $4, access_policy = $5
              WHERE id = $1 AND organization_id = $2",
        )
        .bind(application_id)
        .bind(organization_id)
        .bind(name.trim())
        .bind(description.trim())
        .bind(access_policy.as_str())
        .execute(&mut *transaction)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(ApplicationError::NotFound);
        }
        sqlx::query("DELETE FROM application_group_access WHERE application_id = $1")
            .bind(application_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query("DELETE FROM application_role_access WHERE application_id = $1")
            .bind(application_id)
            .execute(&mut *transaction)
            .await?;
        for group in allowed_groups {
            sqlx::query(
                "INSERT INTO application_group_access
                    (organization_id, application_id, group_id)
                 VALUES ($1, $2, $3)",
            )
            .bind(organization_id)
            .bind(application_id)
            .bind(group)
            .execute(&mut *transaction)
            .await?;
        }
        for role in allowed_roles {
            sqlx::query(
                "INSERT INTO application_role_access
                    (organization_id, application_id, role_id)
                 VALUES ($1, $2, $3)",
            )
            .bind(organization_id)
            .bind(application_id)
            .bind(role)
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        if let Err(error) = self
            .audit
            .record_allowed(
                Some(actor),
                Some(organization_id),
                "application.updated",
                Some(&application_id.to_string()),
                request_id,
            )
            .await
        {
            tracing::error!(%error, "cannot audit application or client change");
        }
        self.application(organization_id, application_id).await
    }

    /// Returns a client by public identifier.
    pub async fn client(&self, client_id: &str) -> Result<OAuthClient, ApplicationError> {
        let id: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM oauth_clients WHERE client_id = $1 AND disabled_at IS NULL",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?;
        self.client_by_id(id.ok_or(ApplicationError::NotFound)?)
            .await
    }

    /// Returns a client by internal id.
    pub async fn client_by_id(&self, id: Uuid) -> Result<OAuthClient, ApplicationError> {
        let row = sqlx::query(
            "SELECT id, application_id, client_id, client_type,
                    token_endpoint_auth_method, require_pkce,
                    access_token_ttl, refresh_token_ttl
               FROM oauth_clients
              WHERE id = $1 AND disabled_at IS NULL",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ApplicationError::NotFound)?;
        let mut client = client_from_row(&row)?;
        let uris = sqlx::query(
            "SELECT uri, kind FROM client_redirect_uris WHERE client_id = $1 ORDER BY uri",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        for uri in uris {
            let value: String = uri.try_get("uri")?;
            match uri.try_get::<String, _>("kind")?.as_str() {
                "redirect" => client.redirect_uris.push(value),
                "post_logout" => client.post_logout_uris.push(value),
                _ => {}
            }
        }
        let scopes: Vec<String> = sqlx::query_scalar(
            "SELECT scope_key FROM client_allowed_scopes WHERE client_id = $1 ORDER BY scope_key",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        client.allowed_scopes = scopes;
        Ok(client)
    }

    /// Validates a confidential client secret.
    #[must_use]
    pub fn secret_matches(hash: &[u8], secret: &str) -> bool {
        token::hash(secret).as_slice().ct_eq(hash).into()
    }

    /// Reads the stored secret hash, if any.
    pub async fn secret_hash(&self, client_id: Uuid) -> Result<Option<Vec<u8>>, ApplicationError> {
        let hash: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT client_secret_hash FROM oauth_clients WHERE id = $1 AND disabled_at IS NULL",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await?
        .flatten();
        Ok(hash)
    }

    /// Whether an identity may use the application under its policy.
    pub async fn access_allowed(
        &self,
        application_id: Uuid,
        identity_id: Uuid,
        organization_id: Uuid,
    ) -> Result<bool, ApplicationError> {
        let policy: Option<String> = sqlx::query_scalar(
            "SELECT access_policy FROM applications
              WHERE id = $1 AND organization_id = $2 AND status = 'active'",
        )
        .bind(application_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(policy) = policy else {
            return Ok(false);
        };
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM memberships
                 WHERE identity_id = $1 AND organization_id = $2 AND status = 'active'
             )",
        )
        .bind(identity_id)
        .bind(organization_id)
        .fetch_one(&self.pool)
        .await?;
        if !active {
            return Ok(false);
        }
        match AccessPolicy::parse(&policy) {
            Some(AccessPolicy::Open | AccessPolicy::Members) => Ok(true),
            Some(AccessPolicy::Groups) => Ok(sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1
                      FROM memberships m
                      JOIN group_members gm ON gm.membership_id = m.id
                      JOIN application_group_access aga
                        ON aga.organization_id = m.organization_id
                       AND aga.group_id = gm.group_id
                     WHERE m.identity_id = $1
                       AND m.organization_id = $2
                       AND m.status = 'active'
                       AND aga.application_id = $3
                 )",
            )
            .bind(identity_id)
            .bind(organization_id)
            .bind(application_id)
            .fetch_one(&self.pool)
            .await?),
            Some(AccessPolicy::Roles) => Ok(sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1
                      FROM memberships m
                      JOIN (
                          SELECT mr.organization_id, mr.membership_id, mr.role_id
                            FROM membership_roles mr
                          UNION
                          SELECT gm.organization_id, gm.membership_id, gr.role_id
                            FROM group_members gm
                            JOIN group_roles gr ON gr.group_id = gm.group_id
                      ) assigned
                        ON assigned.membership_id = m.id
                      JOIN application_role_access ara
                        ON ara.organization_id = m.organization_id
                       AND ara.role_id = assigned.role_id
                     WHERE m.identity_id = $1
                       AND m.organization_id = $2
                       AND m.status = 'active'
                       AND ara.application_id = $3
                 )",
            )
            .bind(identity_id)
            .bind(organization_id)
            .bind(application_id)
            .fetch_one(&self.pool)
            .await?),
            None => Ok(false),
        }
    }

    /// Effective application permissions for an identity.
    pub async fn permissions_for(
        &self,
        application_id: Uuid,
        identity_id: Uuid,
        organization_id: Uuid,
    ) -> Result<Vec<String>, ApplicationError> {
        let permissions: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT ap.permission_key
               FROM application_permissions ap
              WHERE ap.application_id = $3
                AND ap.permission_key IN (
                    SELECT rp.permission_key
                      FROM memberships m
                      JOIN membership_roles mr ON mr.membership_id = m.id
                      JOIN role_permissions rp ON rp.role_id = mr.role_id
                     WHERE m.identity_id = $1
                       AND m.organization_id = $2
                       AND m.status = 'active'
                    UNION
                    SELECT rp.permission_key
                      FROM memberships m
                      JOIN group_members gm ON gm.membership_id = m.id
                      JOIN group_roles gr ON gr.group_id = gm.group_id
                      JOIN role_permissions rp ON rp.role_id = gr.role_id
                     WHERE m.identity_id = $1
                       AND m.organization_id = $2
                       AND m.status = 'active'
                )
              ORDER BY ap.permission_key",
        )
        .bind(identity_id)
        .bind(organization_id)
        .bind(application_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(permissions)
    }

    /// Returns whether a consent already covers the requested scopes.
    pub async fn has_consent(
        &self,
        identity_id: Uuid,
        client_id: Uuid,
        organization_id: Uuid,
        requested: &[String],
    ) -> Result<bool, ApplicationError> {
        let scopes: Option<Vec<String>> = sqlx::query_scalar(
            "SELECT scopes FROM consents
              WHERE identity_id = $1 AND client_id = $2 AND organization_id = $3
                AND revoked_at IS NULL",
        )
        .bind(identity_id)
        .bind(client_id)
        .bind(organization_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(scopes) = scopes else {
            return Ok(false);
        };
        Ok(requested.iter().all(|scope| scopes.contains(scope)))
    }

    /// Stores consent for the requested scopes.
    pub async fn grant_consent(
        &self,
        identity_id: Uuid,
        client_id: Uuid,
        organization_id: Uuid,
        scopes: &[String],
    ) -> Result<(), ApplicationError> {
        sqlx::query(
            "INSERT INTO consents
                (id, identity_id, client_id, organization_id, scopes)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (identity_id, client_id, organization_id) DO UPDATE
                SET scopes = EXCLUDED.scopes,
                    granted_at = now(),
                    revoked_at = NULL",
        )
        .bind(Uuid::now_v7())
        .bind(identity_id)
        .bind(client_id)
        .bind(organization_id)
        .bind(scopes)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn validate_scopes(
        &self,
        application: &Application,
        scopes: &BTreeSet<String>,
    ) -> Result<(), ApplicationError> {
        let prefix = format!("{}.", application.slug);
        let app_permissions: BTreeSet<String> = sqlx::query_scalar(
            "SELECT permission_key FROM application_permissions WHERE application_id = $1",
        )
        .bind(application.id)
        .fetch_all(&self.pool)
        .await?
        .into_iter()
        .collect();
        for scope in scopes {
            let standard = matches!(
                scope.as_str(),
                "openid"
                    | "profile"
                    | "email"
                    | "offline_access"
                    | "neoid.roles"
                    | "neoid.permissions"
            );
            if !standard && (!scope.starts_with(&prefix) || !app_permissions.contains(scope)) {
                return Err(ApplicationError::Validation("scope is not allowed"));
            }
        }
        Ok(())
    }
}
