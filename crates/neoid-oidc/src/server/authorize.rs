//! Authorization endpoint and consent flow.

use super::*;
use neoid_identity::token::{self as identity_token, PlainToken};

impl OidcService {
    /// Builds a validated error redirect for an authorization request.
    pub async fn authorize_error_redirect(
        &self,
        input: &AuthorizeInput,
        error: &str,
    ) -> Result<String, ServerError> {
        let client = self
            .applications
            .client(&input.client_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        if !client
            .redirect_uris
            .iter()
            .any(|uri| uri == &input.redirect_uri)
        {
            return Err(ServerError::RedirectUri);
        }
        build_redirect(
            &input.redirect_uri,
            &[("error", error), ("state", &input.state)],
        )
    }

    /// Starts an authorization request.
    #[allow(clippy::too_many_lines)]
    pub async fn authorize(
        &self,
        input: &AuthorizeInput,
        session: &SessionContext,
    ) -> Result<AuthorizeOutcome, ServerError> {
        if input.response_type != "code" {
            return Err(ServerError::UnsupportedResponseType);
        }
        if input.code_challenge_method != "S256"
            || !(43..=128).contains(&input.code_challenge.len())
        {
            return Err(ServerError::CodeChallenge);
        }
        if input.nonce.is_empty() || input.state.is_empty() {
            return Err(ServerError::InvalidRequest("state and nonce are required"));
        }
        if input
            .prompt
            .as_deref()
            .is_some_and(|prompt| !matches!(prompt, "consent" | "none" | "login"))
        {
            return Err(ServerError::InvalidRequest("unsupported prompt"));
        }
        let client = self
            .applications
            .client(&input.client_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        if !client
            .redirect_uris
            .iter()
            .any(|uri| uri == &input.redirect_uri)
        {
            return Err(ServerError::RedirectUri);
        }
        let scopes = parse_scopes(&input.scope);
        if !scopes.iter().any(|scope| scope == "openid") {
            return Err(ServerError::InvalidScope);
        }
        if scopes
            .iter()
            .any(|scope| !client.allowed_scopes.contains(scope))
        {
            return Err(ServerError::InvalidScope);
        }
        if input.prompt.as_deref() == Some("login") {
            return Ok(AuthorizeOutcome::LoginRequired);
        }
        if let Some(max_age) = input.max_age {
            let now = i64::try_from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            )
            .unwrap_or(i64::MAX);
            if now.saturating_sub(session.auth_time) > max_age.max(0) {
                return Ok(AuthorizeOutcome::LoginRequired);
            }
        }
        let organization = match self
            .resolve_organization(
                session.identity_id,
                session.organization_id,
                input.organization.as_deref(),
            )
            .await?
        {
            OrganizationResolution::One { id, slug, name } => (id, slug, name),
            OrganizationResolution::Many(choices) => {
                return Ok(AuthorizeOutcome::OrganizationRequired(choices));
            }
        };
        let (organization_id, organization_slug, organization_name) = organization;
        let application = self
            .applications
            .application_by_id(client.application_id)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        if application.organization_id != organization_id
            || !self
                .applications
                .access_allowed(application.id, session.identity_id, organization_id)
                .await
                .map_err(|_| ServerError::AccessDenied)?
        {
            return Err(ServerError::AccessDenied);
        }
        let permissions = self
            .applications
            .permissions_for(application.id, session.identity_id, organization_id)
            .await
            .map_err(|_| ServerError::AccessDenied)?;
        for scope in scopes.iter().filter(|scope| !is_standard(scope)) {
            if !permissions.contains(scope) {
                return Err(ServerError::AccessDenied);
            }
        }

        let request_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO authorization_requests
                (id, client_id, redirect_uri, scope, state, nonce, code_challenge,
                 code_challenge_method, prompt, neoid_organization, organization_id,
                 identity_id, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'S256', $8, $9, $10, $11,
                     now() + make_interval(mins => $12::int))",
        )
        .bind(request_id)
        .bind(client.id)
        .bind(&input.redirect_uri)
        .bind(scopes.join(" "))
        .bind(&input.state)
        .bind(&input.nonce)
        .bind(&input.code_challenge)
        .bind(&input.prompt)
        .bind(&organization_slug)
        .bind(organization_id)
        .bind(session.identity_id)
        .bind(REQUEST_TTL_MINUTES)
        .execute(&self.pool)
        .await?;

        let consent_required = input.prompt.as_deref() == Some("consent")
            || !self
                .applications
                .has_consent(session.identity_id, client.id, organization_id, &scopes)
                .await
                .map_err(|_| ServerError::AccessDenied)?;
        if consent_required {
            if input.prompt.as_deref() == Some("none") {
                return Err(ServerError::ConsentRequired);
            }
            return Ok(AuthorizeOutcome::Consent {
                request_id,
                client_name: application.name,
                organization_name,
                scopes,
            });
        }
        self.issue_code(
            request_id,
            &client,
            session,
            organization_id,
            &scopes,
            &input.nonce,
            &input.redirect_uri,
            &input.state,
        )
        .await
        .map(AuthorizeOutcome::Redirect)
    }

    /// Builds an error redirect when the client and redirect URI are valid.
    pub async fn error_redirect(
        &self,
        input: &AuthorizeInput,
        error: &ServerError,
    ) -> Option<String> {
        let client = self.applications.client(&input.client_id).await.ok()?;
        if !client
            .redirect_uris
            .iter()
            .any(|uri| uri == &input.redirect_uri)
        {
            return None;
        }
        build_redirect(
            &input.redirect_uri,
            &[("error", error.oauth_code()), ("state", &input.state)],
        )
        .ok()
    }

    /// Consent details for the console.
    pub async fn consent_info(
        &self,
        request_id: Uuid,
        identity_id: Uuid,
    ) -> Result<ConsentInfo, ServerError> {
        let row = sqlx::query(
            "SELECT a.name AS client_name, o.id AS organization_id, o.name AS organization_name, r.scope
               FROM authorization_requests r
               JOIN oauth_clients c ON c.id = r.client_id
               JOIN applications a ON a.id = c.application_id
               JOIN organizations o ON o.id = r.organization_id
              WHERE r.id = $1
                AND r.identity_id = $2
                AND r.completed_at IS NULL
                AND r.expires_at > now()",
        )
        .bind(request_id)
        .bind(identity_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::InvalidGrant)?;
        Ok(ConsentInfo {
            client_name: row.try_get("client_name")?,
            organization_id: row.try_get("organization_id")?,
            organization_name: row.try_get("organization_name")?,
            scopes: parse_scopes(&row.try_get::<String, _>("scope")?),
        })
    }

    /// Approves or denies a consent request.
    pub async fn complete_consent(
        &self,
        request_id: Uuid,
        session: &SessionContext,
        allow: bool,
    ) -> Result<String, ServerError> {
        let row = sqlx::query(
            "UPDATE authorization_requests
                SET completed_at = now()
              WHERE id = $1
                AND identity_id = $2
                AND completed_at IS NULL
                AND expires_at > now()
              RETURNING client_id, redirect_uri, scope, nonce, state, organization_id",
        )
        .bind(request_id)
        .bind(session.identity_id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(ServerError::InvalidGrant)?;
        let client = self
            .applications
            .client_by_id(row.try_get("client_id")?)
            .await
            .map_err(|_| ServerError::InvalidClient)?;
        let organization_id: Uuid = row.try_get("organization_id")?;
        let redirect_uri: String = row.try_get("redirect_uri")?;
        let state: String = row.try_get("state")?;
        let scopes = parse_scopes(&row.try_get::<String, _>("scope")?);
        // The access policy can change while the request is open (10 minutes).
        let allowed = self
            .applications
            .access_allowed(client.application_id, session.identity_id, organization_id)
            .await
            .map_err(|_| ServerError::AccessDenied)?;
        if !allowed
            || scopes
                .iter()
                .any(|scope| !client.allowed_scopes.contains(scope))
        {
            return Err(ServerError::AccessDenied);
        }
        if !allow {
            if let Err(error) = self
                .audit
                .record_denied(
                    Some(session.identity_id),
                    Some(organization_id),
                    "oidc.consent.denied",
                    Some(&request_id.to_string()),
                    None,
                )
                .await
            {
                tracing::error!(%error, "cannot audit denied consent");
            }
            return build_redirect(
                &redirect_uri,
                &[("error", "access_denied"), ("state", &state)],
            );
        }
        self.applications
            .grant_consent(session.identity_id, client.id, organization_id, &scopes)
            .await
            .map_err(|_| ServerError::InvalidGrant)?;
        self.audit
            .record_allowed(
                Some(session.identity_id),
                Some(organization_id),
                "oidc.consent.granted",
                Some(&request_id.to_string()),
                None,
            )
            .await?;
        self.issue_code(
            request_id,
            &client,
            session,
            organization_id,
            &scopes,
            &row.try_get::<String, _>("nonce")?,
            &redirect_uri,
            &state,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn issue_code(
        &self,
        request_id: Uuid,
        client: &neoid_applications::OAuthClient,
        session: &SessionContext,
        organization_id: Uuid,
        scopes: &[String],
        nonce: &str,
        redirect_uri: &str,
        state: &str,
    ) -> Result<String, ServerError> {
        let code = PlainToken::generate()?;
        let hash = identity_token::hash(code.expose());
        sqlx::query(
            "INSERT INTO authorization_codes
                (code_hash, request_id, identity_id, organization_id, client_id,
                 redirect_uri, scope, nonce, code_challenge, code_challenge_method,
                 auth_time, amr, aal, session_id, expires_at)
             SELECT $1, $2, $3, $4, $5, $6, $7, $8, code_challenge, 'S256',
                    to_timestamp($9), $10, $11, $12, now() + make_interval(mins => $13::int)
               FROM authorization_requests WHERE id = $2",
        )
        .bind(hash.as_slice())
        .bind(request_id)
        .bind(session.identity_id)
        .bind(organization_id)
        .bind(client.id)
        .bind(redirect_uri)
        .bind(scopes.join(" "))
        .bind(nonce)
        .bind(session.auth_time)
        .bind(&session.amr)
        .bind(session.aal)
        .bind(session.session_id)
        .bind(CODE_TTL_MINUTES)
        .execute(&self.pool)
        .await?;
        self.audit
            .record_allowed(
                Some(session.identity_id),
                Some(organization_id),
                "oidc.code.issued",
                Some(&request_id.to_string()),
                None,
            )
            .await?;
        build_redirect(redirect_uri, &[("code", code.expose()), ("state", state)])
    }
}
