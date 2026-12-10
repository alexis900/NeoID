//! Administrator email configuration.

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use neoid_core::config::{EmailAuth, EmailMode};
use neoid_email::EmailSettings;
use serde::{Deserialize, Serialize};

use crate::admin::{require_admin, require_admin_step_up};
use crate::error::{ApiError, ApiResult};
use crate::request_id::REQUEST_ID_HEADER;
use crate::state::AppState;
use crate::tenant::{CurrentIdentity, CurrentSession};

/// Email settings returned to administrators.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmailSettingsResponse {
    /// `smtp`, `file` or `discard`.
    pub mode: String,
    /// `password` or `oauth2`.
    pub auth: String,
    /// SMTP host.
    pub host: String,
    /// SMTP port.
    pub port: u16,
    /// SMTP username.
    pub username: String,
    /// Envelope sender.
    pub from: String,
    /// Visible sender name.
    pub from_name: String,
    /// Whether TLS is required.
    pub tls: bool,
    /// Whether a password is stored.
    pub password_configured: bool,
    /// Whether an OAuth2 refresh token is stored.
    pub oauth2_configured: bool,
}

/// Email settings update.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct EmailSettingsRequest {
    /// `smtp`, `file` or `discard`.
    pub mode: String,
    /// `password` or `oauth2`; omitted keeps the current method.
    #[serde(default)]
    pub auth: Option<String>,
    /// SMTP host.
    #[serde(default)]
    pub host: String,
    /// SMTP port.
    #[serde(default = "default_port")]
    pub port: u16,
    /// SMTP username.
    #[serde(default)]
    pub username: String,
    /// New password; empty keeps the current one.
    #[serde(default)]
    pub password: String,
    /// Envelope sender.
    #[serde(default)]
    pub from: String,
    /// Visible sender name; empty keeps the address only.
    #[serde(default)]
    pub from_name: String,
    /// Whether TLS is required.
    #[serde(default = "default_tls")]
    pub tls: bool,
}

const fn default_port() -> u16 {
    587
}

const fn default_tls() -> bool {
    true
}

/// Reads the editable email configuration.
#[utoipa::path(get, path = "/v1/admin/email", tag = "admin", responses((status = 200, body = EmailSettingsResponse), (status = 401), (status = 403)))]
pub async fn read_email(
    identity: CurrentIdentity,
    State(state): State<AppState>,
) -> ApiResult<Json<EmailSettingsResponse>> {
    require_admin(&state, identity).await?;
    let settings = state
        .email_settings()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("email service unavailable")))?;
    let settings = settings
        .get()
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    Ok(Json(match settings {
        Some(settings) => response(settings),
        None => EmailSettingsResponse {
            mode: "discard".to_owned(),
            auth: "password".to_owned(),
            host: String::new(),
            port: 587,
            username: String::new(),
            from: String::new(),
            from_name: String::new(),
            tls: true,
            password_configured: false,
            oauth2_configured: false,
        },
    }))
}

/// Saves the email configuration.
#[utoipa::path(put, path = "/v1/admin/email", tag = "admin", request_body = EmailSettingsRequest,
    responses((status = 204), (status = 401), (status = 403), (status = 422)))]
pub async fn update_email(
    session: CurrentSession,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<EmailSettingsRequest>,
) -> ApiResult<StatusCode> {
    require_admin_step_up(&state, &session).await?;
    let mode = match request.mode.as_str() {
        "smtp" => EmailMode::Smtp,
        "file" => EmailMode::File,
        "discard" => EmailMode::Discard,
        _ => return Err(ApiError::Validation("invalid email mode".to_owned())),
    };
    require_secure_transport(state.production(), mode, request.tls)?;
    let service = state
        .email_settings()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("email service unavailable")))?;
    let existing = service
        .get()
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    let auth = match request.auth.as_deref() {
        Some("password") => EmailAuth::Password,
        Some("oauth2") => EmailAuth::OAuth2,
        Some(_) => return Err(ApiError::Validation("invalid email auth".to_owned())),
        None => existing
            .as_ref()
            .map_or(EmailAuth::Password, |settings| settings.auth),
    };
    let password_configured = !request.password.is_empty()
        || existing
            .as_ref()
            .is_some_and(|settings| settings.password_configured);
    let oauth2_configured = existing
        .as_ref()
        .is_some_and(|settings| settings.oauth2_configured);
    let settings = EmailSettings {
        mode,
        auth,
        host: request.host.trim().to_owned(),
        port: request.port,
        username: request.username.trim().to_owned(),
        from: request.from.trim().to_owned(),
        from_name: neoid_email::sanitize_from_name(&request.from_name),
        tls: request.tls,
        password_configured,
        oauth2_configured,
    };
    neoid_email::validate(&settings).map_err(ApiError::Validation)?;
    service
        .update(
            &settings,
            Some(&request.password),
            None,
            session.identity_id,
        )
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    let audit = neoid_audit::AuditService::new(state.pool().clone());
    let request_id = headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    if let Err(error) = audit
        .record_allowed(
            Some(session.identity_id),
            None,
            "admin.email.update",
            Some("email_settings"),
            request_id,
        )
        .await
    {
        tracing::error!(%error, "cannot record email settings update");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Sends a test message to the administrator.
#[utoipa::path(post, path = "/v1/admin/email/test", tag = "admin", responses((status = 204), (status = 401), (status = 403), (status = 500)))]
pub async fn test_email(
    session: CurrentSession,
    State(state): State<AppState>,
) -> ApiResult<StatusCode> {
    require_admin_step_up(&state, &session).await?;
    let to = state
        .identities()
        .primary_email(session.identity_id)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    let mailer = std::sync::Arc::clone(state.mailer());
    tokio::task::spawn_blocking(move || mailer.send_test(&to))
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    Ok(StatusCode::NO_CONTENT)
}

fn require_secure_transport(production: bool, mode: EmailMode, tls: bool) -> Result<(), ApiError> {
    if production && mode == EmailMode::Smtp && !tls {
        Err(ApiError::Validation(
            "TLS is required for SMTP in production".to_owned(),
        ))
    } else {
        Ok(())
    }
}

fn response(settings: EmailSettings) -> EmailSettingsResponse {
    EmailSettingsResponse {
        mode: match settings.mode {
            EmailMode::Smtp => "smtp",
            EmailMode::File => "file",
            EmailMode::Discard => "discard",
        }
        .to_owned(),
        auth: match settings.auth {
            EmailAuth::Password => "password",
            EmailAuth::OAuth2 => "oauth2",
        }
        .to_owned(),
        host: settings.host,
        port: settings.port,
        username: settings.username,
        from: settings.from,
        from_name: settings.from_name,
        tls: settings.tls,
        password_configured: settings.password_configured,
        oauth2_configured: settings.oauth2_configured,
    }
}

/// Disconnects the OAuth2 account and returns to password authentication.
#[utoipa::path(delete, path = "/v1/admin/email/oauth2", tag = "admin", responses((status = 204), (status = 401), (status = 403)))]
pub async fn disconnect_oauth(
    session: CurrentSession,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    require_admin_step_up(&state, &session).await?;
    let service = state
        .email_settings()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("email service unavailable")))?;
    service
        .disconnect_oauth2()
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    let audit = neoid_audit::AuditService::new(state.pool().clone());
    let request_id = headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    if let Err(error) = audit
        .record_allowed(
            Some(session.identity_id),
            None,
            "admin.email.oauth2.disconnect",
            Some("email_settings"),
            request_id,
        )
        .await
    {
        tracing::error!(%error, "cannot record email oauth2 disconnection");
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::require_secure_transport;
    use neoid_core::config::EmailMode;

    #[test]
    fn production_requires_smtp_tls() {
        assert!(require_secure_transport(true, EmailMode::Smtp, false).is_err());
        assert!(require_secure_transport(true, EmailMode::Smtp, true).is_ok());
        assert!(require_secure_transport(false, EmailMode::Smtp, false).is_ok());
        assert!(require_secure_transport(true, EmailMode::Discard, false).is_ok());
    }
}
