//! Administrator email configuration.

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use neoid_core::config::EmailMode;
use neoid_email::EmailSettings;
use serde::{Deserialize, Serialize};

use crate::admin::require_admin;
use crate::error::{ApiError, ApiResult};
use crate::request_id::REQUEST_ID_HEADER;
use crate::state::AppState;
use crate::tenant::CurrentIdentity;

/// Email settings returned to administrators.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EmailSettingsResponse {
    /// `smtp`, `file` or `discard`.
    pub mode: String,
    /// SMTP host.
    pub host: String,
    /// SMTP port.
    pub port: u16,
    /// SMTP username.
    pub username: String,
    /// Envelope sender.
    pub from: String,
    /// Whether TLS is required.
    pub tls: bool,
    /// Whether a password is stored.
    pub password_configured: bool,
}

/// Email settings update.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct EmailSettingsRequest {
    /// `smtp`, `file` or `discard`.
    pub mode: String,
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
            host: String::new(),
            port: 587,
            username: String::new(),
            from: String::new(),
            tls: true,
            password_configured: false,
        },
    }))
}

/// Saves the email configuration.
#[utoipa::path(put, path = "/v1/admin/email", tag = "admin", request_body = EmailSettingsRequest,
    responses((status = 204), (status = 401), (status = 403), (status = 422)))]
pub async fn update_email(
    identity: CurrentIdentity,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<EmailSettingsRequest>,
) -> ApiResult<StatusCode> {
    require_admin(&state, identity).await?;
    let mode = match request.mode.as_str() {
        "smtp" => EmailMode::Smtp,
        "file" => EmailMode::File,
        "discard" => EmailMode::Discard,
        _ => return Err(ApiError::Validation("invalid email mode".to_owned())),
    };
    let settings = EmailSettings {
        mode,
        host: request.host.trim().to_owned(),
        port: request.port,
        username: request.username.trim().to_owned(),
        from: request.from.trim().to_owned(),
        tls: request.tls,
        password_configured: !request.password.is_empty(),
    };
    neoid_email::validate(&settings).map_err(ApiError::Validation)?;
    let service = state
        .email_settings()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("email service unavailable")))?;
    service
        .update(&settings, Some(&request.password), identity.0)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    let audit = neoid_audit::AuditService::new(state.pool().clone());
    let request_id = headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    if let Err(error) = audit
        .record_allowed(
            Some(identity.0),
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
    identity: CurrentIdentity,
    State(state): State<AppState>,
) -> ApiResult<StatusCode> {
    require_admin(&state, identity).await?;
    let to = state
        .identities()
        .primary_email(identity.0)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    state
        .mailer()
        .send_test(&to)
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    Ok(StatusCode::NO_CONTENT)
}

fn response(settings: EmailSettings) -> EmailSettingsResponse {
    EmailSettingsResponse {
        mode: match settings.mode {
            EmailMode::Smtp => "smtp",
            EmailMode::File => "file",
            EmailMode::Discard => "discard",
        }
        .to_owned(),
        host: settings.host,
        port: settings.port,
        username: settings.username,
        from: settings.from,
        tls: settings.tls,
        password_configured: settings.password_configured,
    }
}
