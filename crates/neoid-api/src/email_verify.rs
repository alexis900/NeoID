//! Email verification endpoints.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use neoid_authn::{DbThrottle, ThrottleConfig};
use neoid_identity::{EmailAddress, IdentityError};
use serde::Deserialize;

use crate::error::{ApiError, ApiResult};
use crate::request_id::REQUEST_ID_HEADER;
use crate::state::AppState;

/// Verification token from the email link.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct VerifyEmailRequest {
    /// Single-use token included in the message.
    pub token: String,
}

/// Request for a new verification message.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ResendVerificationRequest {
    /// Address whose verification is missing.
    pub email: String,
}

/// Consumes a verification token and activates the identity.
#[utoipa::path(post, path = "/v1/auth/email/verify", tag = "auth",
    request_body = VerifyEmailRequest,
    responses((status = 204), (status = 422)))]
pub async fn verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<VerifyEmailRequest>,
) -> ApiResult<StatusCode> {
    let token = request.token.trim();
    if token.is_empty() {
        return Err(ApiError::Validation("token is required".to_owned()));
    }
    let identity_id =
        state
            .identities()
            .verify_email(token)
            .await
            .map_err(|error| match error {
                IdentityError::InvalidToken => {
                    ApiError::Validation("invalid or expired token".to_owned())
                }
                other => ApiError::Internal(anyhow::Error::new(other)),
            })?;
    let audit = neoid_audit::AuditService::new(state.pool().clone());
    let request_id = headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    if let Err(error) = audit
        .record_allowed(
            Some(identity_id),
            None,
            "identity.email.verified",
            Some("identity_emails"),
            request_id,
        )
        .await
    {
        tracing::error!(%error, "cannot record email verification");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Sends a new verification message for an unverified address.
///
/// The response is always `202` so the endpoint cannot be used to discover
/// which addresses exist.
#[utoipa::path(post, path = "/v1/auth/email/verification", tag = "auth",
    request_body = ResendVerificationRequest,
    responses((status = 202), (status = 422)))]
pub async fn resend(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<ResendVerificationRequest>,
) -> ApiResult<StatusCode> {
    let email = EmailAddress::parse(request.email.trim())
        .map_err(|_| ApiError::Validation("invalid email".to_owned()))?;
    let ip = crate::auth::client_ip(peer.ip(), &headers, state.trusted_proxies());
    let throttle = DbThrottle::new(
        state.pool().clone(),
        ThrottleConfig::default(),
        "email-resend",
    );
    let mut transaction = state
        .pool()
        .begin()
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    throttle
        .lock_account_in(&mut transaction, email.normalized())
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    throttle
        .lock_ip_in(&mut transaction, &ip)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    let limited = throttle
        .check_in(&mut transaction, email.normalized(), &ip)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?
        .is_some();
    if limited {
        transaction
            .rollback()
            .await
            .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
        return Ok(StatusCode::ACCEPTED);
    }
    throttle
        .record_failure_in(&mut transaction, email.normalized(), &ip)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    transaction
        .commit()
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    state
        .identities()
        .resend_verification(&email)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    Ok(StatusCode::ACCEPTED)
}
