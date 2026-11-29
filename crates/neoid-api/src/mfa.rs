//! TOTP enrollment, login second step and step-up endpoints.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{auth_error, client_ip, session_cookie, session_token};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::tenant::{CurrentIdentity, CurrentSession};

/// Second-factor state.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MfaStatusResponse {
    /// Whether a confirmed factor exists.
    pub enabled: bool,
    /// Active factor, if any.
    pub factor_id: Option<Uuid>,
    /// Confirmation time formatted for display.
    pub confirmed_at: Option<String>,
    /// Recovery codes that have not been used.
    pub recovery_remaining: i64,
}

/// Pending enrollment data.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct EnrollmentResponse {
    /// Factor identifier required to confirm.
    pub factor_id: Uuid,
    /// Base32 secret for manual entry.
    pub secret: String,
    /// `otpauth://` URI.
    pub otpauth_uri: String,
    /// QR as an SVG `data:` URI.
    pub qr_data_uri: String,
}

/// Enrollment start payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct EnrollMfaRequest {
    /// Current account password, required to prove the session owner.
    pub password: String,
}

/// Enrollment confirmation payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ConfirmEnrollmentRequest {
    /// Identifier returned by the enrollment endpoint.
    pub factor_id: Uuid,
    /// Current TOTP code.
    pub code: String,
    /// Current account password, required to prove the session owner.
    pub password: String,
}

/// One-time recovery codes.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RecoveryCodesResponse {
    /// Plaintext codes; they are never returned again.
    pub recovery_codes: Vec<String>,
}

/// Login second-step payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct VerifyMfaRequest {
    /// Challenge returned by `/v1/auth/login`.
    pub challenge: String,
    /// TOTP code or recovery code.
    pub code: String,
}

/// Step-up payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StepUpRequest {
    /// TOTP code or recovery code.
    pub code: String,
}

/// MFA disable payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DisableMfaRequest {
    /// Current account password.
    pub password: String,
}

fn non_empty(value: &str) -> ApiResult<&str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err(ApiError::Validation("code is required".to_owned()))
    } else {
        Ok(trimmed)
    }
}

/// Returns the second-factor state of the current identity.
#[utoipa::path(get, path = "/v1/auth/mfa", tag = "auth",
    responses((status = 200, body = MfaStatusResponse), (status = 401)))]
pub async fn status(
    State(state): State<AppState>,
    identity: CurrentIdentity,
) -> ApiResult<Json<MfaStatusResponse>> {
    let status = state
        .auth()
        .mfa_status(identity.0)
        .await
        .map_err(auth_error)?;
    Ok(Json(MfaStatusResponse {
        enabled: status.enabled,
        factor_id: status.factor_id,
        confirmed_at: status.confirmed_at,
        recovery_remaining: status.recovery_remaining,
    }))
}

/// Starts TOTP enrollment and returns the secret, URI and QR.
#[utoipa::path(post, path = "/v1/auth/mfa/enroll", tag = "auth",
    request_body = EnrollMfaRequest,
    responses((status = 200, body = EnrollmentResponse), (status = 401), (status = 409)))]
pub async fn enroll(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session: CurrentSession,
    Json(request): Json<EnrollMfaRequest>,
) -> ApiResult<Json<EnrollmentResponse>> {
    let password = request.password.as_str();
    if password.is_empty() {
        return Err(ApiError::Validation("password is required".to_owned()));
    }
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    state
        .auth()
        .verify_password(session.identity_id, password, Some(&ip))
        .await
        .map_err(auth_error)?;
    let account = state
        .identities()
        .primary_email(session.identity_id)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    let enrollment = state
        .auth()
        .start_mfa_enrollment(session.identity_id, &account)
        .await
        .map_err(auth_error)?;
    Ok(Json(EnrollmentResponse {
        factor_id: enrollment.factor_id,
        secret: enrollment.secret,
        otpauth_uri: enrollment.otpauth_uri,
        qr_data_uri: enrollment.qr_data_uri,
    }))
}

/// Confirms enrollment and returns the recovery codes exactly once.
#[utoipa::path(post, path = "/v1/auth/mfa/enroll/confirm", tag = "auth",
    request_body = ConfirmEnrollmentRequest,
    responses((status = 200, body = RecoveryCodesResponse), (status = 401), (status = 422)))]
pub async fn confirm(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session: CurrentSession,
    Json(request): Json<ConfirmEnrollmentRequest>,
) -> ApiResult<Response> {
    let code = non_empty(&request.code)?;
    let password = request.password.as_str();
    if password.is_empty() {
        return Err(ApiError::Validation("password is required".to_owned()));
    }
    let current = session_token(&headers, state.cookie_secure()).ok_or(ApiError::Unauthorized)?;
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    state
        .auth()
        .verify_password(session.identity_id, password, Some(&ip))
        .await
        .map_err(auth_error)?;
    let (codes, next) = state
        .auth()
        .confirm_mfa_enrollment_for_token(session.identity_id, request.factor_id, code, &current)
        .await
        .map_err(auth_error)?;
    let mut response = Json(RecoveryCodesResponse {
        recovery_codes: codes,
    })
    .into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&state, next.expose()));
    Ok(response)
}

/// Completes a login challenge and sets the session cookie.
#[utoipa::path(post, path = "/v1/auth/mfa/verify", tag = "auth",
    request_body = VerifyMfaRequest,
    responses((status = 204), (status = 401), (status = 429)))]
pub async fn verify(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<VerifyMfaRequest>,
) -> ApiResult<Response> {
    let code = non_empty(&request.code)?;
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    let token = state
        .auth()
        .verify_mfa(&request.challenge, code, Some(&ip))
        .await
        .map_err(auth_error)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&state, token.expose()));
    Ok(response)
}

/// Elevates the current session for sensitive operations.
#[utoipa::path(post, path = "/v1/auth/step-up", tag = "auth",
    request_body = StepUpRequest,
    responses((status = 204), (status = 401), (status = 409), (status = 429)))]
pub async fn step_up(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<StepUpRequest>,
) -> ApiResult<Response> {
    let token = session_token(&headers, state.cookie_secure()).ok_or(ApiError::Unauthorized)?;
    let mut session = state.auth().session(&token).await.map_err(auth_error)?;
    let _ = crate::tenant::enforce_admin_mfa(&state, &mut session).await?;
    crate::tenant::ensure_enrollment_complete(&session)?;
    let code = non_empty(&request.code)?;
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    let rotated = state
        .auth()
        .step_up(&token, code, Some(&ip))
        .await
        .map_err(auth_error)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&state, rotated.expose()));
    Ok(response)
}

/// Regenerates the recovery codes after a fresh step-up.
#[utoipa::path(post, path = "/v1/auth/mfa/recovery-codes", tag = "auth",
    responses((status = 200, body = RecoveryCodesResponse), (status = 401), (status = 403)))]
pub async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    session: CurrentSession,
    headers: HeaderMap,
) -> ApiResult<Json<RecoveryCodesResponse>> {
    let request_id = headers
        .get(crate::request_id::REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    let codes = state
        .auth()
        .regenerate_recovery_codes(&session, request_id)
        .await
        .map_err(auth_error)?;
    Ok(Json(RecoveryCodesResponse {
        recovery_codes: codes,
    }))
}

/// Disables MFA after checking the password and a recent step-up.
#[utoipa::path(delete, path = "/v1/auth/mfa", tag = "auth",
    request_body = DisableMfaRequest,
    responses((status = 204), (status = 401), (status = 403), (status = 422)))]
pub async fn disable(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session: CurrentSession,
    Json(request): Json<DisableMfaRequest>,
) -> ApiResult<StatusCode> {
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    state
        .auth()
        .disable_mfa(&session, &request.password, Some(&ip))
        .await
        .map_err(auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}
