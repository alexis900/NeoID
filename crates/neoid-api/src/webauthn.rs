//! Passkey enrollment and WebAuthn second-factor endpoints.

use std::net::SocketAddr;

use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::{auth_error, client_ip, session_cookie, session_token};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::tenant::CurrentSession;

/// One registered passkey.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PasskeyResponse {
    /// Credential row identifier.
    pub id: Uuid,
    /// User-provided label.
    pub name: String,
    /// Registration time formatted for display.
    pub created_at: String,
    /// Last successful authentication, if any.
    pub last_used_at: Option<String>,
}

impl From<neoid_identity::PasskeySummary> for PasskeyResponse {
    fn from(passkey: neoid_identity::PasskeySummary) -> Self {
        Self {
            id: passkey.id,
            name: passkey.name,
            created_at: passkey.created_at,
            last_used_at: passkey.last_used_at,
        }
    }
}

/// Registration start payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StartRegistrationRequest {
    /// Current account password, required to prove the session owner.
    pub password: String,
}

/// Registration start response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RegistrationStartResponse {
    /// Identifier required to finish the ceremony.
    pub challenge_id: Uuid,
    /// WebAuthn `PublicKeyCredentialCreationOptions` JSON.
    pub public_key: serde_json::Value,
}

/// Registration finish payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct FinishRegistrationRequest {
    /// Identifier returned by the start endpoint.
    pub challenge_id: Uuid,
    /// Label shown in the account screen.
    pub name: String,
    /// `RegisterPublicKeyCredential` produced by the browser.
    #[schema(value_type = Object)]
    pub credential: serde_json::Value,
}

/// Login authentication start payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StartAuthenticationRequest {
    /// Login challenge returned by `/v1/auth/login`.
    pub challenge: String,
}

/// Login authentication start response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuthenticationStartResponse {
    /// Identifier required to finish the ceremony.
    pub challenge_id: Uuid,
    /// WebAuthn `PublicKeyCredentialRequestOptions` JSON.
    pub public_key: serde_json::Value,
}

/// Login authentication finish payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct FinishAuthenticationRequest {
    /// Identifier returned by the start endpoint.
    pub challenge_id: Uuid,
    /// `PublicKeyCredential` assertion produced by the browser.
    #[schema(value_type = Object)]
    pub credential: serde_json::Value,
}

/// Step-up finish payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct FinishStepUpRequest {
    /// Identifier returned by the step-up start endpoint.
    pub challenge_id: Uuid,
    /// `PublicKeyCredential` assertion produced by the browser.
    #[schema(value_type = Object)]
    pub credential: serde_json::Value,
}

/// Rename payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RenamePasskeyRequest {
    /// New label.
    pub name: String,
    /// Current account password.
    pub password: String,
}

/// Delete payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct DeletePasskeyRequest {
    /// Current account password.
    pub password: String,
}

fn request_id(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(crate::request_id::REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
}

fn registration_start_error(error: neoid_authn::WebauthnError) -> ApiError {
    if matches!(error, neoid_authn::WebauthnError::Disabled) {
        ApiError::Conflict("webauthn is not configured".to_owned())
    } else {
        auth_error(error.into())
    }
}

/// Starts passkey enrollment for the current identity.
#[utoipa::path(post, path = "/v1/auth/webauthn/register/start", tag = "auth",
    request_body = StartRegistrationRequest,
    responses((status = 200, body = RegistrationStartResponse), (status = 401), (status = 403), (status = 409)))]
pub async fn register_start(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session: CurrentSession,
    Json(request): Json<StartRegistrationRequest>,
) -> ApiResult<Json<RegistrationStartResponse>> {
    if request.password.is_empty() {
        return Err(ApiError::Validation("password is required".to_owned()));
    }
    if !state.auth().webauthn_enabled() {
        return Err(ApiError::Conflict("webauthn is not configured".to_owned()));
    }
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    state
        .auth()
        .verify_password(session.identity_id, &request.password, Some(&ip))
        .await
        .map_err(auth_error)?;
    // TOTP remains the step-up method; a passkey-only account is reauthenticated
    // by the password above.
    state
        .auth()
        .require_step_up(&session)
        .await
        .map_err(auth_error)?;
    let account = state
        .identities()
        .primary_email(session.identity_id)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    let start = state
        .auth()
        .start_webauthn_registration(session.identity_id, &account)
        .await
        .map_err(|error| match error {
            neoid_authn::AuthnError::Webauthn(error) => registration_start_error(error),
            other => auth_error(other),
        })?;
    Ok(Json(RegistrationStartResponse {
        challenge_id: start.challenge_id,
        public_key: serde_json::to_value(start.options.public_key)
            .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?,
    }))
}

/// Completes passkey enrollment and rotates the session token.
#[utoipa::path(post, path = "/v1/auth/webauthn/register/finish", tag = "auth",
    request_body = FinishRegistrationRequest,
    responses((status = 201, body = PasskeyResponse), (status = 401), (status = 403), (status = 409), (status = 422)))]
pub async fn register_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    session: CurrentSession,
    Json(request): Json<FinishRegistrationRequest>,
) -> ApiResult<Response> {
    let current = session_token(&headers, state.cookie_secure()).ok_or(ApiError::Unauthorized)?;
    let credential = neoid_authn::parse_registration_credential(request.credential)
        .map_err(|_| ApiError::Validation("invalid webauthn credential".to_owned()))?;
    let request_id = request_id(&headers);
    let (passkey, next) = state
        .auth()
        .finish_webauthn_registration(
            session.identity_id,
            request.challenge_id,
            &credential,
            &request.name,
            &current,
            request_id,
        )
        .await
        .map_err(auth_error)?;
    let mut response = (StatusCode::CREATED, Json(PasskeyResponse::from(passkey))).into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&state, next.expose()));
    Ok(response)
}

/// Lists the passkeys of the current identity.
#[utoipa::path(get, path = "/v1/auth/webauthn/passkeys", tag = "auth",
    responses((status = 200, body = Vec<PasskeyResponse>), (status = 401)))]
pub async fn list_passkeys(
    State(state): State<AppState>,
    session: CurrentSession,
) -> ApiResult<Json<Vec<PasskeyResponse>>> {
    let passkeys = state
        .auth()
        .list_passkeys(session.identity_id)
        .await
        .map_err(auth_error)?;
    Ok(Json(
        passkeys.into_iter().map(PasskeyResponse::from).collect(),
    ))
}

/// Renames a passkey after verifying the password and step-up.
#[utoipa::path(put, path = "/v1/auth/webauthn/passkeys/{passkey_id}", tag = "auth",
    request_body = RenamePasskeyRequest,
    responses((status = 200, body = PasskeyResponse), (status = 401), (status = 403), (status = 404), (status = 422)))]
pub async fn rename_passkey(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session: CurrentSession,
    Path(passkey_id): Path<Uuid>,
    Json(request): Json<RenamePasskeyRequest>,
) -> ApiResult<Json<PasskeyResponse>> {
    if request.password.is_empty() {
        return Err(ApiError::Validation("password is required".to_owned()));
    }
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    let updated = state
        .auth()
        .rename_passkey(
            &session,
            passkey_id,
            &request.name,
            &request.password,
            Some(&ip),
            request_id(&headers),
        )
        .await
        .map_err(auth_error)?;
    Ok(Json(PasskeyResponse::from(updated)))
}

/// Deletes a passkey after verifying the password and step-up.
#[utoipa::path(delete, path = "/v1/auth/webauthn/passkeys/{passkey_id}", tag = "auth",
    request_body = DeletePasskeyRequest,
    responses((status = 204), (status = 401), (status = 403), (status = 404)))]
pub async fn delete_passkey(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session: CurrentSession,
    Path(passkey_id): Path<Uuid>,
    Json(request): Json<DeletePasskeyRequest>,
) -> ApiResult<StatusCode> {
    if request.password.is_empty() {
        return Err(ApiError::Validation("password is required".to_owned()));
    }
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    state
        .auth()
        .delete_passkey(
            &session,
            passkey_id,
            &request.password,
            Some(&ip),
            request_id(&headers),
        )
        .await
        .map_err(auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Starts a passkey assertion for a password login challenge.
#[utoipa::path(post, path = "/v1/auth/webauthn/authenticate/start", tag = "auth",
    request_body = StartAuthenticationRequest,
    responses((status = 200, body = AuthenticationStartResponse), (status = 401), (status = 409), (status = 429)))]
pub async fn authenticate_start(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<StartAuthenticationRequest>,
) -> ApiResult<Json<AuthenticationStartResponse>> {
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    let start = state
        .auth()
        .start_webauthn_login(&request.challenge, Some(&ip))
        .await
        .map_err(auth_error)?;
    Ok(Json(AuthenticationStartResponse {
        challenge_id: start.challenge_id,
        public_key: serde_json::to_value(start.options.public_key)
            .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?,
    }))
}

/// Starts a passkey step-up for the current session.
#[utoipa::path(post, path = "/v1/auth/webauthn/step-up/start", tag = "auth",
    responses((status = 200, body = AuthenticationStartResponse), (status = 401), (status = 409), (status = 429)))]
pub async fn step_up_start(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    session: CurrentSession,
) -> ApiResult<Json<AuthenticationStartResponse>> {
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    let start = state
        .auth()
        .start_webauthn_step_up(&session, Some(&ip))
        .await
        .map_err(auth_error)?;
    Ok(Json(AuthenticationStartResponse {
        challenge_id: start.challenge_id,
        public_key: serde_json::to_value(start.options.public_key)
            .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?,
    }))
}

/// Completes a passkey step-up and rotates the session cookie.
#[utoipa::path(post, path = "/v1/auth/webauthn/step-up/finish", tag = "auth",
    request_body = FinishStepUpRequest,
    responses((status = 204), (status = 401), (status = 409), (status = 429)))]
pub async fn step_up_finish(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    _session: CurrentSession,
    Json(request): Json<FinishStepUpRequest>,
) -> ApiResult<Response> {
    let token = session_token(&headers, state.cookie_secure()).ok_or(ApiError::Unauthorized)?;
    let credential = neoid_authn::parse_authentication_credential(request.credential)
        .map_err(|_| ApiError::Validation("invalid webauthn credential".to_owned()))?;
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    let rotated = state
        .auth()
        .verify_webauthn_step_up(&token, request.challenge_id, &credential, Some(&ip))
        .await
        .map_err(auth_error)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&state, rotated.expose()));
    Ok(response)
}

/// Completes a login challenge with a passkey assertion.
#[utoipa::path(post, path = "/v1/auth/webauthn/authenticate/finish", tag = "auth",
    request_body = FinishAuthenticationRequest,
    responses((status = 204), (status = 401), (status = 409), (status = 429)))]
pub async fn authenticate_finish(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<FinishAuthenticationRequest>,
) -> ApiResult<Response> {
    let credential = neoid_authn::parse_authentication_credential(request.credential)
        .map_err(|_| ApiError::Validation("invalid webauthn credential".to_owned()))?;
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    let token = state
        .auth()
        .verify_webauthn(request.challenge_id, &credential, Some(&ip))
        .await
        .map_err(auth_error)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&state, token.expose()));
    Ok(response)
}
