//! Login, logout, password reset and organization switching.

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use neoid_authn::{AuthnError, SessionContext};
use neoid_identity::EmailAddress;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::tenant::CurrentIdentity;

const SECURE_COOKIE: &str = "__Host-neoid_session";
const DEV_COOKIE: &str = "neoid_session";
const SESSION_MAX_AGE: u64 = 12 * 60 * 60;

fn cookie_name(secure: bool) -> &'static str {
    if secure { SECURE_COOKIE } else { DEV_COOKIE }
}

/// Reads the session token from the cookie header.
pub fn session_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let (name, value) = part.trim().split_once('=')?;
        if name == SECURE_COOKIE || name == DEV_COOKIE {
            return Some(value.to_owned());
        }
    }
    None
}

fn session_cookie(state: &AppState, token: &str) -> HeaderValue {
    let secure = state.cookie_secure();
    let mut cookie = format!(
        "{}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_MAX_AGE}",
        cookie_name(secure)
    );
    if secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).expect("valid cookie header")
}

fn clear_cookie(state: &AppState) -> HeaderValue {
    let secure = state.cookie_secure();
    let mut cookie = format!(
        "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
        cookie_name(secure)
    );
    if secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).expect("valid cookie header")
}

/// Login payload.
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    /// Email address.
    pub email: String,
    /// Password.
    pub password: String,
}

/// Session response.
#[derive(Debug, Serialize)]
pub struct SessionResponse {
    /// Authenticated identity.
    pub identity_id: Uuid,
    /// Active organization, if any.
    pub organization_id: Option<Uuid>,
}

/// Authenticates and sets the session cookie.
pub async fn login(
    State(state): State<AppState>,
    Json(request): Json<LoginRequest>,
) -> ApiResult<Response> {
    let email = EmailAddress::parse(&request.email).map_err(|_| ApiError::Unauthorized)?;
    let login = state
        .auth()
        .login(&email, &request.password, None)
        .await
        .map_err(auth_error)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        session_cookie(&state, login.token.expose()),
    );
    Ok(response)
}

/// Revokes the current session.
pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(token) = session_token(&headers) {
        state.auth().logout(&token).await.map_err(auth_error)?;
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, clear_cookie(&state));
    Ok(response)
}

/// Returns the current session.
pub async fn current(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<SessionResponse>> {
    let token = session_token(&headers).ok_or(ApiError::Unauthorized)?;
    let session: SessionContext = state.auth().session(&token).await.map_err(auth_error)?;
    Ok(Json(SessionResponse {
        identity_id: session.identity_id,
        organization_id: session.organization_id,
    }))
}

/// Password-reset request payload.
#[derive(Debug, Deserialize)]
pub struct ResetRequest {
    /// Account email.
    pub email: String,
}

/// Requests a password reset. Always succeeds.
pub async fn request_reset(
    State(state): State<AppState>,
    Json(request): Json<ResetRequest>,
) -> ApiResult<StatusCode> {
    if let Ok(email) = EmailAddress::parse(&request.email) {
        state
            .auth()
            .request_password_reset(&email)
            .await
            .map_err(auth_error)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Password-reset confirmation payload.
#[derive(Debug, Deserialize)]
pub struct ResetConfirm {
    /// Reset token.
    pub token: String,
    /// New password.
    pub password: String,
}

/// Confirms a password reset.
pub async fn confirm_reset(
    State(state): State<AppState>,
    Json(request): Json<ResetConfirm>,
) -> ApiResult<StatusCode> {
    state
        .auth()
        .confirm_password_reset(&request.token, &request.password)
        .await
        .map_err(auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Organization switch payload.
#[derive(Debug, Deserialize)]
pub struct SwitchRequest {
    /// Target organization.
    pub organization_id: Uuid,
}

/// Switches the active organization and rotates the session token.
pub async fn switch_organization(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SwitchRequest>,
) -> ApiResult<Response> {
    let token = session_token(&headers).ok_or(ApiError::Unauthorized)?;
    let request_id = headers
        .get(crate::request_id::REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    let rotated = state
        .auth()
        .switch_organization(&token, request.organization_id, request_id)
        .await
        .map_err(auth_error)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, session_cookie(&state, rotated.expose()));
    Ok(response)
}

/// Lists organizations of the current identity.
pub async fn list_organizations(
    State(state): State<AppState>,
    identity: CurrentIdentity,
) -> ApiResult<Json<Vec<OrganizationResponse>>> {
    let organizations = state
        .organizations()
        .active_for_identity(identity.0)
        .await
        .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;
    Ok(Json(
        organizations
            .into_iter()
            .map(|organization| OrganizationResponse {
                id: organization.id,
                slug: organization.slug,
                name: organization.name,
            })
            .collect(),
    ))
}

/// Organization summary for navigation.
#[derive(Debug, Serialize)]
pub struct OrganizationResponse {
    /// Identifier.
    pub id: Uuid,
    /// Public slug.
    pub slug: String,
    /// Display name.
    pub name: String,
}

/// Revokes every session of the current identity.
pub async fn revoke_all(
    State(state): State<AppState>,
    identity: CurrentIdentity,
) -> ApiResult<StatusCode> {
    state
        .auth()
        .revoke_all(identity.0)
        .await
        .map_err(auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

fn auth_error(error: AuthnError) -> ApiError {
    match error {
        AuthnError::InvalidCredentials | AuthnError::Inactive => ApiError::Unauthorized,
        AuthnError::Locked(retry_after) => ApiError::TooMany(retry_after.as_secs()),
        AuthnError::WeakPassword(reason) => ApiError::Validation(reason.to_owned()),
        AuthnError::Tenant(_) => ApiError::NotFound,
        other => ApiError::Internal(anyhow::Error::new(other)),
    }
}
