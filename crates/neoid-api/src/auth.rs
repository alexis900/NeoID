//! Login, logout, password reset and organization switching.

use std::net::{IpAddr, SocketAddr};

use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use neoid_authn::{AuthnError, Login, MfaError, SessionContext};
use neoid_core::is_trusted_proxy;
use neoid_identity::EmailAddress;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::tenant::{CurrentIdentity, CurrentSession};

const SECURE_COOKIE: &str = "__Host-neoid_session";
const DEV_COOKIE: &str = "neoid_session";
const SECURE_CSRF_COOKIE: &str = "__Host-neoid_csrf";
const DEV_CSRF_COOKIE: &str = "neoid_csrf";
const SESSION_MAX_AGE: u64 = 12 * 60 * 60;
const CSRF_HEADER: &str = "x-csrf-token";

fn cookie_name(secure: bool) -> &'static str {
    if secure { SECURE_COOKIE } else { DEV_COOKIE }
}

fn csrf_cookie_name(secure: bool) -> &'static str {
    if secure {
        SECURE_CSRF_COOKIE
    } else {
        DEV_CSRF_COOKIE
    }
}

fn cookie_value<'a>(headers: &'a HeaderMap, names: &[&str]) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let Some((name, value)) = part.trim().split_once('=') else {
            continue;
        };
        if names.contains(&name) {
            return Some(value);
        }
    }
    None
}

/// Reads the session token from the cookie header.
///
/// Production deployments only accept the `__Host-` cookie. The unprefixed
/// development cookie would let a sibling subdomain set or shadow the session.
pub fn session_token(headers: &HeaderMap, secure: bool) -> Option<String> {
    let names: &[&str] = if secure {
        &[SECURE_COOKIE]
    } else {
        &[SECURE_COOKIE, DEV_COOKIE]
    };
    cookie_value(headers, names).map(str::to_owned)
}

/// Reads the CSRF cookie.
pub(crate) fn csrf_token(headers: &HeaderMap, secure: bool) -> Option<String> {
    let names: &[&str] = if secure {
        &[SECURE_CSRF_COOKIE]
    } else {
        &[SECURE_CSRF_COOKIE, DEV_CSRF_COOKIE]
    };
    cookie_value(headers, names).map(str::to_owned)
}

/// Reads the submitted CSRF header.
pub(crate) fn csrf_header(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
}

/// Compares the cookie and the header in constant time.
pub(crate) fn csrf_matches(cookie: &str, submitted: &str) -> bool {
    cookie.as_bytes().ct_eq(submitted.as_bytes()).into()
}

/// Builds the non-`HttpOnly` CSRF cookie.
pub(crate) fn csrf_cookie(state: &AppState, token: &str) -> HeaderValue {
    let secure = state.cookie_secure();
    let mut cookie = format!(
        "{}={token}; Path=/; SameSite=Lax; Max-Age={SESSION_MAX_AGE}",
        csrf_cookie_name(secure)
    );
    if secure {
        cookie.push_str("; Secure");
    }
    HeaderValue::from_str(&cookie).expect("valid cookie header")
}

pub(crate) fn session_cookie(state: &AppState, token: &str) -> HeaderValue {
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
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct LoginRequest {
    /// Email address.
    pub email: String,
    /// Password.
    pub password: String,
}

/// Session response.
// A wire DTO: these flags are independent facts, not states of one machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SessionResponse {
    /// Authenticated identity.
    pub identity_id: Uuid,
    /// Active organization, if any.
    pub organization_id: Option<Uuid>,
    /// Whether the identity can change instance settings.
    pub is_admin: bool,
    /// Saved theme: light, dark or system.
    pub theme: String,
    /// Preferred language tag.
    pub locale: String,
    /// Preferred IANA time zone.
    pub timezone: String,
    /// Public URL of the profile image, when one is set.
    pub avatar_url: Option<String>,
    /// Whether security notices are sent by email.
    pub notify_security_email: bool,
    /// Whether a TOTP second factor is active.
    pub mfa_enabled: bool,
    /// Whether at least one passkey is registered and WebAuthn is enabled.
    pub passkey_enabled: bool,
    /// Authentication methods used by this session.
    pub amr: Vec<String>,
    /// Authentication assurance level.
    pub aal: i16,
    /// Whether the last step-up is still recent.
    pub step_up_fresh: bool,
    /// Whether the session only allows enrolling the required second factor.
    pub mfa_enrollment_required: bool,
    /// Whether the active tenant requires verifying an existing second factor.
    pub mfa_verification_required: bool,
}

/// Live session summary for the owner.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SessionSummary {
    /// Session identifier.
    pub id: Uuid,
    /// Source address.
    pub ip: Option<String>,
    /// Client user agent.
    pub user_agent: Option<String>,
    /// Creation time.
    pub created_at: String,
    /// Last activity.
    pub last_seen_at: String,
    /// Whether this is the session making the request.
    pub current: bool,
}

/// Login response when a second factor is required.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct LoginResponse {
    /// Whether a second factor must be verified.
    pub mfa_required: bool,
    /// Whether the session only allows enrolling the required second factor.
    #[serde(default)]
    pub mfa_enrollment_required: bool,
    /// Single-use challenge for `/v1/auth/mfa/verify` or the passkey endpoints.
    pub challenge: Option<String>,
    /// Available second factors: `totp` and/or `webauthn`.
    #[serde(default)]
    pub methods: Vec<String>,
}

pub(crate) fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted_proxies: &[String]) -> String {
    if !is_trusted_proxy(peer, trusted_proxies) {
        return peer.to_string();
    }
    headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse::<IpAddr>().ok())
        .map_or_else(|| peer.to_string(), |ip| ip.to_string())
}

/// Authenticates and sets the session cookie.
#[utoipa::path(post, path = "/v1/auth/login", tag = "auth", request_body = LoginRequest,
    responses((status = 204), (status = 200, body = LoginResponse, description = "Second factor required"), (status = 401, description = "Invalid credentials"), (status = 429, description = "Too many attempts")))]
pub async fn login(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> ApiResult<Response> {
    let email = EmailAddress::parse(&request.email).map_err(|_| ApiError::Unauthorized)?;
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    let request_id = headers
        .get(crate::request_id::REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    let login = state
        .auth()
        .login_with_request(&email, &request.password, Some(&ip), request_id)
        .await
        .map_err(auth_error)?;
    match login {
        Login::Session { token, .. } => {
            let mut response = StatusCode::NO_CONTENT.into_response();
            response
                .headers_mut()
                .insert(header::SET_COOKIE, session_cookie(&state, token.expose()));
            Ok(response)
        }
        Login::MfaRequired {
            challenge, methods, ..
        } => Ok((
            StatusCode::OK,
            Json(LoginResponse {
                mfa_required: true,
                mfa_enrollment_required: false,
                challenge: Some(challenge),
                methods,
            }),
        )
            .into_response()),
        Login::MfaEnrollmentRequired { token, .. } => {
            let mut response = (
                StatusCode::OK,
                Json(LoginResponse {
                    mfa_required: false,
                    mfa_enrollment_required: true,
                    challenge: None,
                    methods: Vec::new(),
                }),
            )
                .into_response();
            response
                .headers_mut()
                .insert(header::SET_COOKIE, session_cookie(&state, token.expose()));
            Ok(response)
        }
    }
}

/// Revokes the current session.
#[utoipa::path(post, path = "/v1/auth/logout", tag = "auth", responses((status = 204)))]
pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(token) = session_token(&headers, state.cookie_secure()) {
        state.auth().logout(&token).await.map_err(auth_error)?;
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, clear_cookie(&state));
    Ok(response)
}

/// Returns the current session.
#[utoipa::path(get, path = "/v1/auth/session", tag = "auth", responses((status = 200, body = SessionResponse), (status = 401)))]
pub async fn current(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<SessionResponse>> {
    let token = session_token(&headers, state.cookie_secure()).ok_or(ApiError::Unauthorized)?;
    let mut session: SessionContext = state.auth().session(&token).await.map_err(auth_error)?;
    crate::tenant::enforce_admin_mfa(&state, &mut session).await?;
    let theme = state
        .identities()
        .theme(session.identity_id)
        .await
        .unwrap_or_else(|_| "system".to_owned());
    let locale = state
        .identities()
        .locale(session.identity_id)
        .await
        .unwrap_or_else(|_| "es".to_owned());
    let timezone = state
        .identities()
        .timezone(session.identity_id)
        .await
        .unwrap_or_else(|_| "UTC".to_owned());
    let avatar_url = state
        .identities()
        .avatar_token(session.identity_id)
        .await
        .ok()
        .flatten()
        .map(|token| state.avatar_url(&token));
    let notify_security_email = state
        .identities()
        .security_notifications(session.identity_id)
        .await
        .unwrap_or(true);
    let mfa_enabled = state
        .auth()
        .mfa_status(session.identity_id)
        .await
        .is_ok_and(|status| status.enabled);
    let passkey_enabled = state.auth().webauthn_enabled()
        && state
            .auth()
            .list_passkeys(session.identity_id)
            .await
            .is_ok_and(|passkeys| !passkeys.is_empty());
    Ok(Json(SessionResponse {
        identity_id: session.identity_id,
        organization_id: session.organization_id,
        is_admin: state.is_admin(session.identity_id).await,
        theme,
        locale,
        timezone,
        avatar_url,
        notify_security_email,
        mfa_enabled,
        passkey_enabled,
        amr: session.amr,
        aal: session.aal,
        step_up_fresh: session.step_up_fresh,
        mfa_enrollment_required: session.mfa_enrollment_required,
        mfa_verification_required: session.mfa_verification_required,
    }))
}

/// Password-reset request payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ResetRequest {
    /// Account email.
    pub email: String,
}

/// Requests a password reset. Always succeeds.
#[utoipa::path(post, path = "/v1/auth/password-reset/request", tag = "auth", request_body = ResetRequest, responses((status = 204)))]
pub async fn request_reset(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<ResetRequest>,
) -> ApiResult<StatusCode> {
    if let Ok(email) = EmailAddress::parse(&request.email) {
        let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
        state
            .auth()
            .request_password_reset(&email, Some(&ip))
            .await
            .map_err(auth_error)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Password-reset confirmation payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ResetConfirm {
    /// Reset token.
    pub token: String,
    /// New password.
    pub password: String,
}

/// Confirms a password reset.
#[utoipa::path(post, path = "/v1/auth/password-reset/confirm", tag = "auth", request_body = ResetConfirm, responses((status = 204), (status = 401), (status = 422)))]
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

/// Password change payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ChangePasswordRequest {
    /// Current password.
    pub current_password: String,
    /// New password.
    pub new_password: String,
}

/// Changes the password of the current identity.
#[utoipa::path(put, path = "/v1/auth/password", tag = "auth", request_body = ChangePasswordRequest,
    responses((status = 204), (status = 401), (status = 422)))]
pub async fn change_password(
    session: CurrentSession,
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<ChangePasswordRequest>,
) -> ApiResult<StatusCode> {
    let ip = client_ip(connect.0.ip(), &headers, state.trusted_proxies());
    state
        .auth()
        .require_step_up(&session)
        .await
        .map_err(auth_error)?;
    state
        .auth()
        .change_password_with_ip(
            session.identity_id,
            &request.current_password,
            &request.new_password,
            Some(&ip),
        )
        .await
        .map_err(auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Theme payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct PreferencesRequest {
    /// `light`, `dark` or `system`.
    pub theme: Option<String>,
    /// BCP 47 language tag.
    pub locale: Option<String>,
    /// IANA time zone name.
    pub timezone: Option<String>,
    /// Whether security notices are sent by email.
    pub notify_security_email: Option<bool>,
}

/// Saves the interface theme of the current identity.
#[utoipa::path(put, path = "/v1/auth/preferences", tag = "auth", request_body = PreferencesRequest,
    responses((status = 204), (status = 401), (status = 422)))]
pub async fn update_preferences(
    session: CurrentSession,
    State(state): State<AppState>,
    Json(request): Json<PreferencesRequest>,
) -> ApiResult<StatusCode> {
    if request.theme.is_none()
        && request.locale.is_none()
        && request.timezone.is_none()
        && request.notify_security_email.is_none()
    {
        return Err(ApiError::Validation("nothing to update".to_owned()));
    }
    if request.notify_security_email == Some(false) {
        state
            .auth()
            .require_step_up(&session)
            .await
            .map_err(auth_error)?;
    }
    if let Some(theme) = request.theme.as_deref() {
        state
            .identities()
            .set_theme(session.identity_id, theme)
            .await
            .map_err(preference_error)?;
    }
    if let Some(locale) = request.locale.as_deref() {
        state
            .identities()
            .set_locale(session.identity_id, locale)
            .await
            .map_err(preference_error)?;
    }
    if let Some(timezone) = request.timezone.as_deref() {
        state
            .identities()
            .set_timezone(session.identity_id, timezone)
            .await
            .map_err(preference_error)?;
    }
    if let Some(enabled) = request.notify_security_email {
        state
            .identities()
            .set_security_notifications(session.identity_id, enabled)
            .await
            .map_err(preference_error)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

fn preference_error(error: neoid_identity::IdentityError) -> ApiError {
    match error {
        neoid_identity::IdentityError::Profile(reason) => ApiError::Validation(reason.to_owned()),
        other => ApiError::Internal(anyhow::Error::new(other)),
    }
}

/// Organization switch payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SwitchRequest {
    /// Target organization.
    pub organization_id: Uuid,
}

/// Switches the active organization and rotates the session token.
#[utoipa::path(post, path = "/v1/auth/organization", tag = "auth", request_body = SwitchRequest, responses((status = 204), (status = 401), (status = 404)))]
pub async fn switch_organization(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SwitchRequest>,
) -> ApiResult<Response> {
    let token = session_token(&headers, state.cookie_secure()).ok_or(ApiError::Unauthorized)?;
    let mut session = state.auth().session(&token).await.map_err(auth_error)?;
    match crate::tenant::enforce_admin_mfa(&state, &mut session).await? {
        neoid_authn::AdminMfaRequirement::None => {}
        neoid_authn::AdminMfaRequirement::Enrollment => return Err(ApiError::Forbidden),
        neoid_authn::AdminMfaRequirement::Verification => {
            return Err(ApiError::StepUpRequired);
        }
    }
    crate::tenant::ensure_enrollment_complete(&session)?;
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
#[utoipa::path(get, path = "/v1/auth/organizations", tag = "auth", responses((status = 200, body = Vec<OrganizationResponse>), (status = 401)))]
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
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OrganizationResponse {
    /// Identifier.
    pub id: Uuid,
    /// Public slug.
    pub slug: String,
    /// Display name.
    pub name: String,
}

/// Lists the live sessions of the current identity.
#[utoipa::path(get, path = "/v1/auth/sessions", tag = "auth",
    responses((status = 200, body = Vec<SessionSummary>), (status = 401)))]
pub async fn list_sessions(
    State(state): State<AppState>,
    session: CurrentSession,
) -> ApiResult<Json<Vec<SessionSummary>>> {
    let sessions = state
        .auth()
        .sessions(session.identity_id)
        .await
        .map_err(auth_error)?;
    Ok(Json(
        sessions
            .into_iter()
            .map(|item| SessionSummary {
                id: item.id,
                ip: item.ip,
                user_agent: item.user_agent,
                created_at: item.created_at,
                last_seen_at: item.last_seen_at,
                current: item.id == session.session_id,
            })
            .collect(),
    ))
}

/// Revokes one session owned by the current identity.
#[utoipa::path(delete, path = "/v1/auth/sessions/{session_id}", tag = "auth",
    responses((status = 204), (status = 401), (status = 404)))]
pub async fn revoke_session(
    State(state): State<AppState>,
    session: CurrentSession,
    Path(session_id): Path<Uuid>,
) -> ApiResult<Response> {
    let revoked = state
        .auth()
        .revoke_session(session.identity_id, session_id)
        .await
        .map_err(auth_error)?;
    if !revoked {
        return Err(ApiError::NotFound);
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    if session_id == session.session_id {
        response
            .headers_mut()
            .insert(header::SET_COOKIE, clear_cookie(&state));
    }
    Ok(response)
}

/// Revokes every session of the current identity.
#[utoipa::path(post, path = "/v1/auth/sessions/revoke-all", tag = "auth", responses((status = 204), (status = 401)))]
pub async fn revoke_all(
    State(state): State<AppState>,
    session: CurrentSession,
) -> ApiResult<StatusCode> {
    state
        .auth()
        .require_step_up(&session)
        .await
        .map_err(auth_error)?;
    state
        .auth()
        .revoke_all(session.identity_id)
        .await
        .map_err(auth_error)?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn auth_error(error: AuthnError) -> ApiError {
    match error {
        AuthnError::InvalidCredentials
        | AuthnError::Inactive
        | AuthnError::Webauthn(
            neoid_authn::WebauthnError::NotEnabled
            | neoid_authn::WebauthnError::InvalidChallenge
            | neoid_authn::WebauthnError::InvalidCredential
            | neoid_authn::WebauthnError::UserVerificationRequired
            | neoid_authn::WebauthnError::CorruptCredential,
        ) => ApiError::Unauthorized,
        AuthnError::Locked(retry_after)
        | AuthnError::Mfa(MfaError::Locked(retry_after))
        | AuthnError::Webauthn(neoid_authn::WebauthnError::Locked(retry_after)) => {
            ApiError::TooMany(retry_after.as_secs())
        }
        AuthnError::WeakPassword(reason) => ApiError::Validation(reason.to_owned()),
        AuthnError::Tenant(_) | AuthnError::NotFound => ApiError::NotFound,
        AuthnError::StepUpRequired => ApiError::StepUpRequired,
        AuthnError::Mfa(MfaError::InvalidCode | MfaError::Replayed | MfaError::NotEnabled) => {
            ApiError::Unauthorized
        }
        AuthnError::Mfa(MfaError::AlreadyEnabled) => {
            ApiError::Conflict("second factor is already enabled".to_owned())
        }
        AuthnError::MfaNotConfigured => {
            ApiError::Internal(anyhow::anyhow!("second factor is not configured"))
        }
        AuthnError::Webauthn(neoid_authn::WebauthnError::DuplicateCredential) => {
            ApiError::Conflict("passkey is already registered".to_owned())
        }
        AuthnError::Webauthn(neoid_authn::WebauthnError::Disabled) => {
            ApiError::Conflict("webauthn is not configured".to_owned())
        }
        AuthnError::Conflict => {
            ApiError::Conflict("the operation conflicts with the current state".to_owned())
        }
        other => ApiError::Internal(anyhow::Error::new(other)),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use axum::extract::ConnectInfo;
    use axum::http::{HeaderMap, HeaderValue, header};

    use super::{client_ip, session_token};

    fn connect(ip: &str) -> ConnectInfo<SocketAddr> {
        ConnectInfo(SocketAddr::new(ip.parse::<IpAddr>().expect("ip"), 1234))
    }

    #[test]
    fn ignores_forwarded_headers_from_untrusted_peers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("9.9.9.9"));
        assert_eq!(
            client_ip(
                connect("8.8.8.8").0.ip(),
                &headers,
                &["10.0.0.0/8".to_owned()]
            ),
            "8.8.8.8"
        );
    }

    #[test]
    fn trusts_forwarded_headers_from_configured_proxies() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.7, 10.0.0.2"),
        );
        assert_eq!(
            client_ip(
                connect("10.0.0.2").0.ip(),
                &headers,
                &["10.0.0.0/8".to_owned()]
            ),
            "203.0.113.7"
        );
    }

    #[test]
    fn production_ignores_the_development_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("neoid_session=dev"),
        );
        assert_eq!(session_token(&headers, true), None);
        assert_eq!(session_token(&headers, false), Some("dev".to_owned()));
    }

    #[test]
    fn secure_cookie_wins_over_the_development_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("neoid_session=dev; __Host-neoid_session=secure"),
        );
        assert_eq!(session_token(&headers, true), Some("secure".to_owned()));
        assert_eq!(session_token(&headers, false), Some("dev".to_owned()));
    }
}
