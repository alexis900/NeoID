//! OIDC/OAuth HTTP endpoints.

use axum::Form;
use axum::Json;
use axum::extract::{OriginalUri, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use neoid_oidc::{
    AuthorizeInput, AuthorizeOutcome, OidcService, ServerError, TokenRequest, TokenResponse,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::auth::session_token;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::tenant::CurrentSession;

/// Authorization request query.
#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    /// Client identifier.
    pub client_id: String,
    /// Exact redirect URI.
    pub redirect_uri: String,
    /// Must be `code`.
    pub response_type: String,
    /// Space-separated scopes.
    pub scope: String,
    /// Opaque state.
    pub state: String,
    /// Nonce.
    pub nonce: String,
    /// PKCE challenge.
    pub code_challenge: String,
    /// PKCE method.
    pub code_challenge_method: String,
    /// Optional `consent`, `login` or `none`.
    pub prompt: Option<String>,
    /// Maximum age of the authentication in seconds.
    pub max_age: Option<i64>,
    /// Optional organization slug.
    pub neoid_organization: Option<String>,
}

impl AuthorizeQuery {
    fn input(&self) -> AuthorizeInput {
        AuthorizeInput {
            client_id: self.client_id.clone(),
            redirect_uri: self.redirect_uri.clone(),
            response_type: self.response_type.clone(),
            scope: self.scope.clone(),
            state: self.state.clone(),
            nonce: self.nonce.clone(),
            code_challenge: self.code_challenge.clone(),
            code_challenge_method: self.code_challenge_method.clone(),
            prompt: self.prompt.clone(),
            max_age: self.max_age,
            organization: self.neoid_organization.clone(),
        }
    }
}

/// Token endpoint form.
#[derive(Debug, Default, Deserialize)]
pub struct TokenForm {
    /// Grant type.
    #[serde(default)]
    pub grant_type: String,
    /// Authorization code.
    #[serde(default)]
    pub code: String,
    /// Redirect URI.
    #[serde(default)]
    pub redirect_uri: String,
    /// Client id.
    #[serde(default)]
    pub client_id: String,
    /// Client secret.
    #[serde(default)]
    pub client_secret: Option<String>,
    /// PKCE verifier.
    #[serde(default)]
    pub code_verifier: String,
    /// Refresh token.
    #[serde(default)]
    pub refresh_token: String,
}

/// Revocation form.
#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    /// Token to revoke.
    pub token: String,
    /// Optional hint.
    #[serde(default)]
    pub token_type_hint: Option<String>,
    /// Client identifier for public clients.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Secret for confidential clients.
    #[serde(default)]
    pub client_secret: Option<String>,
}

/// Logout query.
#[derive(Debug, Default, Deserialize)]
pub struct LogoutQuery {
    /// ID token hint.
    #[serde(default)]
    pub id_token_hint: String,
    /// Exact registered post-logout URI.
    #[serde(default)]
    pub post_logout_redirect_uri: Option<String>,
    /// Opaque state.
    #[serde(default)]
    pub state: Option<String>,
}

/// Consent decision.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ConsentDecision {
    /// Whether the user allows the request.
    pub allow: bool,
}

/// Consent response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ConsentResponse {
    /// URL to which the browser must navigate.
    pub redirect: String,
}

/// Discovery document.
#[utoipa::path(get, path = "/.well-known/openid-configuration", tag = "oidc",
    responses((status = 200), (status = 404)))]
pub async fn discovery(State(state): State<AppState>) -> Response {
    let Some(oidc) = state.oidc() else {
        return ApiError::NotFound.into_response();
    };
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(oidc.discovery()),
    )
        .into_response()
}

/// Public JWKS.
#[utoipa::path(get, path = "/.well-known/jwks.json", tag = "oidc",
    responses((status = 200), (status = 404)))]
pub async fn jwks(State(state): State<AppState>) -> Response {
    let Some(oidc) = state.oidc() else {
        return ApiError::NotFound.into_response();
    };
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(oidc.jwks().await),
    )
        .into_response()
}

/// Authorization endpoint.
#[utoipa::path(get, path = "/oauth2/authorize", tag = "oidc",
    responses((status = 303), (status = 400), (status = 404)))]
pub async fn authorize(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let Some(oidc) = state.oidc() else {
        return ApiError::NotFound.into_response();
    };
    let input = query.input();
    let Some(token) = session_token(&headers, state.cookie_secure()) else {
        if query.prompt.as_deref() == Some("none") {
            return match oidc
                .authorize_error_redirect(&input, "login_required")
                .await
            {
                Ok(target) => Redirect::to(&target).into_response(),
                Err(error) => oauth_api_error(error).into_response(),
            };
        }
        return login_redirect(&uri);
    };
    let Ok(mut session) = state.auth().session(&token).await else {
        return login_redirect(&uri);
    };
    if let Err(error) = crate::tenant::enforce_admin_mfa(&state, &mut session).await {
        return error.into_response();
    }
    if crate::tenant::ensure_enrollment(uri.path(), &session).is_err() {
        return ApiError::Forbidden.into_response();
    }
    // Use the same resolution as the authorization flow: explicit slug, the
    // active organization, or the single active membership when the session has
    // no organization yet. This is the organization that will receive the code.
    let policy_organization = match oidc
        .authorization_organization(
            session.identity_id,
            session.organization_id,
            query.neoid_organization.as_deref(),
        )
        .await
    {
        Ok(organization) => organization,
        Err(error) => return oauth_api_error(error).into_response(),
    };
    if let Some(organization_id) = policy_organization
        && let Err(error) =
            crate::tenant::enforce_tenant_mfa(&state, &session, organization_id).await
    {
        return error.into_response();
    }
    match oidc.authorize(&input, &session).await {
        Ok(AuthorizeOutcome::Redirect(target)) => Redirect::to(&target).into_response(),
        Ok(AuthorizeOutcome::LoginRequired) => {
            if query.prompt.as_deref() == Some("none") {
                match oidc
                    .authorize_error_redirect(&input, "login_required")
                    .await
                {
                    Ok(target) => Redirect::to(&target).into_response(),
                    Err(error) => oauth_api_error(error).into_response(),
                }
            } else {
                login_redirect(&uri)
            }
        }
        Ok(AuthorizeOutcome::Consent { request_id, .. }) => {
            Redirect::to(&format!("/app/?consent={request_id}")).into_response()
        }
        Ok(AuthorizeOutcome::OrganizationRequired(_)) => {
            Redirect::to(&console_redirect(&uri, "organization_required")).into_response()
        }
        Err(error) => {
            if let Some(target) = oidc.error_redirect(&input, &error).await {
                return Redirect::to(&target).into_response();
            }
            oauth_error(&error)
        }
    }
}

/// Consent details for the console.
#[utoipa::path(get, path = "/v1/oauth/consent/{request_id}", tag = "oidc",
    params(("request_id" = Uuid, Path)),
    responses((status = 200, body = neoid_oidc::ConsentInfo), (status = 401), (status = 404)))]
pub async fn consent_info(
    State(state): State<AppState>,
    session: CurrentSession,
    Path(request_id): Path<Uuid>,
) -> ApiResult<Json<neoid_oidc::ConsentInfo>> {
    let oidc = state.oidc().ok_or(ApiError::NotFound)?;
    let info = oidc
        .consent_info(request_id, session.identity_id)
        .await
        .map_err(oauth_api_error)?;
    Ok(Json(info))
}

/// Consent decision endpoint.
#[utoipa::path(post, path = "/v1/oauth/consent/{request_id}", tag = "oidc",
    params(("request_id" = Uuid, Path)), request_body = ConsentDecision,
    responses((status = 200, body = ConsentResponse), (status = 401), (status = 404), (status = 422)))]
pub async fn consent_decision(
    State(state): State<AppState>,
    session: CurrentSession,
    Path(request_id): Path<Uuid>,
    Json(decision): Json<ConsentDecision>,
) -> ApiResult<Json<ConsentResponse>> {
    let oidc = state.oidc().ok_or(ApiError::NotFound)?;
    // A consent request lives for ten minutes: re-check the membership and the
    // destination policy before it issues a code.
    let info = oidc
        .consent_info(request_id, session.identity_id)
        .await
        .map_err(oauth_api_error)?;
    state
        .memberships()
        .resolve_tenant(session.identity_id, info.organization_id, None)
        .await
        .map_err(|error| match error {
            neoid_organizations::MembershipError::NotAMember => ApiError::NotFound,
            other => ApiError::Internal(anyhow::Error::new(other)),
        })?;
    crate::tenant::enforce_tenant_mfa(&state, &session, info.organization_id).await?;
    let redirect = oidc
        .complete_consent(request_id, &session, decision.allow)
        .await
        .map_err(oauth_api_error)?;
    Ok(Json(ConsentResponse { redirect }))
}

/// Token endpoint.
#[utoipa::path(post, path = "/oauth2/token", tag = "oidc",
    responses((status = 200, body = neoid_oidc::TokenResponse), (status = 400), (status = 401), (status = 404)))]
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let Some(oidc) = state.oidc() else {
        return ApiError::NotFound.into_response();
    };
    let (client_id, client_secret) = match basic_client(&headers) {
        Some((client_id, secret)) => (client_id, Some(secret)),
        None => (form.client_id.clone(), form.client_secret.clone()),
    };
    let request = TokenRequest {
        grant_type: form.grant_type,
        code: form.code,
        redirect_uri: form.redirect_uri,
        client_id,
        client_secret,
        code_verifier: form.code_verifier,
        refresh_token: form.refresh_token,
    };
    match oidc.exchange(&request).await {
        Ok(tokens) => token_response(tokens),
        Err(error) => oauth_error(&error),
    }
}

/// UserInfo endpoint.
#[utoipa::path(get, path = "/oauth2/userinfo", tag = "oidc",
    responses((status = 200, body = neoid_oidc::UserInfo), (status = 401), (status = 404)))]
pub async fn userinfo(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(oidc) = state.oidc() else {
        return ApiError::NotFound.into_response();
    };
    let Some(token) = bearer(&headers) else {
        return unauthorized();
    };
    match oidc.userinfo(token).await {
        Ok(info) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(info),
        )
            .into_response(),
        Err(_) => unauthorized(),
    }
}

/// Revocation endpoint.
#[utoipa::path(post, path = "/oauth2/revoke", tag = "oidc",
    responses((status = 200), (status = 404)))]
pub async fn revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let Some(oidc) = state.oidc() else {
        return ApiError::NotFound.into_response();
    };
    let (client_id, client_secret) = match basic_client(&headers) {
        Some((client_id, secret)) => (Some(client_id), Some(secret)),
        None => (form.client_id, form.client_secret),
    };
    if let Err(error) = oidc
        .revoke(&form.token, client_id.as_deref(), client_secret.as_deref())
        .await
    {
        tracing::warn!(error = %error, "token revocation failed");
    }
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")]).into_response()
}

/// RP-initiated logout.
#[utoipa::path(get, path = "/oauth2/logout", tag = "oidc",
    responses((status = 204), (status = 303), (status = 400), (status = 404)))]
pub async fn logout(State(state): State<AppState>, Query(query): Query<LogoutQuery>) -> Response {
    let Some(oidc) = state.oidc() else {
        return ApiError::NotFound.into_response();
    };
    if query.id_token_hint.is_empty() {
        return StatusCode::NO_CONTENT.into_response();
    }
    match oidc
        .logout(
            &query.id_token_hint,
            query.post_logout_redirect_uri.as_deref(),
        )
        .await
    {
        Ok(Some(url)) => Redirect::to(&url).into_response(),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => oauth_error(&error),
    }
}

fn token_response(tokens: TokenResponse) -> Response {
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(tokens),
    )
        .into_response()
}

fn oauth_error(error: &ServerError) -> Response {
    let status = match error {
        ServerError::InvalidClient => StatusCode::UNAUTHORIZED,
        ServerError::Crypto
        | ServerError::Key
        | ServerError::KeyRing(_)
        | ServerError::Token
        | ServerError::Database(_)
        | ServerError::Audit(_) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    let description = if status == StatusCode::INTERNAL_SERVER_ERROR {
        "server error".to_owned()
    } else {
        error.to_string()
    };
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "error": error.oauth_code(),
            "error_description": description
        })),
    )
        .into_response()
}

fn oauth_api_error(error: ServerError) -> ApiError {
    match error {
        ServerError::InvalidGrant | ServerError::InvalidClient => ApiError::NotFound,
        ServerError::AccessDenied | ServerError::ConsentRequired => ApiError::Forbidden,
        ServerError::Database(error) => ApiError::Internal(anyhow::Error::new(error)),
        ServerError::Audit(error) => ApiError::Internal(anyhow::Error::new(error)),
        other => ApiError::Validation(other.to_string()),
    }
}

fn login_redirect(uri: &axum::http::Uri) -> Response {
    Redirect::to(&console_redirect(uri, "login_required")).into_response()
}

fn console_redirect(uri: &axum::http::Uri, reason: &str) -> String {
    let continue_url = uri.to_string();
    let encoded: String = url::form_urlencoded::byte_serialize(continue_url.as_bytes()).collect();
    format!("/app/?{reason}=1&continue={encoded}")
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn basic_client(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Basic ")?;
    let decoded = STANDARD.decode(value).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (client_id, secret) = text.split_once(':')?;
    Some((client_id.to_owned(), secret.to_owned()))
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        [(header::CACHE_CONTROL, "no-store")],
    )
        .into_response()
}

/// Keeps the service type imported in this module for OpenAPI generation.
#[allow(dead_code)]
fn _service_type(_: &OidcService) {}
