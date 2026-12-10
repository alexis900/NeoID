//! HTTP routes and middleware wiring.

use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use neoid_authn::{DbThrottle, ThrottleConfig};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::request_id::{PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::timeout::TimeoutLayer;
use uuid::Uuid;

use crate::error::ApiError;
use crate::problem::ProblemDetails;
use crate::request_id::{MakeRequestIdV7, REQUEST_ID_HEADER};
use crate::state::AppState;

const READINESS_TIMEOUT: Duration = Duration::from_secs(2);

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("../../migrations");
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Builds the application router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/metrics", get(metrics))
        .route("/openapi.json", get(openapi))
        .route(
            "/.well-known/openid-configuration",
            get(crate::oidc::discovery),
        )
        .route("/.well-known/jwks.json", get(crate::oidc::jwks))
        .route("/avatars/{token}", get(crate::avatar::image))
        .route("/oauth2/authorize", get(crate::oidc::authorize))
        .route("/oauth2/token", post(crate::oidc::token))
        .route("/oauth2/userinfo", get(crate::oidc::userinfo))
        .route("/oauth2/revoke", post(crate::oidc::revoke))
        .route("/oauth2/logout", get(crate::oidc::logout))
        .route(
            "/v1/oauth/consent/{request_id}",
            get(crate::oidc::consent_info).post(crate::oidc::consent_decision),
        )
        .route(
            "/v1/invitations/{token}",
            get(crate::invitations::invitation),
        )
        .route(
            "/v1/invitations/{token}/accept",
            post(crate::invitations::accept_invitation),
        )
        .route("/v1/branding", get(crate::settings::branding))
        .route("/v1/system/changelog", get(crate::settings::changelog))
        .route("/v1/admin/audit", get(crate::audit::platform_list))
        .route("/v1/admin/audit/export", get(crate::audit::platform_export))
        .route(
            "/v1/admin/users",
            get(crate::admin::list_users).post(crate::admin::create_user),
        )
        .route(
            "/v1/admin/organizations",
            get(crate::admin::list_organizations),
        )
        .route(
            "/v1/admin/users/{user_id}",
            axum::routing::patch(crate::admin::set_status)
                .put(crate::admin::update_profile)
                .delete(crate::admin::remove_user),
        )
        .route(
            "/v1/admin/users/{user_id}/admin",
            axum::routing::put(crate::admin::set_admin),
        )
        .route(
            "/v1/admin/users/{user_id}/mfa",
            axum::routing::delete(crate::admin::reset_mfa),
        )
        .route(
            "/v1/admin/users/{user_id}/move",
            post(crate::admin::move_user),
        )
        .route(
            "/v1/admin/email",
            get(crate::email_admin::read_email).put(crate::email_admin::update_email),
        )
        .route("/v1/admin/email/test", post(crate::email_admin::test_email))
        .merge(extra_routes())
        .route(
            "/v1/admin/settings",
            get(crate::settings::read_settings).put(crate::settings::update_settings),
        )
        .merge(auth_routes())
        .merge(application_routes(state.clone()))
        .merge(audit_routes(state.clone()))
        .merge(members_routes(state.clone()))
        .merge(organization_authz_routes(state.clone()))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), csrf_guard))
        .layer(PropagateRequestIdLayer::new(REQUEST_ID_HEADER))
        .layer(middleware::from_fn_with_state(state.clone(), track_metrics))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(CatchPanicLayer::new())
        .layer(SetRequestIdLayer::new(REQUEST_ID_HEADER, MakeRequestIdV7))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            oauth_rate_limit,
        ))
        .layer(middleware::from_fn(problem_responses))
        .with_state(state)
}

fn guard(router: Router<AppState>, state: AppState, permission: &'static str) -> Router<AppState> {
    router.route_layer(middleware::from_fn_with_state(
        (state, permission),
        crate::authz::authorize,
    ))
}

fn audit_routes(state: AppState) -> Router<AppState> {
    guard(
        Router::new()
            .route(
                "/v1/organizations/{organization_id}/audit",
                get(crate::audit::list),
            )
            .route(
                "/v1/organizations/{organization_id}/audit/export",
                get(crate::audit::export),
            ),
        state,
        "org.audit.read",
    )
}

fn application_routes(state: AppState) -> Router<AppState> {
    let read = guard(
        Router::new()
            .route(
                "/v1/organizations/{organization_id}/applications",
                get(crate::applications::list),
            )
            .route(
                "/v1/organizations/{organization_id}/applications/{application_id}",
                get(crate::applications::get),
            )
            .route(
                "/v1/organizations/{organization_id}/applications/{application_id}/clients",
                get(crate::applications::list_clients),
            ),
        state.clone(),
        "org.app.read",
    );
    let manage = guard(
        Router::new()
            .route(
                "/v1/organizations/{organization_id}/applications",
                post(crate::applications::create),
            )
            .route(
                "/v1/organizations/{organization_id}/applications/{application_id}",
                axum::routing::put(crate::applications::update),
            ),
        state.clone(),
        "org.app.manage",
    );
    let clients = guard(
        Router::new().route(
            "/v1/organizations/{organization_id}/applications/{application_id}/clients",
            post(crate::applications::create_client),
        ),
        state,
        "org.client.manage",
    );
    read.merge(manage).merge(clients)
}

fn members_routes(state: AppState) -> Router<AppState> {
    let read = guard(
        Router::new().route(
            "/v1/organizations/{organization_id}/members",
            get(crate::members::list_members),
        ),
        state.clone(),
        "org.member.read",
    );
    let invite = guard(
        Router::new().route(
            "/v1/organizations/{organization_id}/invitations",
            post(crate::members::invite_member),
        ),
        state.clone(),
        "org.member.invite",
    );
    let manage = guard(
        Router::new()
            .route(
                "/v1/organizations/{organization_id}/invitations",
                get(crate::members::list_invitations),
            )
            .route(
                "/v1/organizations/{organization_id}/invitations/{invitation_id}",
                delete(crate::members::revoke_invitation),
            ),
        state,
        "org.invitation.manage",
    );
    read.merge(invite).merge(manage)
}

fn organization_authz_routes(state: AppState) -> Router<AppState> {
    let role_read = guard(
        Router::new()
            .route(
                "/v1/organizations/{organization_id}/roles",
                get(crate::authz::list_roles),
            )
            .route(
                "/v1/organizations/{organization_id}/roles/{role_id}",
                get(crate::authz::get_role),
            )
            .route(
                "/v1/organizations/{organization_id}/members/{membership_id}/roles",
                get(crate::authz::membership_roles),
            )
            .route(
                "/v1/organizations/{organization_id}/groups/{group_id}/roles",
                get(crate::authz::group_roles),
            ),
        state.clone(),
        "org.role.read",
    );
    let role_manage = guard(
        Router::new()
            .route(
                "/v1/organizations/{organization_id}/roles",
                post(crate::authz::create_role),
            )
            .route(
                "/v1/organizations/{organization_id}/roles/{role_id}",
                axum::routing::put(crate::authz::update_role).delete(crate::authz::delete_role),
            ),
        state.clone(),
        "org.role.manage",
    );
    let role_assign = guard(
        Router::new()
            .route(
                "/v1/organizations/{organization_id}/members/{membership_id}/roles/{role_id}",
                axum::routing::put(crate::authz::assign_role).delete(crate::authz::unassign_role),
            )
            .route(
                "/v1/organizations/{organization_id}/groups/{group_id}/roles/{role_id}",
                axum::routing::put(crate::authz::assign_group_role)
                    .delete(crate::authz::unassign_group_role),
            ),
        state.clone(),
        "org.role.assign",
    );
    let group_read = guard(
        Router::new()
            .route(
                "/v1/organizations/{organization_id}/groups",
                get(crate::authz::list_groups),
            )
            .route(
                "/v1/organizations/{organization_id}/groups/{group_id}",
                get(crate::authz::get_group),
            )
            .route(
                "/v1/organizations/{organization_id}/groups/{group_id}/members",
                get(crate::authz::group_members),
            ),
        state.clone(),
        "org.group.read",
    );
    let group_manage = guard(
        Router::new()
            .route(
                "/v1/organizations/{organization_id}/groups",
                post(crate::authz::create_group),
            )
            .route(
                "/v1/organizations/{organization_id}/groups/{group_id}",
                axum::routing::put(crate::authz::update_group).delete(crate::authz::delete_group),
            )
            .route(
                "/v1/organizations/{organization_id}/groups/{group_id}/members/{membership_id}",
                axum::routing::put(crate::authz::add_group_member)
                    .delete(crate::authz::remove_group_member),
            ),
        state,
        "org.group.manage",
    );
    Router::new()
        .route("/v1/permissions", get(crate::authz::permissions))
        .route(
            "/v1/organizations/{organization_id}/me/permissions",
            get(crate::authz::my_permissions),
        )
        .merge(role_read)
        .merge(role_manage)
        .merge(role_assign)
        .merge(group_read)
        .merge(group_manage)
}

fn auth_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/login", post(crate::auth::login))
        .route("/v1/auth/logout", post(crate::auth::logout))
        .route("/v1/auth/session", get(crate::auth::current))
        .route(
            "/v1/auth/password",
            axum::routing::put(crate::auth::change_password),
        )
        .route(
            "/v1/auth/preferences",
            axum::routing::put(crate::auth::update_preferences),
        )
        .route(
            "/v1/auth/avatar",
            axum::routing::put(crate::avatar::upload).delete(crate::avatar::remove),
        )
        .route(
            "/v1/auth/password-reset/request",
            post(crate::auth::request_reset),
        )
        .route(
            "/v1/auth/password-reset/confirm",
            post(crate::auth::confirm_reset),
        )
        .route(
            "/v1/auth/organization",
            post(crate::auth::switch_organization),
        )
        .route("/v1/auth/sessions", get(crate::auth::list_sessions))
        .route(
            "/v1/auth/sessions/revoke-all",
            post(crate::auth::revoke_all),
        )
        .route(
            "/v1/auth/sessions/{session_id}",
            delete(crate::auth::revoke_session),
        )
        .route(
            "/v1/auth/organizations",
            get(crate::auth::list_organizations),
        )
        .route(
            "/v1/auth/mfa",
            get(crate::mfa::status).delete(crate::mfa::disable),
        )
        .route("/v1/auth/mfa/enroll", post(crate::mfa::enroll))
        .route("/v1/auth/mfa/enroll/confirm", post(crate::mfa::confirm))
        .route(
            "/v1/auth/mfa/recovery-codes",
            post(crate::mfa::regenerate_recovery_codes),
        )
        .route("/v1/auth/mfa/verify", post(crate::mfa::verify))
        .route("/v1/auth/step-up", post(crate::mfa::step_up))
        .route(
            "/v1/auth/webauthn/register/start",
            post(crate::webauthn::register_start),
        )
        .route(
            "/v1/auth/webauthn/register/finish",
            post(crate::webauthn::register_finish),
        )
        .route(
            "/v1/auth/webauthn/passkeys",
            get(crate::webauthn::list_passkeys),
        )
        .route(
            "/v1/auth/webauthn/passkeys/{passkey_id}",
            axum::routing::put(crate::webauthn::rename_passkey)
                .delete(crate::webauthn::delete_passkey),
        )
        .route(
            "/v1/auth/webauthn/authenticate/start",
            post(crate::webauthn::authenticate_start),
        )
        .route(
            "/v1/auth/webauthn/authenticate/finish",
            post(crate::webauthn::authenticate_finish),
        )
        .route(
            "/v1/auth/webauthn/step-up/start",
            post(crate::webauthn::step_up_start),
        )
        .route(
            "/v1/auth/webauthn/step-up/finish",
            post(crate::webauthn::step_up_finish),
        )
}

fn admin_email_oauth2_routes() -> Router<AppState> {
    Router::new().route(
        "/v1/admin/email/oauth2",
        delete(crate::email_admin::disconnect_oauth),
    )
}

fn auth_email_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/auth/email/verify", post(crate::email_verify::verify))
        .route(
            "/v1/auth/email/verification",
            post(crate::email_verify::resend),
        )
}

fn extra_routes() -> Router<AppState> {
    admin_email_oauth2_routes()
        .merge(auth_email_routes())
        .route("/v1/internal/email", post(crate::email_gateway::send_email))
}

#[utoipa::path(
    get,
    path = "/healthz",
    tag = "operations",
    responses((status = 200, description = "The process is alive", body = String))
)]
pub(crate) async fn health() -> (StatusCode, &'static str) {
    (StatusCode::OK, "ok")
}

#[utoipa::path(
    get,
    path = "/readyz",
    tag = "operations",
    responses(
        (status = 200, description = "PostgreSQL is reachable and migrations are applied", body = String),
        (status = 500, description = "The instance cannot serve traffic yet", body = ProblemDetails)
    )
)]
pub(crate) async fn ready(State(state): State<AppState>) -> Response {
    let probe = async {
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(state.pool())
            .await?;
        let (failed, applied): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE success = false), count(*) FILTER (WHERE success)
               FROM _sqlx_migrations",
        )
        .fetch_one(state.pool())
        .await?;
        if failed > 0 {
            return Err(sqlx::Error::Protocol(
                "there are failed migrations".to_owned(),
            ));
        }
        let expected = i64::try_from(MIGRATOR.iter().count()).unwrap_or(i64::MAX);
        if applied != expected {
            return Err(sqlx::Error::Protocol(format!(
                "there are pending migrations: applied {applied}, expected {expected}"
            )));
        }
        Ok::<(), sqlx::Error>(())
    };

    match tokio::time::timeout(READINESS_TIMEOUT, probe).await {
        Ok(Ok(())) => (StatusCode::OK, "ready").into_response(),
        Ok(Err(error)) => {
            state.metrics().record_readiness_failure();
            tracing::warn!(error = %error, "readiness probe failed");
            ApiError::Internal(anyhow::Error::new(error)).into_response()
        }
        Err(_) => {
            state.metrics().record_readiness_failure();
            tracing::warn!("readiness probe timed out");
            ApiError::Internal(anyhow::anyhow!("database probe timed out")).into_response()
        }
    }
}

#[utoipa::path(
    get,
    path = "/metrics",
    tag = "operations",
    responses(
        (status = 200, description = "Prometheus exposition format", content_type = "text/plain"),
        (status = 404, description = "Metrics are disabled", body = ProblemDetails)
    )
)]
pub(crate) async fn metrics(State(state): State<AppState>) -> Response {
    if !state.metrics_enabled() {
        return ApiError::NotFound.into_response();
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics().render(),
    )
        .into_response()
}

async fn openapi() -> Response {
    match crate::openapi::json() {
        Ok(body) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response(),
        Err(error) => ApiError::Internal(anyhow::Error::new(error)).into_response(),
    }
}

async fn csrf_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let method = request.method();
    let mutating = matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    // OAuth token and revocation endpoints are called by clients, not by the
    // browser console. They use their own client authentication.
    let oauth_endpoint = matches!(request.uri().path(), "/oauth2/token" | "/oauth2/revoke");
    // Internal services authenticate with a bearer token, not cookies.
    let internal_endpoint = request.uri().path() == "/v1/internal/email";
    if mutating && !oauth_endpoint && !internal_endpoint {
        if state.csrf_enabled() {
            let Some(cookie) = crate::auth::csrf_token(request.headers(), state.cookie_secure())
            else {
                return ApiError::Forbidden.into_response();
            };
            let Some(submitted) = crate::auth::csrf_header(request.headers()) else {
                return ApiError::Forbidden.into_response();
            };
            if !crate::auth::csrf_matches(&cookie, submitted) {
                return ApiError::Forbidden.into_response();
            }
        }
        if let Some(origin) = request.headers().get(header::ORIGIN) {
            let allowed = state
                .issuer_origin()
                .is_some_and(|expected| origin.as_bytes() == expected.as_bytes());
            if !allowed {
                return ApiError::Forbidden.into_response();
            }
        }
        if request
            .headers()
            .get("sec-fetch-site")
            .and_then(|value| value.to_str().ok())
            == Some("cross-site")
        {
            return ApiError::Forbidden.into_response();
        }
    }

    let set_csrf = !mutating
        && state.csrf_enabled()
        && crate::auth::csrf_token(request.headers(), state.cookie_secure()).is_none();

    let mut response = next.run(request).await;
    if set_csrf {
        let token = neoid_identity::token::PlainToken::generate().expect("secure randomness");
        response.headers_mut().append(
            header::SET_COOKIE,
            crate::auth::csrf_cookie(&state, token.expose()),
        );
    }
    response
}

fn redact_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/v1/invitations/") {
        let suffix = if rest.ends_with("/accept") {
            "/accept"
        } else {
            ""
        };
        return format!("/v1/invitations/{{token}}{suffix}");
    }
    path.to_owned()
}

async fn not_found() -> ApiError {
    ApiError::NotFound
}

async fn problem_responses(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;
    if !path.starts_with("/v1/") {
        return response;
    }
    let status = response.status();
    if !(status.is_client_error() || status.is_server_error()) {
        return response;
    }
    let is_problem = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/problem+json"));
    if is_problem {
        return response;
    }
    let (kind, title) = match status {
        StatusCode::METHOD_NOT_ALLOWED => ("urn:neoid:method-not-allowed", "Method not allowed"),
        StatusCode::REQUEST_TIMEOUT => ("urn:neoid:timeout", "Request timeout"),
        StatusCode::PAYLOAD_TOO_LARGE => ("urn:neoid:payload-too-large", "Payload too large"),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            ("urn:neoid:unsupported-media-type", "Unsupported media type")
        }
        _ if status.is_server_error() => ("urn:neoid:internal", "Internal error"),
        _ => ("urn:neoid:invalid-request", "Invalid request"),
    };
    let mut problem = ProblemDetails::new(kind, title, status.as_u16()).with_instance(&path);
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        problem = problem.with_detail("The request body is too large.");
    }
    let body = serde_json::to_vec(&problem).unwrap_or_default();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    if let Ok(length) = HeaderValue::from_str(&body.len().to_string()) {
        headers.insert(header::CONTENT_LENGTH, length);
    }
    *response.body_mut() = axum::body::Body::from(body);
    response
}

async fn security_headers(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let secure = state.cookie_secure();
    let path = request.uri().path().to_owned();
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    if path.starts_with("/v1/") {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=()"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
    );
    if secure {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    response
}

async fn oauth_rate_limit(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if !matches!(
        path,
        "/oauth2/token" | "/oauth2/authorize" | "/oauth2/userinfo" | "/oauth2/revoke"
    ) {
        return next.run(request).await;
    }
    let Some(peer) = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|value| value.0)
    else {
        return next.run(request).await;
    };
    let ip = crate::auth::client_ip(peer.ip(), request.headers(), state.trusted_proxies());
    let throttle = DbThrottle::new(
        state.pool().clone(),
        ThrottleConfig {
            account_threshold: 1000,
            ip_threshold: 1000,
            window: Duration::from_secs(60),
            base_backoff: Duration::ZERO,
            max_backoff: Duration::ZERO,
            lock: Duration::from_secs(60),
        },
        "oauth-http",
    );
    let mut transaction = match state.pool().begin().await {
        Ok(transaction) => transaction,
        Err(error) => return ApiError::Internal(anyhow::Error::new(error)).into_response(),
    };
    // Key by client address, not by route: a single source must not be able to
    // exhaust a shared counter and block every other client.
    let key = ip.clone();
    if throttle
        .lock_account_in(&mut transaction, &key)
        .await
        .is_err()
        || throttle.lock_ip_in(&mut transaction, &ip).await.is_err()
    {
        return ApiError::Internal(anyhow::anyhow!("rate limiter unavailable")).into_response();
    }
    match throttle.check_in(&mut transaction, &key, &ip).await {
        Ok(Some(retry_after)) => {
            let _ = transaction.rollback().await;
            return ApiError::TooMany(retry_after.as_secs()).into_response();
        }
        Ok(None) => {}
        Err(error) => {
            let _ = transaction.rollback().await;
            return ApiError::Internal(anyhow::Error::new(error)).into_response();
        }
    }
    if let Err(error) = transaction.commit().await {
        return ApiError::Internal(anyhow::Error::new(error)).into_response();
    }
    let response = next.run(request).await;
    // Only failures count: successful token and userinfo calls are normal
    // traffic and must not lock the endpoint.
    if (response.status().is_client_error() || response.status().is_server_error())
        && let Ok(mut transaction) = state.pool().begin().await
        && throttle
            .record_failure_in(&mut transaction, &key, &ip)
            .await
            .is_ok()
    {
        let _ = transaction.commit().await;
    }
    response
}

async fn track_metrics(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let method = request.method().clone();
    let path = redact_path(request.uri().path());
    let request_id = Uuid::now_v7().to_string();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        request.headers_mut().insert(REQUEST_ID_HEADER, value);
    }
    let started = Instant::now();

    let response = next.run(request).await;
    let status = response.status();
    state.metrics().record_request(status);
    tracing::info!(
        %request_id,
        %method,
        path = %path,
        status = status.as_u16(),
        latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "request"
    );
    response
}

#[cfg(test)]
mod tests {
    use super::redact_path;

    #[test]
    fn invitation_tokens_are_redacted_from_logs() {
        assert_eq!(
            redact_path("/v1/invitations/secret-token"),
            "/v1/invitations/{token}"
        );
        assert_eq!(
            redact_path("/v1/invitations/secret-token/accept"),
            "/v1/invitations/{token}/accept"
        );
        assert_eq!(redact_path("/v1/admin/users"), "/v1/admin/users");
    }
}
