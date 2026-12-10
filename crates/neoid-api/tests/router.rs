//! Router behavior that does not require a live database.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use neoid_api::{AppState, router};
use sqlx::postgres::PgPoolOptions;
use std::net::SocketAddr;
use tower::ServiceExt;
use uuid::Uuid;

fn state(metrics_enabled: bool) -> AppState {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://neoid:neoid@127.0.0.1:1/neoid")
        .expect("lazy pool");
    AppState::new(pool, metrics_enabled).with_csrf(false)
}

fn state_without_database() -> AppState {
    let pool = PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(50))
        .connect_lazy("postgres://neoid:neoid@127.0.0.1:1/neoid")
        .expect("lazy pool");
    AppState::new(pool, false).with_csrf(false)
}

async fn body_of(response: axum::response::Response) -> String {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

#[tokio::test]
async fn healthz_is_independent_from_the_database() {
    let response = router(state(false))
        .oneshot(
            Request::get("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_of(response).await, "ok");
}

#[tokio::test]
async fn always_generates_a_server_request_id() {
    let response = router(state(false))
        .oneshot(
            Request::get("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert!(response.headers().contains_key("x-request-id"));

    let response = router(state(false))
        .oneshot(
            Request::get("/healthz")
                .header("x-request-id", "=malicious")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let request_id = response
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("request id");
    assert_ne!(request_id, "=malicious");
    assert!(Uuid::parse_str(request_id).is_ok());
}

#[tokio::test]
async fn unknown_routes_return_problem_json() {
    let response = router(state(false))
        .oneshot(Request::get("/nope").body(Body::empty()).expect("request"))
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/problem+json")
    );
    let body = body_of(response).await;
    assert!(body.contains("urn:neoid:not-found"), "{body}");
}

#[tokio::test]
async fn metrics_are_hidden_unless_enabled() {
    let response = router(state(false))
        .oneshot(
            Request::get("/metrics")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let response = router(state(true))
        .oneshot(
            Request::get("/metrics")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_of(response).await;
    assert!(body.contains("neoid_http_requests_total"), "{body}");
}

#[tokio::test]
async fn serves_the_openapi_document() {
    let response = router(state(false))
        .oneshot(
            Request::get("/openapi.json")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    let body = body_of(response).await;
    assert!(body.contains("\"/healthz\""), "{body}");
}

#[tokio::test]
async fn rejects_cross_origin_mutations() {
    let app = router(state(false).with_issuer_origin("https://app.test".to_owned()));
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/auth/logout")
                .header("origin", "https://evil.test")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = app
        .oneshot(
            Request::post("/v1/auth/logout")
                .header("origin", "https://app.test")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn readiness_fails_when_the_database_is_unreachable() {
    let response = router(state(false))
        .oneshot(
            Request::get("/readyz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/problem+json")
    );
}

#[tokio::test]
async fn email_admin_endpoints_require_a_session() {
    let app = router(state_without_database());

    // Without a cookie the request never reaches the platform-admin check.
    let response = app
        .clone()
        .oneshot(
            Request::get("/v1/admin/email")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Mutations require a full session because they also demand step-up.
    let requests = [
        Request::put("/v1/admin/email")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"mode":"discard"}"#))
            .expect("request"),
        Request::post("/v1/admin/email/test")
            .body(Body::empty())
            .expect("request"),
    ];
    for request in requests {
        let response = app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn session_endpoints_reject_requests_without_a_cookie() {
    let app = router(state_without_database());
    let requests = [
        Request::get("/v1/auth/session")
            .body(Body::empty())
            .expect("request"),
        Request::get("/v1/auth/sessions")
            .body(Body::empty())
            .expect("request"),
        Request::get("/v1/auth/mfa")
            .body(Body::empty())
            .expect("request"),
        Request::get("/v1/auth/webauthn/passkeys")
            .body(Body::empty())
            .expect("request"),
        Request::put("/v1/auth/password")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"current_password":"x","new_password":"y"}"#))
            .expect("request"),
    ];
    for request in requests {
        let response = app.clone().oneshot(request).await.expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn responses_include_security_headers() {
    let response = router(state(false))
        .oneshot(
            Request::get("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        response
            .headers()
            .get("x-content-type-options")
            .and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    assert!(response.headers().contains_key("content-security-policy"));
    assert_eq!(
        response
            .headers()
            .get("referrer-policy")
            .and_then(|value| value.to_str().ok()),
        Some("no-referrer")
    );
}

#[tokio::test]
async fn error_responses_are_problem_json() {
    let response = router(state(false))
        .oneshot(
            Request::post("/v1/permissions")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/problem+json")
    );

    let mut request = Request::post("/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, (2 * 1024 * 1024 + 1).to_string())
        .body(Body::from(vec![b'{'; 2 * 1024 * 1024 + 1]))
        .expect("request");
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))));
    let response = router(state(false))
        .oneshot(request)
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/problem+json")
    );
}

#[tokio::test]
async fn api_responses_are_not_cached() {
    let response = router(state(false))
        .oneshot(
            Request::get("/v1/permissions")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
}
