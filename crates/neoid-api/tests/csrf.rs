//! CSRF double-submit tests.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use neoid_api::{AppState, router};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;

fn state(secure: bool) -> AppState {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(50))
        .connect_lazy("postgres://neoid:neoid@127.0.0.1:1/neoid")
        .expect("lazy pool");
    AppState::new(pool, false)
        .with_cookie_secure(secure)
        .with_csrf(true)
}

fn csrf_cookie(response: &Response) -> String {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("neoid_csrf=") || value.starts_with("__Host-neoid_csrf="))
        .and_then(|value| value.split(';').next())
        .map(str::to_owned)
        .expect("csrf cookie")
}

async fn login(app: &axum::Router, cookie: &str, token: Option<&str>) -> StatusCode {
    let mut request = Request::post("/v1/auth/login")
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(token) = token {
        request = request.header("x-csrf-token", token);
    }
    app.clone()
        .oneshot(
            request
                .body(Body::from(r#"{"email":"csrf@example.com","password":"x"}"#))
                .expect("request"),
        )
        .await
        .expect("response")
        .status()
}

#[tokio::test]
async fn mutations_require_the_double_submit_token() {
    let app = router(state(false));
    let response = app
        .clone()
        .oneshot(
            Request::get("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = csrf_cookie(&response);
    let token = cookie
        .split_once('=')
        .map(|(_, value)| value)
        .expect("token");

    assert_eq!(
        login(&app, &cookie, None).await,
        StatusCode::FORBIDDEN,
        "missing header"
    );
    assert_eq!(
        login(&app, &cookie, Some("wrong")).await,
        StatusCode::FORBIDDEN,
        "mismatched header"
    );
    assert_ne!(
        login(&app, &cookie, Some(token)).await,
        StatusCode::FORBIDDEN,
        "valid token must pass the guard"
    );
}

#[tokio::test]
async fn secure_deployments_use_the_host_prefixed_cookie() {
    let app = router(state(true));
    let response = app
        .oneshot(
            Request::get("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = csrf_cookie(&response);
    assert!(cookie.starts_with("__Host-neoid_csrf="));
}
