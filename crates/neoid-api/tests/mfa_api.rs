//! End-to-end HTTP tests for enrollment, login second step and step-up.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api -- --ignored`

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode, header};
use data_encoding::BASE32_NOPAD;
use http_body_util::BodyExt as _;
use neoid_api::{AppState, router};
use neoid_authn::mfa::{TOTP_DIGITS, TOTP_PERIOD, code_at, time_step, unix_now};
use neoid_authn::{OperatorContext, hash_password};
use neoid_core::MasterKeyRing;
use neoid_identity::{DiscardingMailer, EmailAddress, IdentityService, Registration};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use tower::ServiceExt as _;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const NEW_PASSWORD: &str = "a different long passphrase";

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect")
}

async fn fixture() -> (PgPool, Router, String, Uuid) {
    fixture_with_admin_mfa(false).await
}

fn app_for(pool: &PgPool, required: bool, ip: IpAddr) -> Router {
    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_master_key("test-master-key-for-api-mfa", "NeoID")
        .with_admin_mfa_required(required)
        .with_csrf(false);
    router(state).layer(axum::Extension(ConnectInfo(SocketAddr::new(ip, 4000))))
}

async fn fixture_with_admin_mfa(required: bool) -> (PgPool, Router, String, Uuid) {
    let pool = pool().await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email =
        EmailAddress::parse(&format!("api-mfa-{}@example.com", Uuid::now_v7())).expect("email");
    let identity_id = identities
        .register(Registration::new(email.clone()))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("verify");
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("activate");
    sqlx::query("INSERT INTO password_credentials (identity_id, password_hash) VALUES ($1, $2)")
        .bind(identity_id)
        .bind(hash_password(PASSWORD).expect("hash"))
        .execute(&pool)
        .await
        .expect("credentials");
    sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("platform admin");

    let octets = identity_id.as_bytes();
    let ip = IpAddr::V4(Ipv4Addr::new(10, octets[10], octets[11], octets[12]));
    let app = app_for(&pool, required, ip);
    (pool, app, email.normalized().to_owned(), identity_id)
}

async fn body_of(response: Response<Body>) -> String {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

fn cookie_of(response: &Response<Body>) -> String {
    response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::to_owned)
        .expect("session cookie")
}

fn code_for(secret: &str, offset: u64) -> String {
    let bytes = BASE32_NOPAD.decode(secret.as_bytes()).expect("base32");
    let step = time_step(unix_now(), TOTP_PERIOD) + offset;
    code_at(&bytes, step, TOTP_DIGITS).expect("code")
}

async fn post_json(app: &Router, uri: &str, cookie: Option<&str>, body: &str) -> Response<Body> {
    let mut request = Request::post(uri).header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::from(body.to_owned())).expect("request"))
        .await
        .expect("response")
}

async fn get(app: &Router, uri: &str, cookie: Option<&str>) -> Response<Body> {
    let mut request = Request::get(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response")
}

async fn delete(app: &Router, uri: &str, cookie: Option<&str>) -> Response<Body> {
    let mut request = Request::delete(uri);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::empty()).expect("request"))
        .await
        .expect("response")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn mfa_endpoints_require_authentication() {
    let (_pool, app, _email, _identity) = fixture().await;
    assert_eq!(
        get(&app, "/v1/auth/mfa", None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let response = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        None,
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn platform_admins_must_enroll_mfa_before_using_admin_endpoints() {
    let (_pool, app, email, _identity) = fixture_with_admin_mfa(true).await;

    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);

    let session = get(&app, "/v1/auth/session", Some(&cookie)).await;
    assert_eq!(session.status(), StatusCode::OK);
    let session: Value = serde_json::from_str(&body_of(session).await).expect("json");
    assert_eq!(session["mfa_enrollment_required"], true);

    assert_eq!(
        get(&app, "/v1/admin/users", Some(&cookie)).await.status(),
        StatusCode::FORBIDDEN
    );

    let enroll = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
    let enroll: Value = serde_json::from_str(&body_of(enroll).await).expect("json");
    let factor_id = enroll["factor_id"].as_str().expect("factor id").to_owned();
    let secret = enroll["secret"].as_str().expect("secret").to_owned();
    let confirm = post_json(
        &app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&cookie),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"{PASSWORD}"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(confirm.status(), StatusCode::OK);
    let cookie = cookie_of(&confirm);

    let session = get(&app, "/v1/auth/session", Some(&cookie)).await;
    let session: Value = serde_json::from_str(&body_of(session).await).expect("json");
    assert_eq!(session["mfa_enrollment_required"], false);
    assert_eq!(session["aal"], 2);

    assert_eq!(
        get(&app, "/v1/admin/users", Some(&cookie)).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn platform_auditor_roles_require_mfa() {
    let (pool, app, email, identity_id) = fixture_with_admin_mfa(true).await;
    sqlx::query("DELETE FROM platform_admins WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("remove platform admin");
    let role_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE organization_id IS NULL AND key = 'platform_auditor'",
    )
    .fetch_one(&pool)
    .await
    .expect("platform auditor role");
    sqlx::query("INSERT INTO platform_role_assignments (identity_id, role_id) VALUES ($1, $2)")
        .bind(identity_id)
        .bind(role_id)
        .execute(&pool)
        .await
        .expect("assign platform auditor");

    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);

    let session = get(&app, "/v1/auth/session", Some(&cookie)).await;
    let session: Value = serde_json::from_str(&body_of(session).await).expect("json");
    assert_eq!(session["mfa_enrollment_required"], true);
    assert_eq!(
        get(&app, "/v1/admin/audit", Some(&cookie)).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn platform_admin_policy_applies_to_sessions_created_before_it() {
    let (pool, app, email, _identity) = fixture_with_admin_mfa(false).await;
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);
    assert_eq!(
        get(&app, "/v1/admin/users", Some(&cookie)).await.status(),
        StatusCode::OK
    );

    let strict = app_for(&pool, true, IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(
        get(&strict, "/v1/admin/users", Some(&cookie))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let session = get(&strict, "/v1/auth/session", Some(&cookie)).await;
    assert_eq!(session.status(), StatusCode::OK);
    let session: Value = serde_json::from_str(&body_of(session).await).expect("json");
    assert_eq!(session["mfa_enrollment_required"], true);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn revoking_platform_admin_takes_effect_without_restart() {
    let (pool, app, email, identity_id) = fixture_with_admin_mfa(false).await;
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);
    assert_eq!(
        get(&app, "/v1/admin/users", Some(&cookie)).await.status(),
        StatusCode::OK
    );

    sqlx::query("DELETE FROM platform_admins WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("revoke");

    assert_eq!(
        get(&app, "/v1/admin/users", Some(&cookie)).await.status(),
        StatusCode::FORBIDDEN
    );
    let session = get(&app, "/v1/auth/session", Some(&cookie)).await;
    let session: Value = serde_json::from_str(&body_of(session).await).expect("json");
    assert_eq!(session["is_admin"], false);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reset_invalidates_admin_sessions_and_requires_enrollment() {
    let (pool, app, email, identity_id) = fixture_with_admin_mfa(true).await;
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);

    let enroll = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
    let enroll: Value = serde_json::from_str(&body_of(enroll).await).expect("json");
    let factor_id = enroll["factor_id"].as_str().expect("factor").to_owned();
    let secret = enroll["secret"].as_str().expect("secret").to_owned();
    let confirm = post_json(
        &app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&cookie),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"{PASSWORD}"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(confirm.status(), StatusCode::OK);
    let cookie = cookie_of(&confirm);
    assert_eq!(
        get(&app, "/v1/admin/users", Some(&cookie)).await.status(),
        StatusCode::OK
    );

    let context = OperatorContext {
        host: "test-host",
        environment: "test",
        reason: "regression test",
        request_id: "00000000-0000-0000-0000-000000000001",
    };
    neoid_authn::reset_mfa_for_operator(
        pool.clone(),
        MasterKeyRing::single(1, "test-master-key-for-api-mfa"),
        identity_id,
        &context,
    )
    .await
    .expect("reset");

    assert_eq!(
        get(&app, "/v1/admin/users", Some(&cookie)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let fresh = cookie_of(&login);
    let session = get(&app, "/v1/auth/session", Some(&fresh)).await;
    let session: Value = serde_json::from_str(&body_of(session).await).expect("json");
    assert_eq!(session["mfa_enrollment_required"], true);
    assert_eq!(
        get(&app, "/v1/admin/users", Some(&fresh)).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn full_mfa_flow_rejects_stale_step_up() {
    let (pool, app, email, _identity) = fixture().await;

    // Password-only session to enroll the factor.
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let first = cookie_of(&login);

    let session = get(&app, "/v1/auth/session", Some(&first)).await;
    assert_eq!(session.status(), StatusCode::OK);
    let session: Value = serde_json::from_str(&body_of(session).await).expect("json");
    assert_eq!(session["mfa_enabled"], false);
    assert_eq!(session["aal"], 1);

    let enroll = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&first),
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
    let enroll: Value = serde_json::from_str(&body_of(enroll).await).expect("json");
    let factor_id = enroll["factor_id"].as_str().expect("factor id").to_owned();
    let secret = enroll["secret"].as_str().expect("secret").to_owned();
    assert!(
        enroll["otpauth_uri"]
            .as_str()
            .expect("uri")
            .starts_with("otpauth://totp/")
    );
    assert!(
        enroll["qr_data_uri"]
            .as_str()
            .expect("qr")
            .starts_with("data:image/svg+xml;base64,")
    );

    let wrong_password = post_json(
        &app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&first),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"wrong password"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(wrong_password.status(), StatusCode::UNAUTHORIZED);

    let confirm = post_json(
        &app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&first),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"{PASSWORD}"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(confirm.status(), StatusCode::OK);
    let confirm: Value = serde_json::from_str(&body_of(confirm).await).expect("json");
    assert_eq!(
        confirm["recovery_codes"].as_array().expect("codes").len(),
        10
    );

    // A new login now stops at the second factor.
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let login: Value = serde_json::from_str(&body_of(login).await).expect("json");
    assert_eq!(login["mfa_required"], true);
    let challenge = login["challenge"].as_str().expect("challenge").to_owned();

    let wrong = post_json(
        &app,
        "/v1/auth/mfa/verify",
        None,
        &format!(r#"{{"challenge":"{challenge}","code":"000000"}}"#),
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let verify = post_json(
        &app,
        "/v1/auth/mfa/verify",
        None,
        &format!(
            r#"{{"challenge":"{challenge}","code":"{}"}}"#,
            code_for(&secret, 1)
        ),
    )
    .await;
    assert_eq!(verify.status(), StatusCode::NO_CONTENT);
    let second = cookie_of(&verify);

    let session = get(&app, "/v1/auth/session", Some(&second)).await;
    let session: Value = serde_json::from_str(&body_of(session).await).expect("json");
    assert_eq!(session["mfa_enabled"], true);
    assert_eq!(session["aal"], 2);
    assert_eq!(session["step_up_fresh"], true);

    // The enrollment session is not elevated for sensitive operations once the
    // step-up window has passed.
    sqlx::query(
        "UPDATE sessions SET step_up_at = now() - interval '10 minutes' WHERE identity_id = $1",
    )
    .bind(
        session["identity_id"]
            .as_str()
            .expect("identity")
            .parse::<Uuid>()
            .expect("uuid"),
    )
    .execute(&pool)
    .await
    .expect("age step-up");

    let password = Request::put("/v1/auth/password")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &second)
        .body(Body::from(format!(
            r#"{{"current_password":"{PASSWORD}","new_password":"{NEW_PASSWORD}"}}"#
        )))
        .expect("request");
    let password = app.clone().oneshot(password).await.expect("response");
    assert_eq!(password.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        password
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/problem+json")
    );
    assert!(
        body_of(password)
            .await
            .contains("urn:neoid:step-up-required")
    );

    // Platform administration is sensitive too.
    let admin = post_json(&app, "/v1/admin/email/test", Some(&second), "{}").await;
    assert_eq!(admin.status(), StatusCode::FORBIDDEN);
    assert!(body_of(admin).await.contains("urn:neoid:step-up-required"));

    // Step-up rotates the token and the operation is accepted.
    sqlx::query("UPDATE totp_factors SET last_used_step = 0 WHERE identity_id = $1")
        .bind(
            session["identity_id"]
                .as_str()
                .expect("identity")
                .parse::<Uuid>()
                .expect("uuid"),
        )
        .execute(&pool)
        .await
        .expect("reset replay");

    let step_up = post_json(
        &app,
        "/v1/auth/step-up",
        Some(&second),
        &format!(r#"{{"code":"{}"}}"#, code_for(&secret, 0)),
    )
    .await;
    assert_eq!(step_up.status(), StatusCode::NO_CONTENT);
    let elevated = cookie_of(&step_up);
    assert_ne!(elevated, second, "step-up must rotate the session token");

    let admin = post_json(&app, "/v1/admin/email/test", Some(&elevated), "{}").await;
    assert_eq!(admin.status(), StatusCode::NO_CONTENT);

    let disable = Request::delete("/v1/auth/mfa")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &elevated)
        .body(Body::from(format!(r#"{{"password":"{PASSWORD}"}}"#)))
        .expect("request");
    let disable = app.clone().oneshot(disable).await.expect("response");
    assert_eq!(disable.status(), StatusCode::NO_CONTENT);

    // Disabling MFA revokes every session, including the one used above.
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let reauthenticated = cookie_of(&login);

    let password = Request::put("/v1/auth/password")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::COOKIE, &reauthenticated)
        .body(Body::from(format!(
            r#"{{"current_password":"{PASSWORD}","new_password":"{NEW_PASSWORD}"}}"#
        )))
        .expect("request");
    let password = app.clone().oneshot(password).await.expect("response");
    assert_eq!(password.status(), StatusCode::NO_CONTENT);

    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{NEW_PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn lists_and_revokes_own_sessions_over_http() {
    let (_pool, app, email, _identity) = fixture().await;
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);

    let sessions = get(&app, "/v1/auth/sessions", Some(&cookie)).await;
    assert_eq!(sessions.status(), StatusCode::OK);
    let sessions: Value = serde_json::from_str(&body_of(sessions).await).expect("json");
    let current = sessions
        .as_array()
        .expect("array")
        .iter()
        .find(|session| session["current"] == true)
        .expect("current session");
    let id = current["id"].as_str().expect("id").to_owned();

    let revoke = Request::delete(format!("/v1/auth/sessions/{id}"))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("request");
    let revoke = app.clone().oneshot(revoke).await.expect("response");
    assert_eq!(revoke.status(), StatusCode::NO_CONTENT);

    let session = get(&app, "/v1/auth/session", Some(&cookie)).await;
    assert_eq!(session.status(), StatusCode::UNAUTHORIZED);

    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    let cookie = cookie_of(&login);
    let missing = Request::delete(format!("/v1/auth/sessions/{}", Uuid::now_v7()))
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .expect("request");
    let missing = app.clone().oneshot(missing).await.expect("response");
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn admin_listing_reports_whether_mfa_is_configured() {
    let (_pool, app, email, identity_id) = fixture().await;
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);

    let users = get(&app, "/v1/admin/users", Some(&cookie)).await;
    assert_eq!(users.status(), StatusCode::OK);
    let users: Value = serde_json::from_str(&body_of(users).await).expect("json");
    let user = users["users"]
        .as_array()
        .expect("users")
        .iter()
        .find(|user| user["id"] == identity_id.to_string())
        .expect("identity");
    assert_eq!(user["mfa_enabled"], false);

    let enroll = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
    let enroll: Value = serde_json::from_str(&body_of(enroll).await).expect("json");
    let factor_id = enroll["factor_id"].as_str().expect("factor").to_owned();
    let secret = enroll["secret"].as_str().expect("secret").to_owned();
    let confirm = post_json(
        &app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&cookie),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"{PASSWORD}"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(confirm.status(), StatusCode::OK);
    let cookie = cookie_of(&confirm);

    let users = get(&app, "/v1/admin/users", Some(&cookie)).await;
    let users: Value = serde_json::from_str(&body_of(users).await).expect("json");
    let user = users["users"]
        .as_array()
        .expect("users")
        .iter()
        .find(|user| user["id"] == identity_id.to_string())
        .expect("identity");
    assert_eq!(user["mfa_enabled"], true);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn required_mfa_login_only_allows_enrollment() {
    let (pool, app, email, identity_id) = fixture().await;
    let organization = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, mfa_required)
         VALUES ($1, $2, 'Requires MFA', true)",
    )
    .bind(organization)
    .bind(format!("api-mfa-{}", organization.simple()))
    .execute(&pool)
    .await
    .expect("organization");
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(Uuid::now_v7())
    .bind(organization)
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("membership");

    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = cookie_of(&login);
    let body: Value = serde_json::from_str(&body_of(login).await).expect("json");
    assert_eq!(body["mfa_enrollment_required"], true);

    // A restricted session may inspect and revoke its own sessions; only
    // tenant and administrative resources stay blocked.
    assert_eq!(
        get(&app, "/v1/auth/sessions", Some(&cookie)).await.status(),
        StatusCode::OK
    );
    for path in [
        format!("/v1/organizations/{organization}/members"),
        format!("/v1/organizations/{organization}/applications"),
        format!("/v1/organizations/{organization}/roles"),
        format!("/v1/organizations/{organization}/audit"),
        "/v1/permissions".to_owned(),
    ] {
        assert_eq!(
            get(&app, &path, Some(&cookie)).await.status(),
            StatusCode::FORBIDDEN,
            "{path} must be blocked while MFA enrollment is pending"
        );
    }
    assert_eq!(
        get(&app, "/v1/admin/audit", Some(&cookie)).await.status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_json(
            &app,
            "/v1/auth/organization",
            Some(&cookie),
            &format!(r#"{{"organization_id":"{organization}"}}"#),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_json(
            &app,
            "/v1/auth/step-up",
            Some(&cookie),
            r#"{"code":"000000"}"#,
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&app, "/v1/auth/session", Some(&cookie)).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        get(&app, "/v1/auth/mfa", Some(&cookie)).await.status(),
        StatusCode::OK
    );

    let enroll = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
    let enroll: Value = serde_json::from_str(&body_of(enroll).await).expect("json");
    let factor_id = enroll["factor_id"].as_str().expect("factor").to_owned();
    let secret = enroll["secret"].as_str().expect("secret").to_owned();
    let confirm = post_json(
        &app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&cookie),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"{PASSWORD}"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(confirm.status(), StatusCode::OK);
    let cookie = cookie_of(&confirm);
    assert_eq!(
        get(&app, "/v1/auth/sessions", Some(&cookie)).await.status(),
        StatusCode::OK
    );

    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(organization)
        .execute(&pool)
        .await
        .expect("cleanup organization");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn administrator_can_reset_another_users_mfa() {
    let (pool, app, admin_email, admin_id) = fixture().await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let target_email =
        EmailAddress::parse(&format!("reset-{}@example.com", Uuid::now_v7())).expect("email");
    let target_email_text = target_email.normalized().to_owned();
    let target = identities
        .register(Registration::new(target_email))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(target)
        .execute(&pool)
        .await
        .expect("verify");
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(target)
        .execute(&pool)
        .await
        .expect("activate");
    sqlx::query("INSERT INTO password_credentials (identity_id, password_hash) VALUES ($1, $2)")
        .bind(target)
        .bind(hash_password(PASSWORD).expect("hash"))
        .execute(&pool)
        .await
        .expect("credentials");

    let target_login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{target_email_text}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(target_login.status(), StatusCode::NO_CONTENT);
    let target_cookie = cookie_of(&target_login);

    let enroll = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&target_cookie),
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
    let enroll: Value = serde_json::from_str(&body_of(enroll).await).expect("json");
    let factor_id = enroll["factor_id"].as_str().expect("factor").to_owned();
    let secret = enroll["secret"].as_str().expect("secret").to_owned();
    let confirm = post_json(
        &app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&target_cookie),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"{PASSWORD}"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(confirm.status(), StatusCode::OK);
    let target_cookie = cookie_of(&confirm);

    let admin_login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{admin_email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(admin_login.status(), StatusCode::NO_CONTENT);
    let admin_cookie = cookie_of(&admin_login);

    assert_eq!(
        delete(
            &app,
            &format!("/v1/admin/users/{admin_id}/mfa"),
            Some(&target_cookie),
        )
        .await
        .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        delete(
            &app,
            &format!("/v1/admin/users/{}/mfa", Uuid::now_v7()),
            Some(&admin_cookie),
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        delete(
            &app,
            &format!("/v1/admin/users/{admin_id}/mfa"),
            Some(&admin_cookie),
        )
        .await
        .status(),
        StatusCode::CONFLICT
    );

    let reset = delete(
        &app,
        &format!("/v1/admin/users/{target}/mfa"),
        Some(&admin_cookie),
    )
    .await;
    assert_eq!(reset.status(), StatusCode::NO_CONTENT);

    // The old target session is revoked.
    assert_eq!(
        get(&app, "/v1/auth/session", Some(&target_cookie))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // The target can log in without a second factor again.
    let target_login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{target_email_text}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(target_login.status(), StatusCode::NO_CONTENT);

    let audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE action = 'admin.user.mfa.reset' AND actor_identity_id = $1",
    )
    .bind(admin_id)
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert!(audit >= 1);

    sqlx::query("DELETE FROM identities WHERE id = $1")
        .bind(target)
        .execute(&pool)
        .await
        .expect("cleanup");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn non_admin_is_unaffected_by_the_platform_admin_policy() {
    let (pool, app, _admin_email, _admin_id) = fixture_with_admin_mfa(true).await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email =
        EmailAddress::parse(&format!("plain-{}@example.com", Uuid::now_v7())).expect("email");
    let identity_id = identities
        .register(Registration::new(email.clone()))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("verify");
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("activate");
    sqlx::query("INSERT INTO password_credentials (identity_id, password_hash) VALUES ($1, $2)")
        .bind(identity_id)
        .bind(hash_password(PASSWORD).expect("hash"))
        .execute(&pool)
        .await
        .expect("credentials");

    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(
            r#"{{"email":"{}","password":"{PASSWORD}"}}"#,
            email.normalized()
        ),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);
    let session = get(&app, "/v1/auth/session", Some(&cookie)).await;
    let session: Value = serde_json::from_str(&body_of(session).await).expect("json");
    assert_eq!(session["mfa_enrollment_required"], false);
    assert_eq!(session["mfa_verification_required"], false);
    assert_eq!(
        get(&app, "/v1/admin/users", Some(&cookie)).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn bootstrap_does_not_restore_a_revoked_platform_admin() {
    let (pool, _app, _email, identity_id) = fixture_with_admin_mfa(false).await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let other_email =
        EmailAddress::parse(&format!("other-admin-{}@example.com", Uuid::now_v7())).expect("email");
    let other = identities
        .register(Registration::new(other_email))
        .await
        .expect("identity");
    sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
        .bind(other)
        .execute(&pool)
        .await
        .expect("other admin");
    sqlx::query("DELETE FROM platform_admins WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("revoke");

    let admin = neoid_admin::AdminService::new(pool.clone());
    admin
        .ensure_admins(&[identity_id])
        .await
        .expect("bootstrap");
    assert!(
        !admin.is_platform_admin(identity_id).await.expect("status"),
        "bootstrap must not reinsert a revoked administrator while another admin exists"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn revoking_platform_admin_revokes_existing_sessions() {
    let (pool, app, email, identity_id) = fixture_with_admin_mfa(false).await;
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);

    let actor = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer))
        .register(Registration::new(
            EmailAddress::parse(&format!("revoker-{}@example.com", Uuid::now_v7())).expect("email"),
        ))
        .await
        .expect("actor");
    let role_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM roles WHERE organization_id IS NULL AND key = 'platform_auditor'",
    )
    .fetch_one(&pool)
    .await
    .expect("platform auditor role");
    sqlx::query("INSERT INTO platform_role_assignments (identity_id, role_id) VALUES ($1, $2)")
        .bind(identity_id)
        .bind(role_id)
        .execute(&pool)
        .await
        .expect("assign platform role");

    neoid_admin::AdminService::new(pool.clone())
        .set_admin(actor, identity_id, false, None)
        .await
        .expect("revoke");

    assert_eq!(
        get(&app, "/v1/auth/session", Some(&cookie)).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM platform_role_assignments WHERE identity_id = $1")
            .bind(identity_id)
            .fetch_one(&pool)
            .await
            .expect("roles");
    assert_eq!(
        remaining, 0,
        "platform roles must be revoked with the admin"
    );
    let audited: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_events
                         WHERE action = 'admin.user.revoke' AND actor_identity_id = $1)",
    )
    .bind(actor)
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert!(
        audited,
        "revocation must be audited in the same transaction"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn mfa_reauthentication_does_not_trim_passwords() {
    let (pool, app, email, identity_id) = fixture_with_admin_mfa(false).await;
    let spaced = "  spaced password  ";
    let phc = hash_password(spaced).expect("hash");
    sqlx::query("UPDATE password_credentials SET password_hash = $2 WHERE identity_id = $1")
        .bind(identity_id)
        .bind(phc)
        .execute(&pool)
        .await
        .expect("credentials");

    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{spaced}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);

    let trimmed = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        r#"{"password":"spaced password"}"#,
    )
    .await;
    let trimmed_status = trimmed.status();
    let trimmed_body = body_of(trimmed).await;
    assert_eq!(
        trimmed_status,
        StatusCode::UNAUTHORIZED,
        "unexpected body: {trimmed_body}"
    );

    let empty = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        r#"{"password":""}"#,
    )
    .await;
    assert_eq!(empty.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let enroll = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        &format!(r#"{{"password":"{spaced}"}}"#),
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
    let enroll: Value = serde_json::from_str(&body_of(enroll).await).expect("json");
    let factor_id = enroll["factor_id"].as_str().expect("factor").to_owned();
    let secret = enroll["secret"].as_str().expect("secret").to_owned();

    let trimmed_confirm = post_json(
        &app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&cookie),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"spaced password"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(trimmed_confirm.status(), StatusCode::UNAUTHORIZED);

    let confirm = post_json(
        &app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&cookie),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"{spaced}"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(confirm.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn spaces_only_passwords_are_not_treated_as_empty() {
    let (pool, app, email, identity_id) = fixture_with_admin_mfa(false).await;
    let spaces = "   ";
    let phc = hash_password(spaces).expect("hash");
    sqlx::query("UPDATE password_credentials SET password_hash = $2 WHERE identity_id = $1")
        .bind(identity_id)
        .bind(phc)
        .execute(&pool)
        .await
        .expect("credentials");

    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{spaces}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);
    let enroll = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        &format!(r#"{{"password":"{spaces}"}}"#),
    )
    .await;
    assert_eq!(enroll.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn bootstrap_marker_prevents_reseeding_an_empty_table() {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL");
    let setup = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("setup pool");
    let schema = format!("bootstrap_{}", Uuid::now_v7().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&setup)
        .await
        .expect("schema");
    sqlx::query(&format!(
        "CREATE TABLE {schema}.platform_admins (identity_id uuid PRIMARY KEY)"
    ))
    .execute(&setup)
    .await
    .expect("admins table");
    sqlx::query(&format!(
        "CREATE TABLE {schema}.platform_admin_bootstrap (
            id boolean PRIMARY KEY DEFAULT true CHECK (id),
            seeded_at timestamptz NOT NULL DEFAULT now()
        )"
    ))
    .execute(&setup)
    .await
    .expect("marker table");

    let options: PgConnectOptions = url.parse().expect("database url");
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(options.options([("search_path", schema.as_str())]))
        .await
        .expect("isolated pool");
    let admin = neoid_admin::AdminService::new(pool.clone());
    let identity = Uuid::now_v7();
    admin
        .ensure_admins(&[identity])
        .await
        .expect("first bootstrap");
    assert!(admin.is_platform_admin(identity).await.expect("seeded"));

    sqlx::query("DELETE FROM platform_admins")
        .execute(&pool)
        .await
        .expect("empty table");
    admin
        .ensure_admins(&[identity])
        .await
        .expect("second bootstrap");
    assert!(
        !admin.is_platform_admin(identity).await.expect("marker"),
        "the one-shot marker must prevent re-seeding an emptied table"
    );

    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&setup)
        .await
        .expect("cleanup");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn mfa_reauth_is_throttled() {
    let (_pool, app, email, _identity) = fixture_with_admin_mfa(true).await;
    let login = post_json(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(login.status(), StatusCode::NO_CONTENT);
    let cookie = cookie_of(&login);

    for _ in 0..10 {
        let response = post_json(
            &app,
            "/v1/auth/mfa/enroll",
            Some(&cookie),
            r#"{"password":"wrong password"}"#,
        )
        .await;
        assert!(
            matches!(
                response.status(),
                StatusCode::UNAUTHORIZED | StatusCode::TOO_MANY_REQUESTS
            ),
            "unexpected status: {}",
            response.status()
        );
    }
    let locked = post_json(
        &app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        r#"{"password":"wrong password"}"#,
    )
    .await;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
}
