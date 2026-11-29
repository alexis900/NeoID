//! HTTP tests for the MFA policy on tenant selection.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api --test tenant_switch_api -- --ignored`

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode, header};
use data_encoding::BASE32_NOPAD;
use http_body_util::BodyExt as _;
use neoid_api::{AppState, router};
use neoid_authn::hash_password;
use neoid_authn::mfa::{TOTP_DIGITS, TOTP_PERIOD, code_at, time_step, unix_now};
use neoid_identity::{DiscardingMailer, EmailAddress, IdentityService, Registration};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect")
}

async fn fixture() -> (PgPool, Router, String, Uuid) {
    let pool = pool().await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email =
        EmailAddress::parse(&format!("switch-api-{}@example.com", Uuid::now_v7())).expect("email");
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

    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_master_key("test-master-key-for-tenant-switch-api", "NeoID")
        .with_csrf(false);
    let octets = identity_id.as_bytes();
    let ip = IpAddr::V4(Ipv4Addr::new(10, octets[10], octets[11], octets[12]));
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::new(ip, 4000))));
    (pool, app, email.normalized().to_owned(), identity_id)
}

async fn create_organization(pool: &PgPool, mfa_required: bool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, mfa_required)
         VALUES ($1, $2, 'Switch API', $3)",
    )
    .bind(id)
    .bind(format!("switch-api-{}", id.simple()))
    .bind(mfa_required)
    .execute(pool)
    .await
    .expect("organization");
    id
}

async fn join(pool: &PgPool, organization_id: Uuid, identity_id: Uuid) {
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(Uuid::now_v7())
    .bind(organization_id)
    .bind(identity_id)
    .execute(pool)
    .await
    .expect("membership");
}

fn code_for(secret: &str, offset: u64) -> String {
    let bytes = BASE32_NOPAD.decode(secret.as_bytes()).expect("base32");
    let step = time_step(unix_now(), TOTP_PERIOD) + offset;
    code_at(&bytes, step, TOTP_DIGITS).expect("code")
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

async fn body_of(response: Response<Body>) -> String {
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    String::from_utf8(bytes.to_vec()).expect("utf8")
}

async fn get(app: &Router, uri: &str, cookie: &str) -> Response<Body> {
    app.clone()
        .oneshot(
            Request::get(uri)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response")
}

async fn post(app: &Router, uri: &str, cookie: Option<&str>, body: &str) -> Response<Body> {
    let mut request = Request::post(uri).header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(Body::from(body.to_owned())).expect("request"))
        .await
        .expect("response")
}

async fn login(app: &Router, email: &str) -> (StatusCode, Response<Body>) {
    let response = post(
        app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    let status = response.status();
    (status, response)
}

async fn login_cookie(app: &Router, email: &str) -> String {
    let (status, response) = login(app, email).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    cookie_of(&response)
}

/// Enrolls a factor from a second session, leaving the caller's session at
/// `aal = 1`. Returns the TOTP secret and the recovery codes.
async fn enroll_from_another_session(app: &Router, email: &str) -> (String, Vec<String>) {
    let cookie = login_cookie(app, email).await;
    let response = post(
        app,
        "/v1/auth/mfa/enroll",
        Some(&cookie),
        &format!(r#"{{"password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let enrollment: Value = serde_json::from_str(&body_of(response).await).expect("enrollment");
    let factor_id = enrollment["factor_id"].as_str().expect("factor id");
    let secret = enrollment["secret"].as_str().expect("secret").to_owned();
    let response = post(
        app,
        "/v1/auth/mfa/enroll/confirm",
        Some(&cookie),
        &format!(
            r#"{{"factor_id":"{factor_id}","code":"{}","password":"{PASSWORD}"}}"#,
            code_for(&secret, 0)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let codes: Value = serde_json::from_str(&body_of(response).await).expect("codes");
    let codes = codes["recovery_codes"]
        .as_array()
        .expect("array")
        .iter()
        .map(|value| value.as_str().expect("code").to_owned())
        .collect();
    (secret, codes)
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn direct_tenant_access_without_switch_is_denied_for_an_mfa_tenant() {
    let (pool, app, email, identity_id) = fixture().await;
    let plain = create_organization(&pool, false).await;
    join(&pool, plain, identity_id).await;
    let cookie = login_cookie(&app, &email).await;
    // The membership appears after login, so the session flag is stale.
    let protected = create_organization(&pool, true).await;
    join(&pool, protected, identity_id).await;

    let denied = get(
        &app,
        &format!("/v1/organizations/{protected}/me/permissions"),
        &cookie,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied = get(
        &app,
        &format!("/v1/organizations/{protected}/members"),
        &cookie,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let allowed = get(
        &app,
        &format!("/v1/organizations/{plain}/me/permissions"),
        &cookie,
    )
    .await;
    assert_eq!(allowed.status(), StatusCode::OK);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switching_into_an_mfa_tenant_returns_a_restricted_session() {
    let (pool, app, email, identity_id) = fixture().await;
    let plain = create_organization(&pool, false).await;
    join(&pool, plain, identity_id).await;
    let cookie = login_cookie(&app, &email).await;
    let protected = create_organization(&pool, true).await;
    join(&pool, protected, identity_id).await;

    let response = post(
        &app,
        "/v1/auth/organization",
        Some(&cookie),
        &format!(r#"{{"organization_id":"{protected}"}}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let restricted = cookie_of(&response);

    let session = get(&app, "/v1/auth/session", &restricted).await;
    assert_eq!(session.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&body_of(session).await).expect("session");
    assert_eq!(body["organization_id"], protected.to_string());
    assert_eq!(body["mfa_enrollment_required"], true);
    assert_eq!(body["aal"], 1);

    let denied = get(
        &app,
        &format!("/v1/organizations/{protected}/members"),
        &restricted,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let denied = get(
        &app,
        &format!("/v1/organizations/{plain}/members"),
        &restricted,
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    // The previous token is gone.
    assert_eq!(
        get(&app, "/v1/auth/session", &cookie).await.status(),
        StatusCode::UNAUTHORIZED
    );
    // Logout is allowed from the restricted session.
    let logout = post(&app, "/v1/auth/logout", Some(&restricted), "").await;
    assert_eq!(logout.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn platform_admin_switch_requires_mfa_even_for_a_plain_tenant() {
    let (pool, app, email, identity_id) = fixture().await;
    let first = create_organization(&pool, false).await;
    let second = create_organization(&pool, false).await;
    join(&pool, first, identity_id).await;
    join(&pool, second, identity_id).await;
    sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("admin");
    let cookie = login_cookie(&app, &email).await;

    let denied = post(
        &app,
        "/v1/auth/organization",
        Some(&cookie),
        &format!(r#"{{"organization_id":"{second}"}}"#),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let (secret, _) = enroll_from_another_session(&app, &email).await;
    let step_up = post(
        &app,
        "/v1/auth/organization",
        Some(&cookie),
        &format!(r#"{{"organization_id":"{second}"}}"#),
    )
    .await;
    assert_eq!(step_up.status(), StatusCode::FORBIDDEN);
    let body: Value = serde_json::from_str(&body_of(step_up).await).expect("problem");
    assert_eq!(body["type"], "urn:neoid:step-up-required");

    let elevated = post(
        &app,
        "/v1/auth/step-up",
        Some(&cookie),
        &format!(r#"{{"code":"{}"}}"#, code_for(&secret, 1)),
    )
    .await;
    assert_eq!(elevated.status(), StatusCode::NO_CONTENT);
    let elevated = cookie_of(&elevated);
    let allowed = post(
        &app,
        "/v1/auth/organization",
        Some(&elevated),
        &format!(r#"{{"organization_id":"{second}"}}"#),
    )
    .await;
    assert_eq!(allowed.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switching_with_factor_and_aal1_requires_step_up() {
    let (pool, app, email, identity_id) = fixture().await;
    let plain = create_organization(&pool, false).await;
    join(&pool, plain, identity_id).await;
    let cookie = login_cookie(&app, &email).await;
    let (secret, _) = enroll_from_another_session(&app, &email).await;
    let protected = create_organization(&pool, true).await;
    join(&pool, protected, identity_id).await;

    let response = post(
        &app,
        "/v1/auth/organization",
        Some(&cookie),
        &format!(r#"{{"organization_id":"{protected}"}}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/problem+json")
    );
    let body: Value = serde_json::from_str(&body_of(response).await).expect("problem");
    assert_eq!(body["type"], "urn:neoid:step-up-required");

    let session = get(&app, "/v1/auth/session", &cookie).await;
    assert_eq!(session.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&body_of(session).await).expect("session");
    assert_eq!(body["organization_id"], Value::Null);
    assert_eq!(body["aal"], 1);

    // The legitimate path: verify a code and retry.
    let response = post(
        &app,
        "/v1/auth/step-up",
        Some(&cookie),
        &format!(r#"{{"code":"{}"}}"#, code_for(&secret, 1)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let elevated = cookie_of(&response);
    let response = post(
        &app,
        "/v1/auth/organization",
        Some(&elevated),
        &format!(r#"{{"organization_id":"{protected}"}}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let switched = cookie_of(&response);
    let session: Value =
        serde_json::from_str(&body_of(get(&app, "/v1/auth/session", &switched).await).await)
            .expect("json");
    assert_eq!(session["organization_id"], protected.to_string());
    assert_eq!(session["aal"], 2);
    assert_eq!(session["mfa_verification_required"], false);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn recovery_codes_can_only_be_regenerated_after_a_fresh_step_up() {
    let (pool, app, email, identity_id) = fixture().await;
    let organization = create_organization(&pool, false).await;
    join(&pool, organization, identity_id).await;
    let (secret, old_codes) = enroll_from_another_session(&app, &email).await;

    // A factor now exists, so a new login returns a challenge.
    let response = post(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let challenge: Value = serde_json::from_str(&body_of(response).await).expect("challenge");
    let challenge = challenge["challenge"].as_str().expect("challenge");
    let response = post(
        &app,
        "/v1/auth/mfa/verify",
        None,
        &format!(
            r#"{{"challenge":"{challenge}","code":"{}"}}"#,
            code_for(&secret, 1)
        ),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let elevated = cookie_of(&response);

    let response = post(&app, "/v1/auth/mfa/recovery-codes", Some(&elevated), "").await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&body_of(response).await).expect("codes");
    let new_codes: Vec<String> = body["recovery_codes"]
        .as_array()
        .expect("array")
        .iter()
        .map(|value| value.as_str().expect("code").to_owned())
        .collect();
    assert_eq!(new_codes.len(), 10);
    assert!(!old_codes.iter().any(|code| new_codes.contains(code)));

    // The step-up is consumed: a second regeneration without verifying again
    // is refused.
    let response = post(&app, "/v1/auth/mfa/recovery-codes", Some(&elevated), "").await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // An old code no longer authenticates.
    let response = post(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let challenge: Value = serde_json::from_str(&body_of(response).await).expect("challenge");
    let challenge = challenge["challenge"].as_str().expect("challenge");
    let rejected = post(
        &app,
        "/v1/auth/mfa/verify",
        None,
        &format!(r#"{{"challenge":"{challenge}","code":"{}"}}"#, old_codes[0]),
    )
    .await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);

    // A new code still works.
    let response = post(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    let challenge: Value = serde_json::from_str(&body_of(response).await).expect("challenge");
    let challenge = challenge["challenge"].as_str().expect("challenge");
    let accepted = post(
        &app,
        "/v1/auth/mfa/verify",
        None,
        &format!(r#"{{"challenge":"{challenge}","code":"{}"}}"#, new_codes[0]),
    )
    .await;
    assert_eq!(accepted.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn recovery_codes_regeneration_is_audited() {
    let (pool, app, email, identity_id) = fixture().await;
    let organization = create_organization(&pool, false).await;
    join(&pool, organization, identity_id).await;
    let (secret, _) = enroll_from_another_session(&app, &email).await;

    let response = post(
        &app,
        "/v1/auth/login",
        None,
        &format!(r#"{{"email":"{email}","password":"{PASSWORD}"}}"#),
    )
    .await;
    let challenge: Value = serde_json::from_str(&body_of(response).await).expect("challenge");
    let challenge = challenge["challenge"].as_str().expect("challenge");
    let response = post(
        &app,
        "/v1/auth/mfa/verify",
        None,
        &format!(
            r#"{{"challenge":"{challenge}","code":"{}"}}"#,
            code_for(&secret, 1)
        ),
    )
    .await;
    let elevated = cookie_of(&response);
    assert_eq!(
        post(&app, "/v1/auth/mfa/recovery-codes", Some(&elevated), "")
            .await
            .status(),
        StatusCode::OK
    );
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE actor_identity_id = $1
            AND action = 'auth.mfa.recovery_codes.regenerated'
            AND outcome = 'allowed'",
    )
    .bind(identity_id)
    .fetch_one(&pool)
    .await
    .expect("audit count");
    assert_eq!(recorded, 1);
}
