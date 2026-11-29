//! HTTP tests for roles, groups, authorization middleware and last-owner rules.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api -- --ignored`

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, Response, StatusCode, header};
use http_body_util::BodyExt as _;
use neoid_admin::{AdminService, UserStatus};
use neoid_api::{AppState, router};
use neoid_authn::hash_password;
use neoid_identity::{DiscardingMailer, IdentityService, Registration};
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

async fn account(pool: &PgPool, name: &str) -> (Uuid, String) {
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email =
        neoid_identity::EmailAddress::parse(&format!("{name}-{}@example.com", Uuid::now_v7()))
            .expect("email");
    let identity_id = identities
        .register(Registration::new(email.clone()))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(identity_id)
        .execute(pool)
        .await
        .expect("verify");
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(identity_id)
        .execute(pool)
        .await
        .expect("activate");
    sqlx::query("INSERT INTO password_credentials (identity_id, password_hash) VALUES ($1, $2)")
        .bind(identity_id)
        .bind(hash_password(PASSWORD).expect("hash"))
        .execute(pool)
        .await
        .expect("password");
    (identity_id, email.normalized().to_owned())
}

async fn organization(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'Org')")
        .bind(id)
        .bind(format!("api-{id}"))
        .execute(pool)
        .await
        .expect("organization");
    id
}

async fn membership(pool: &PgPool, organization_id: Uuid, identity_id: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(id)
    .bind(organization_id)
    .bind(identity_id)
    .execute(pool)
    .await
    .expect("membership");
    id
}

async fn grant(pool: &PgPool, organization_id: Uuid, membership_id: Uuid, key: &str) {
    sqlx::query(
        "INSERT INTO membership_roles (organization_id, membership_id, role_id)
         SELECT $1, $2, id FROM roles WHERE organization_id = $1 AND key = $3",
    )
    .bind(organization_id)
    .bind(membership_id)
    .bind(key)
    .execute(pool)
    .await
    .expect("grant");
}

struct Fixture {
    pool: PgPool,
    app: Router,
    org: Uuid,
    other_org: Uuid,
    owner_id: Uuid,
    owner_membership: Uuid,
    member_id: Uuid,
    owner_email: String,
    member_email: String,
}

async fn fixture() -> Fixture {
    let pool = pool().await;
    let org = organization(&pool).await;
    let other_org = organization(&pool).await;
    let (owner_id, owner_email) = account(&pool, "owner").await;
    let (member_id, member_email) = account(&pool, "member").await;
    let owner_membership = membership(&pool, org, owner_id).await;
    let member_membership = membership(&pool, org, member_id).await;
    grant(&pool, org, owner_membership, "owner").await;
    grant(&pool, org, member_membership, "member").await;
    for identity in [owner_id, member_id] {
        sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
            .bind(identity)
            .execute(&pool)
            .await
            .expect("platform admin");
    }

    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_admin_mfa_required(false)
        .with_csrf(false);
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    Fixture {
        pool,
        app,
        org,
        other_org,
        owner_id,
        owner_membership,
        member_id,
        owner_email,
        member_email,
    }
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
        .expect("cookie")
}

async fn login(app: &Router, email: &str) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"email":"{email}","password":"{PASSWORD}"}}"#
                )))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    cookie_of(&response)
}

async fn request(
    app: &Router,
    method: &str,
    uri: &str,
    cookie: &str,
    body: Option<&str>,
) -> Response<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie);
    if body.is_some() {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    app.clone()
        .oneshot(
            builder
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_owned())))
                .expect("request"),
        )
        .await
        .expect("response")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn roles_groups_and_middleware_follow_the_permission_matrix() {
    let fixture = fixture().await;
    let owner = login(&fixture.app, &fixture.owner_email).await;
    let member = login(&fixture.app, &fixture.member_email).await;
    let base = format!("/v1/organizations/{}", fixture.org);

    let roles = request(&fixture.app, "GET", &format!("{base}/roles"), &owner, None).await;
    assert_eq!(roles.status(), StatusCode::OK);
    let roles: Value = serde_json::from_str(&body_of(roles).await).expect("roles");
    assert_eq!(roles.as_array().expect("array").len(), 3);

    // The member role can read roles but cannot manage them.
    let denied = request(
        &fixture.app,
        "POST",
        &format!("{base}/roles"),
        &member,
        Some(r#"{"key":"nope","name":"Nope","permissions":[]}"#),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let created = request(
        &fixture.app,
        "POST",
        &format!("{base}/roles"),
        &owner,
        Some(r#"{"key":"ops","name":"Ops","permissions":["org.group.manage"]}"#),
    )
    .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: Value = serde_json::from_str(&body_of(created).await).expect("role");
    let role_id = created["id"].as_str().expect("id").to_owned();

    let assigned = request(
        &fixture.app,
        "PUT",
        &format!("{base}/members/{}/roles/{role_id}", Uuid::now_v7()),
        &owner,
        None,
    )
    .await;
    assert_eq!(assigned.status(), StatusCode::NOT_FOUND);

    let member_membership: Uuid = sqlx::query_scalar(
        "SELECT id FROM memberships WHERE organization_id = $1 AND identity_id = $2",
    )
    .bind(fixture.org)
    .bind(fixture.member_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("membership");
    let assigned = request(
        &fixture.app,
        "PUT",
        &format!("{base}/members/{member_membership}/roles/{role_id}"),
        &owner,
        None,
    )
    .await;
    assert_eq!(assigned.status(), StatusCode::NO_CONTENT);

    let group = request(
        &fixture.app,
        "POST",
        &format!("{base}/groups"),
        &member,
        Some(r#"{"slug":"ops","name":"Ops"}"#),
    )
    .await;
    assert_eq!(group.status(), StatusCode::CREATED);

    let group_role = request(
        &fixture.app,
        "PUT",
        &format!("{base}/groups/{}/roles/{role_id}", Uuid::now_v7()),
        &owner,
        None,
    )
    .await;
    assert_eq!(group_role.status(), StatusCode::NOT_FOUND);

    let last_owner = request(
        &fixture.app,
        "DELETE",
        &format!(
            "{base}/members/{}/roles/{}",
            fixture.owner_membership,
            sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM roles WHERE organization_id = $1 AND key = 'owner'"
            )
            .bind(fixture.org)
            .fetch_one(&fixture.pool)
            .await
            .expect("owner role")
        ),
        &owner,
        None,
    )
    .await;
    assert_eq!(last_owner.status(), StatusCode::CONFLICT);

    let cross_tenant = request(
        &fixture.app,
        "GET",
        &format!("/v1/organizations/{}/roles", fixture.other_org),
        &owner,
        None,
    )
    .await;
    assert_eq!(cross_tenant.status(), StatusCode::NOT_FOUND);

    let suspend = request(
        &fixture.app,
        "PATCH",
        &format!("/v1/admin/users/{}", fixture.owner_id),
        &member,
        Some(r#"{"status":"suspended"}"#),
    )
    .await;
    assert_eq!(suspend.status(), StatusCode::CONFLICT);

    let denied_audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE action = 'access.denied' AND organization_id = $1",
    )
    .bind(fixture.org)
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert!(denied_audit >= 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_admin_suspensions_keep_one_owner() {
    let fixture = fixture().await;
    let member_membership: Uuid = sqlx::query_scalar(
        "SELECT id FROM memberships WHERE organization_id = $1 AND identity_id = $2",
    )
    .bind(fixture.org)
    .bind(fixture.member_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("member membership");
    grant(&fixture.pool, fixture.org, member_membership, "owner").await;
    let admin = AdminService::new(fixture.pool.clone());
    let (first, second) = tokio::join!(
        admin.set_status(
            fixture.member_id,
            fixture.owner_id,
            UserStatus::Suspended,
            None
        ),
        admin.set_status(
            fixture.owner_id,
            fixture.member_id,
            UserStatus::Suspended,
            None
        ),
    );
    let successes = usize::from(first.is_ok()) + usize::from(second.is_ok());
    assert_eq!(successes, 1, "exactly one suspension must win");
    let rejected = if first.is_err() { first } else { second };
    assert!(matches!(rejected, Err(neoid_admin::AdminError::LastOwner)));
    let owners: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT m.id)
           FROM memberships m
           JOIN identities i ON i.id = m.identity_id AND i.status = 'active'
           JOIN membership_roles mr ON mr.membership_id = m.id
           JOIN roles r ON r.id = mr.role_id
          WHERE m.organization_id = $1
            AND m.status = 'active'
            AND r.key = 'owner'",
    )
    .bind(fixture.org)
    .fetch_one(&fixture.pool)
    .await
    .expect("owners");
    assert_eq!(owners, 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn suspending_an_admin_removes_platform_privileges() {
    let fixture = fixture().await;
    AdminService::new(fixture.pool.clone())
        .set_status(
            fixture.owner_id,
            fixture.member_id,
            UserStatus::Suspended,
            None,
        )
        .await
        .expect("suspend");
    let admin: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM platform_admins WHERE identity_id = $1)")
            .bind(fixture.member_id)
            .fetch_one(&fixture.pool)
            .await
            .expect("admin");
    assert!(!admin);
    let roles: i64 =
        sqlx::query_scalar("SELECT count(*) FROM platform_role_assignments WHERE identity_id = $1")
            .bind(fixture.member_id)
            .fetch_one(&fixture.pool)
            .await
            .expect("roles");
    assert_eq!(roles, 0);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn moving_a_membership_with_roles_is_rejected_cleanly() {
    let fixture = fixture().await;
    let error = AdminService::new(fixture.pool.clone())
        .move_membership(
            fixture.owner_id,
            fixture.member_id,
            fixture.org,
            fixture.other_org,
            None,
        )
        .await
        .expect_err("attached membership");
    assert!(matches!(error, neoid_admin::AdminError::MembershipAttached));
}
