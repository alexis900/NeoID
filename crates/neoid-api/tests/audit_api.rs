//! HTTP tests for audit query and export.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api --test audit_api -- --ignored`

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt as _;
use neoid_api::{AppState, router};
use neoid_audit::AuditService;
use neoid_identity::{DiscardingMailer, EmailAddress, IdentityService, Registration};
use neoid_organizations::{NewOrganization, OrganizationPolicy, OrganizationService, Slug};
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;
use uuid::Uuid;

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect")
}

async fn identity(
    pool: &PgPool,
    identities: &IdentityService,
    organizations: &OrganizationService,
    create_organization: bool,
) -> (Uuid, Option<Uuid>) {
    let email =
        EmailAddress::parse(&format!("audit-{}@example.com", Uuid::now_v7())).expect("email");
    let identity_id = identities
        .register(Registration::new(email))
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
    if !create_organization {
        return (identity_id, None);
    }
    let organization = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("audit-{}", Uuid::now_v7().simple())).expect("slug"),
            name: "Audit".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect("organization");
    let membership_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(membership_id)
    .bind(organization.id)
    .bind(identity_id)
    .execute(pool)
    .await
    .expect("membership");
    sqlx::query(
        "INSERT INTO membership_roles (organization_id, membership_id, role_id)
         SELECT $1, $2, id FROM roles WHERE organization_id = $1 AND key = 'owner'",
    )
    .bind(organization.id)
    .bind(membership_id)
    .execute(pool)
    .await
    .expect("role");
    (identity_id, Some(organization.id))
}

async fn session(pool: &PgPool, identity_id: Uuid, organization_id: Option<Uuid>) -> String {
    let token = format!("session-{}", Uuid::now_v7());
    let hash = neoid_identity::token::hash(&token);
    sqlx::query(
        "INSERT INTO sessions
            (id, identity_id, organization_id, token_hash, idle_expires_at, absolute_expires_at)
         VALUES ($1, $2, $3, $4, now() + interval '1 hour', now() + interval '2 hours')",
    )
    .bind(Uuid::now_v7())
    .bind(identity_id)
    .bind(organization_id)
    .bind(hash.as_slice())
    .execute(pool)
    .await
    .expect("session");
    format!("neoid_session={token}")
}

async fn body_of(response: axum::response::Response<Body>) -> String {
    String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn lists_filters_and_exports_audit_with_tenant_isolation() {
    let pool = pool().await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let organizations = OrganizationService::new(pool.clone());
    let (identity_id, organization_id) = identity(&pool, &identities, &organizations, true).await;
    let organization_id = organization_id.expect("organization");
    let (other_identity, other_organization) =
        identity(&pool, &identities, &organizations, true).await;
    let other_organization = other_organization.expect("organization");
    let audit = AuditService::new(pool.clone());
    for index in 0..3 {
        audit
            .record_allowed(
                Some(identity_id),
                Some(organization_id),
                "test.audit.allowed",
                Some(&format!("res-{index}")),
                Some(&format!("req-{index}")),
            )
            .await
            .expect("audit");
    }
    audit
        .record_denied(
            Some(identity_id),
            Some(organization_id),
            "test.audit.denied",
            Some("res-denied"),
            None,
        )
        .await
        .expect("audit");
    audit
        .record_allowed(
            Some(other_identity),
            Some(other_organization),
            "test.audit.other",
            Some("res-other"),
            None,
        )
        .await
        .expect("audit");

    let state = AppState::with_mailer(pool.clone(), false, Arc::new(DiscardingMailer))
        .with_admin_mfa_required(false)
        .with_csrf(false);
    let app = router(state).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        4000,
    )))));
    let cookie = session(&pool, identity_id, Some(organization_id)).await;

    let response = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/v1/organizations/{organization_id}/audit?action=test.audit.allowed&limit=2"
            ))
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&body_of(response).await).expect("json");
    assert_eq!(body["events"].as_array().expect("events").len(), 2);
    assert!(body["next_cursor"].as_i64().is_some());
    let cursor = body["next_cursor"].as_i64().expect("cursor");
    let response = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/v1/organizations/{organization_id}/audit?action=test.audit.allowed&limit=2&before={cursor}"
            ))
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("response");
    let body: Value = serde_json::from_str(&body_of(response).await).expect("json");
    assert_eq!(body["events"].as_array().expect("events").len(), 1);

    let response = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/v1/organizations/{organization_id}/audit/export?action=test.audit.allowed&format=csv"
            ))
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/csv"))
    );
    let csv = body_of(response).await;
    assert!(csv.starts_with("id,occurred_at"));
    assert_eq!(csv.matches("test.audit.allowed").count(), 3);

    let cross = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/organizations/{organization_id}/audit"))
                .header(
                    header::COOKIE,
                    session(&pool, other_identity, Some(other_organization)).await,
                )
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(cross.status(), StatusCode::NOT_FOUND);

    let forbidden = app
        .clone()
        .oneshot(
            Request::get("/v1/admin/audit")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    sqlx::query("INSERT INTO platform_admins (identity_id) VALUES ($1)")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("admin");
    let platform = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/admin/audit?organization={organization_id}"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(platform.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&body_of(platform).await).expect("json");
    assert!(
        body["events"]
            .as_array()
            .expect("events")
            .iter()
            .all(|event| event["organization_id"] == organization_id.to_string())
    );
}
