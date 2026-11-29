//! Tenant extractor tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api -- --ignored`

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get;
use http_body_util::BodyExt as _;
use neoid_api::AppState;
use neoid_authn::{SessionConfig, SessionLimits, SessionService};
use neoid_identity::{EmailAddress, IdentityService, Mailer, MailerError, Registration};
use neoid_organizations::{
    NewOrganization, OrganizationPolicy, OrganizationService, Slug, TenantScope,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt as _;
use uuid::Uuid;

#[derive(Default)]
struct CapturingMailer;

impl Mailer for CapturingMailer {
    fn send_verification(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }
}

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect to PostgreSQL")
}

async fn probe(scope: TenantScope) -> String {
    scope.organization_id().to_string()
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn extracts_the_scope_and_denies_foreign_tenants() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let identities = IdentityService::new(pool.clone(), Arc::new(CapturingMailer));

    let email =
        EmailAddress::parse(&format!("user-{}@example.com", Uuid::now_v7())).expect("email");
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

    let organization = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("org-{}", Uuid::now_v7())).expect("slug"),
            name: "Acme".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect("organization");
    let foreign = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("org-{}", Uuid::now_v7())).expect("slug"),
            name: "Other".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect("organization");

    // The test inserts an active membership directly; accepting invitations is
    // covered by the organizations integration tests.
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(Uuid::now_v7())
    .bind(organization.id)
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("membership");

    let config = SessionConfig::default();
    let limits = SessionLimits::from_config(&config);
    let sessions = SessionService::new(pool.clone(), config);
    let token = sessions
        .create_authenticated(identity_id, None, None, &["pwd"], 1, limits, false)
        .await
        .expect("session");
    let cookie = format!("neoid_session={}", token.expose());

    let state = AppState::new(pool.clone(), false).with_csrf(false);
    let app = Router::new()
        .route("/organizations/{organization_id}/probe", get(probe))
        .with_state(state);

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/organizations/{}/probe", organization.id))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(String::from_utf8_lossy(&body), organization.id.to_string());

    let response = app
        .oneshot(
            Request::get(format!("/organizations/{}/probe", foreign.id))
                .header(header::COOKIE, &cookie)
                .header("x-request-id", "req-api-denied")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/problem+json")
    );

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE organization_id = $1 AND outcome = 'denied'",
    )
    .bind(foreign.id)
    .fetch_one(&pool)
    .await
    .expect("audit count");
    let request_id: Option<String> = sqlx::query_scalar(
        "SELECT request_id FROM audit_events
          WHERE organization_id = $1 AND outcome = 'denied'
          ORDER BY occurred_at DESC LIMIT 1",
    )
    .bind(foreign.id)
    .fetch_one(&pool)
    .await
    .expect("audit request id");
    assert_eq!(audited, 1);
    assert!(request_id.is_some_and(|value| !value.is_empty()));
}
