//! HTTP tests for the member and invitation endpoints.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api -- --ignored`

use std::sync::Arc;

use axum::body::Body;
use axum::extract::Extension;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt as _;
use neoid_api::{AppState, CurrentIdentity, router};
use neoid_identity::{EmailAddress, IdentityService, Mailer, MailerError, Registration};
use neoid_organizations::{
    MembershipService, NewOrganization, OrganizationPolicy, OrganizationService, Slug,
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

async fn organization(service: &OrganizationService) -> Uuid {
    service
        .create(NewOrganization {
            slug: Slug::parse(&format!("org-{}", Uuid::now_v7())).expect("slug"),
            name: "Acme".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect("organization")
        .id
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
#[allow(clippy::too_many_lines)]
async fn members_and_invitations_are_scoped_to_the_tenant() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let identities = IdentityService::new(pool.clone(), Arc::new(CapturingMailer));
    let membership_service = MembershipService::new(pool.clone(), Arc::new(CapturingMailer));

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

    let first = organization(&organizations).await;
    let second = organization(&organizations).await;
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(Uuid::now_v7())
    .bind(first)
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("membership");

    let state = AppState::new(pool.clone(), false);
    let app = router(state).layer(Extension(CurrentIdentity(identity_id)));

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/organizations/{first}/members"))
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
    let members: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(members.as_array().expect("array").len(), 1);
    assert_eq!(members[0]["email"], email.original());

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/organizations/{second}/members"))
                .header("x-request-id", "req-members-denied")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE organization_id = $1 AND outcome = 'denied' AND request_id = 'req-members-denied'",
    )
    .bind(second)
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audited, 1);

    let invited =
        EmailAddress::parse(&format!("invite-{}@example.com", Uuid::now_v7())).expect("email");
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/organizations/{first}/invitations"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "email": invited.original() }).to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/organizations/{first}/invitations"))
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
    let invitations: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(invitations[0]["email"], invited.original());
    let invitation_id = invitations[0]["id"].as_str().expect("id").to_owned();

    let response = app
        .oneshot(
            Request::delete(format!(
                "/v1/organizations/{first}/invitations/{invitation_id}"
            ))
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("response");
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "{}",
        String::from_utf8_lossy(&body)
    );

    // The service is not needed directly; keep it alive to prove the mailer
    // boundary compiles against the same pool.
    let _ = membership_service;
}
