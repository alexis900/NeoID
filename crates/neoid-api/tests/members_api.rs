//! HTTP tests for the member and invitation endpoints.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api -- --ignored`

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt as _;
use neoid_api::{AppState, router};
use neoid_identity::{EmailAddress, IdentityService, Mailer, MailerError, Registration};
use neoid_organizations::{
    MembershipError, MembershipService, NewOrganization, OrganizationPolicy, OrganizationService,
    Slug,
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

async fn session(pool: &PgPool, identity_id: Uuid) -> String {
    let token = format!("session-{}", Uuid::now_v7());
    let hash = neoid_identity::token::hash(&token);
    sqlx::query(
        "INSERT INTO sessions
            (id, identity_id, token_hash, idle_expires_at, absolute_expires_at)
         VALUES ($1, $2, $3, now() + interval '1 hour', now() + interval '2 hours')",
    )
    .bind(Uuid::now_v7())
    .bind(identity_id)
    .bind(hash.as_slice())
    .execute(pool)
    .await
    .expect("session");
    format!("neoid_session={token}")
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
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(identity_id)
        .execute(&pool)
        .await
        .expect("activate");

    let first = organization(&organizations).await;
    let second = organization(&organizations).await;
    let membership_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(membership_id)
    .bind(first)
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("membership");
    grant(&pool, first, membership_id, "owner").await;
    let cookie = session(&pool, identity_id).await;

    let state = AppState::new(pool.clone(), false).with_csrf(false);
    let app = router(state);

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/organizations/{first}/members"))
                .header(header::COOKIE, cookie.clone())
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
                .header(header::COOKIE, cookie.clone())
                .header("x-request-id", "req-members-denied")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let request_id = response
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .expect("request id")
        .to_owned();

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE organization_id = $1 AND outcome = 'denied' AND request_id = $2",
    )
    .bind(second)
    .bind(request_id)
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
                .header(header::COOKIE, cookie.clone())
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
                .header(header::COOKIE, cookie.clone())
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
            .header(header::COOKIE, cookie)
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

    let invited_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE organization_id = $1 AND action = 'org.member.invited'",
    )
    .bind(first)
    .fetch_one(&pool)
    .await
    .expect("invite audit");
    assert_eq!(invited_events, 1);

    let revoked_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE organization_id = $1 AND action = 'org.invitation.revoked'",
    )
    .bind(first)
    .fetch_one(&pool)
    .await
    .expect("revoke audit");
    assert_eq!(revoked_events, 1);

    // The service is not needed directly; keep it alive to prove the mailer
    // boundary compiles against the same pool.
    let _ = membership_service;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn member_cannot_manage_invitations() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let identities = IdentityService::new(pool.clone(), Arc::new(CapturingMailer));

    let email =
        EmailAddress::parse(&format!("member-{}@example.com", Uuid::now_v7())).expect("email");
    let identity_id = identities
        .register(Registration::new(email))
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

    let organization_id = organization(&organizations).await;
    let membership_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(membership_id)
    .bind(organization_id)
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("membership");
    grant(&pool, organization_id, membership_id, "member").await;
    let cookie = session(&pool, identity_id).await;

    let app = router(AppState::new(pool.clone(), false).with_csrf(false));

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/organizations/{organization_id}/members"))
                .header(header::COOKIE, cookie.clone())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);

    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/v1/organizations/{organization_id}/invitations"))
                .header(header::COOKIE, cookie.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"email":"nobody@example.com"}"#))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = app
        .clone()
        .oneshot(
            Request::get(format!("/v1/organizations/{organization_id}/invitations"))
                .header(header::COOKIE, cookie.clone())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = app
        .oneshot(
            Request::delete(format!(
                "/v1/organizations/{organization_id}/invitations/{}",
                Uuid::now_v7()
            ))
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn accepting_an_invitation_is_audited() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let identities = IdentityService::new(pool.clone(), Arc::new(CapturingMailer));

    let email =
        EmailAddress::parse(&format!("accept-{}@example.com", Uuid::now_v7())).expect("email");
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

    let organization_id = organization(&organizations).await;
    let token = format!("invite-{}", Uuid::now_v7());
    let token_hash = neoid_identity::token::hash(&token);
    sqlx::query(
        "INSERT INTO organization_invitations
            (id, organization_id, email, email_normalized, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(days => 1))",
    )
    .bind(Uuid::now_v7())
    .bind(organization_id)
    .bind(email.original())
    .bind(email.normalized())
    .bind(token_hash.as_slice())
    .execute(&pool)
    .await
    .expect("invitation");

    let cookie = session(&pool, identity_id).await;
    let app = router(AppState::new(pool.clone(), false).with_csrf(false));
    let response = app
        .oneshot(
            Request::post(format!("/v1/invitations/{token}/accept"))
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE organization_id = $1
            AND actor_identity_id = $2
            AND action = 'org.invitation.accepted'",
    )
    .bind(organization_id)
    .bind(identity_id)
    .fetch_one(&pool)
    .await
    .expect("audit");
    assert_eq!(audited, 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switching_and_accepting_require_membership_and_matching_email() {
    let pool = pool().await;
    let organizations = OrganizationService::new(pool.clone());
    let identities = IdentityService::new(pool.clone(), Arc::new(CapturingMailer));
    let membership_service = MembershipService::new(pool.clone(), Arc::new(CapturingMailer));

    let first = organization(&organizations).await;
    let second = organization(&organizations).await;

    let invited_email =
        EmailAddress::parse(&format!("invited-{}@example.com", Uuid::now_v7())).expect("email");
    let invited_id = identities
        .register(Registration::new(invited_email.clone()))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(invited_id)
        .execute(&pool)
        .await
        .expect("verify");
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(Uuid::now_v7())
    .bind(first)
    .bind(invited_id)
    .execute(&pool)
    .await
    .expect("membership");

    let denied = membership_service
        .switch_organization(invited_id, second, None)
        .await;
    assert!(matches!(denied, Err(MembershipError::NotAMember)));

    let token = format!("invite-{}", Uuid::now_v7());
    let token_hash = neoid_identity::token::hash(&token);
    sqlx::query(
        "INSERT INTO organization_invitations
            (id, organization_id, email, email_normalized, token_hash, expires_at, invited_by)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(days => 1), $6)",
    )
    .bind(Uuid::now_v7())
    .bind(second)
    .bind(invited_email.original())
    .bind(invited_email.normalized())
    .bind(token_hash.as_slice())
    .bind(invited_id)
    .execute(&pool)
    .await
    .expect("invitation");

    let other_email =
        EmailAddress::parse(&format!("other-{}@example.com", Uuid::now_v7())).expect("email");
    let other_id = identities
        .register(Registration::new(other_email))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(other_id)
        .execute(&pool)
        .await
        .expect("verify");

    let mismatch = membership_service.accept(&token, other_id).await;
    assert!(matches!(mismatch, Err(MembershipError::EmailMismatch)));

    let accepted = membership_service.accept(&token, invited_id).await;
    accepted.expect("accepted");
    let joined: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM memberships
             WHERE organization_id = $1 AND identity_id = $2 AND status = 'active'
         )",
    )
    .bind(second)
    .bind(invited_id)
    .fetch_one(&pool)
    .await
    .expect("membership lookup");
    assert!(joined);

    let replay = membership_service.accept(&token, invited_id).await;
    assert!(matches!(
        replay,
        Err(MembershipError::InvalidInvitation | MembershipError::AlreadyMember)
    ));
}
