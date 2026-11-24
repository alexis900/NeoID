//! Database-backed authentication tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-authn -- --ignored`

use std::sync::{Arc, Mutex};
use std::time::Duration;

use neoid_authn::{AuthnError, AuthnService, SessionConfig, ThrottleConfig, hash_password};
use neoid_identity::{
    DiscardingMailer, EmailAddress, IdentityService, Mailer, MailerError, Registration,
};
use neoid_organizations::{
    MembershipService, NewOrganization, OrganizationPolicy, OrganizationService, Slug,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[derive(Default)]
struct ResetMailer {
    tokens: Mutex<Vec<String>>,
}

impl Mailer for ResetMailer {
    fn send_verification(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }

    fn send_password_reset(&self, _to: &str, token: &str) -> Result<(), MailerError> {
        self.tokens.lock().expect("lock").push(token.to_owned());
        Ok(())
    }
}

impl ResetMailer {
    fn last(&self) -> String {
        self.tokens
            .lock()
            .expect("lock")
            .last()
            .expect("token")
            .clone()
    }
}

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect")
}

struct Fixture {
    pool: PgPool,
    auth: AuthnService,
    mailer: Arc<ResetMailer>,
    email: EmailAddress,
    identity_id: Uuid,
}

async fn fixture(threshold: u32) -> Fixture {
    let pool = pool().await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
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
    let phc = hash_password("correct horse battery staple").expect("hash");
    sqlx::query("INSERT INTO password_credentials (identity_id, password_hash) VALUES ($1, $2)")
        .bind(identity_id)
        .bind(phc)
        .execute(&pool)
        .await
        .expect("credentials");

    let mailer = Arc::new(ResetMailer::default());
    let auth = AuthnService::new(
        pool.clone(),
        mailer.clone(),
        SessionConfig {
            idle: Duration::from_secs(60),
            absolute: Duration::from_secs(3600),
        },
        ThrottleConfig {
            account_threshold: threshold,
            ip_threshold: 100,
            window: Duration::from_secs(60),
            base_lock: Duration::from_secs(3),
            max_lock: Duration::from_secs(3),
        },
    );
    Fixture {
        pool,
        auth,
        mailer,
        email,
        identity_id,
    }
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn revoked_sessions_fail_immediately() {
    let fixture = fixture(10).await;
    let login = fixture
        .auth
        .login(&fixture.email, "correct horse battery staple", None)
        .await
        .expect("login");
    assert_eq!(
        fixture
            .auth
            .session(login.token.expose())
            .await
            .expect("session")
            .identity_id,
        fixture.identity_id
    );
    fixture
        .auth
        .logout(login.token.expose())
        .await
        .expect("logout");
    let error = fixture
        .auth
        .session(login.token.expose())
        .await
        .expect_err("revoked");
    assert!(matches!(error, AuthnError::InvalidCredentials));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn locks_after_threshold_and_recovers() {
    let fixture = fixture(2).await;
    for _ in 0..2 {
        let error = fixture
            .auth
            .login(&fixture.email, "wrong password", None)
            .await
            .expect_err("wrong");
        assert!(matches!(error, AuthnError::InvalidCredentials));
    }
    let error = fixture
        .auth
        .login(&fixture.email, "correct horse battery staple", None)
        .await
        .expect_err("locked");
    assert!(matches!(error, AuthnError::Locked(_)));

    tokio::time::sleep(Duration::from_millis(3_100)).await;
    fixture
        .auth
        .login(&fixture.email, "correct horse battery staple", None)
        .await
        .expect("unlocked");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn unknown_user_and_wrong_password_share_the_error() {
    let fixture = fixture(10).await;
    let unknown = EmailAddress::parse("nobody@example.com").expect("email");
    assert!(matches!(
        fixture
            .auth
            .login(&unknown, "whatever value here", None)
            .await
            .expect_err("unknown"),
        AuthnError::InvalidCredentials
    ));
    assert!(matches!(
        fixture
            .auth
            .login(&fixture.email, "wrong password value", None)
            .await
            .expect_err("wrong"),
        AuthnError::InvalidCredentials
    ));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reset_changes_password_and_revokes_sessions() {
    let fixture = fixture(10).await;
    let login = fixture
        .auth
        .login(&fixture.email, "correct horse battery staple", None)
        .await
        .expect("login");
    fixture
        .auth
        .request_password_reset(&fixture.email)
        .await
        .expect("request");
    let token = fixture.mailer.last();
    fixture
        .auth
        .confirm_password_reset(&token, "new correct horse battery")
        .await
        .expect("confirm");

    assert!(fixture.auth.session(login.token.expose()).await.is_err());
    fixture
        .auth
        .login(&fixture.email, "new correct horse battery", None)
        .await
        .expect("new password");

    assert!(matches!(
        fixture
            .auth
            .confirm_password_reset(&token, "another correct horse")
            .await
            .expect_err("reused"),
        AuthnError::InvalidCredentials
    ));
    let _ = fixture.pool;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switches_organization_and_rotates() {
    let fixture = fixture(10).await;
    let organizations = OrganizationService::new(fixture.pool.clone());
    let organization = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("org-{}", Uuid::now_v7())).expect("slug"),
            name: "Acme".to_owned(),
            policy: OrganizationPolicy::default(),
        })
        .await
        .expect("organization");
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(Uuid::now_v7())
    .bind(organization.id)
    .bind(fixture.identity_id)
    .execute(&fixture.pool)
    .await
    .expect("membership");

    let login = fixture
        .auth
        .login(&fixture.email, "correct horse battery staple", None)
        .await
        .expect("login");
    let rotated = fixture
        .auth
        .switch_organization(login.token.expose(), organization.id, Some("req-switch"))
        .await
        .expect("switch");

    assert!(fixture.auth.session(login.token.expose()).await.is_err());
    assert_eq!(
        fixture
            .auth
            .session(rotated.expose())
            .await
            .expect("rotated")
            .organization_id,
        Some(organization.id)
    );
    let _ = MembershipService::new(fixture.pool.clone(), Arc::new(DiscardingMailer));
}
