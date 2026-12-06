//! Database-backed identity tests.
//!
//! Ignored by default; CI runs them after migrating an empty database:
//! `TEST_DATABASE_URL=... cargo test -p neoid-identity -- --ignored`.

use std::sync::{Arc, Mutex};

use neoid_identity::{
    EmailAddress, IdentityError, IdentityService, Mailer, MailerError, Registration, token,
};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[derive(Default)]
struct CapturingMailer {
    sent: Mutex<Vec<(String, String)>>,
}

impl Mailer for CapturingMailer {
    fn send_verification(&self, to: &str, token: &str) -> Result<(), MailerError> {
        self.sent
            .lock()
            .expect("mailer lock")
            .push((to.to_owned(), token.to_owned()));
        Ok(())
    }
}

impl CapturingMailer {
    fn last_token(&self) -> String {
        self.sent
            .lock()
            .expect("mailer lock")
            .last()
            .expect("a sent message")
            .1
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
        .expect("connect to PostgreSQL")
}

fn unique_email() -> EmailAddress {
    EmailAddress::parse(&format!("user-{}@example.com", Uuid::now_v7())).expect("email")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn registers_a_pending_identity_and_verifies_it() {
    let pool = pool().await;
    let mailer = Arc::new(CapturingMailer::default());
    let service = IdentityService::new(pool.clone(), mailer.clone());
    let email = unique_email();

    let identity_id = service
        .register(Registration::new(email.clone()))
        .await
        .expect("register");

    let status: String = sqlx::query_scalar("SELECT status FROM identities WHERE id = $1")
        .bind(identity_id)
        .fetch_one(&pool)
        .await
        .expect("status");
    assert_eq!(status, "pending");

    let verified = service
        .verify_email(&mailer.last_token())
        .await
        .expect("verify");
    assert_eq!(verified, identity_id);

    let (status, verified): (String, bool) = sqlx::query_as(
        "SELECT i.status, e.verified_at IS NOT NULL
           FROM identities i
           JOIN identity_emails e ON e.identity_id = i.id
          WHERE i.id = $1",
    )
    .bind(identity_id)
    .fetch_one(&pool)
    .await
    .expect("row");
    assert_eq!(status, "active");
    assert!(verified);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn rejects_a_duplicate_email() {
    let pool = pool().await;
    let mailer = Arc::new(CapturingMailer::default());
    let service = IdentityService::new(pool, mailer);
    let email = unique_email();

    service
        .register(Registration::new(email.clone()))
        .await
        .expect("first registration");
    let error = service
        .register(Registration::new(email))
        .await
        .expect_err("duplicate");
    assert!(matches!(error, IdentityError::EmailTaken), "{error}");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn rejects_token_reuse_and_expiry() {
    let pool = pool().await;
    let mailer = Arc::new(CapturingMailer::default());
    let service = IdentityService::new(pool.clone(), mailer.clone());

    service
        .register(Registration::new(unique_email()))
        .await
        .expect("register");
    let token = mailer.last_token();
    service.verify_email(&token).await.expect("first use");

    let error = service.verify_email(&token).await.expect_err("reuse");
    assert!(matches!(error, IdentityError::InvalidToken), "{error}");

    service
        .register(Registration::new(unique_email()))
        .await
        .expect("register");
    let expired = mailer.last_token();
    sqlx::query(
        "UPDATE email_tokens SET expires_at = now() - interval '1 second'
          WHERE token_hash = $1",
    )
    .bind(token::hash(&expired).as_slice())
    .execute(&pool)
    .await
    .expect("expire");

    let error = service.verify_email(&expired).await.expect_err("expired");
    assert!(matches!(error, IdentityError::InvalidToken), "{error}");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reissues_verification_for_unverified_addresses_only() {
    let pool = pool().await;
    let mailer = Arc::new(CapturingMailer::default());
    let service = IdentityService::new(pool.clone(), mailer.clone());
    let email = unique_email();

    let identity_id = service
        .register(Registration::new(email.clone()))
        .await
        .expect("register");
    let initial = mailer.sent.lock().expect("mailer lock").len();

    service
        .resend_verification(&email)
        .await
        .expect("throttled");
    assert_eq!(mailer.sent.lock().expect("mailer lock").len(), initial);

    sqlx::query(
        "UPDATE email_tokens SET created_at = now() - interval '2 minutes'
          WHERE identity_id = $1",
    )
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("backdate");

    service.resend_verification(&email).await.expect("resend");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(mailer.sent.lock().expect("mailer lock").len(), initial + 1);

    service
        .verify_email(&mailer.last_token())
        .await
        .expect("verify");

    service
        .resend_verification(&email)
        .await
        .expect("already verified");
    assert_eq!(mailer.sent.lock().expect("mailer lock").len(), initial + 1);

    service
        .resend_verification(&unique_email())
        .await
        .expect("unknown address");
    assert_eq!(mailer.sent.lock().expect("mailer lock").len(), initial + 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_resends_create_one_token() {
    let pool = pool().await;
    let mailer = Arc::new(CapturingMailer::default());
    let service = IdentityService::new(pool.clone(), mailer.clone());
    let email = unique_email();
    let identity_id = service
        .register(Registration::new(email.clone()))
        .await
        .expect("register");
    let initial = mailer.sent.lock().expect("mailer lock").len();
    sqlx::query(
        "UPDATE email_tokens SET created_at = now() - interval '2 minutes'
          WHERE identity_id = $1",
    )
    .bind(identity_id)
    .execute(&pool)
    .await
    .expect("backdate");
    let (first, second) = tokio::join!(
        service.resend_verification(&email),
        service.resend_verification(&email),
    );
    first.expect("first resend");
    second.expect("second resend");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let unused: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_tokens
          WHERE identity_id = $1 AND purpose = 'verify_email' AND used_at IS NULL",
    )
    .bind(identity_id)
    .fetch_one(&pool)
    .await
    .expect("tokens");
    assert_eq!(unused, 2, "old token plus exactly one new token");
    assert_eq!(mailer.sent.lock().expect("mailer lock").len(), initial + 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn stores_timezone_and_security_notification_preferences() {
    let pool = pool().await;
    let service = IdentityService::new(pool.clone(), Arc::new(CapturingMailer::default()));
    let identity_id = service
        .register(Registration::new(unique_email()))
        .await
        .expect("register");

    assert_eq!(
        service.timezone(identity_id).await.expect("timezone"),
        "UTC"
    );
    assert!(
        service
            .security_notifications(identity_id)
            .await
            .expect("notifications")
    );

    service
        .set_timezone(identity_id, "Europe/Madrid")
        .await
        .expect("valid timezone");
    assert_eq!(
        service.timezone(identity_id).await.expect("timezone"),
        "Europe/Madrid"
    );
    assert!(
        service
            .set_timezone(identity_id, "Mars/Olympus")
            .await
            .is_err()
    );

    service
        .set_security_notifications(identity_id, false)
        .await
        .expect("disable");
    assert!(
        !service
            .security_notifications(identity_id)
            .await
            .expect("notifications")
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn stores_rotates_and_clears_the_avatar_token() {
    let pool = pool().await;
    let service = IdentityService::new(pool.clone(), Arc::new(CapturingMailer::default()));
    let identity_id = service
        .register(Registration::new(unique_email()))
        .await
        .expect("register");

    assert_eq!(
        service.avatar_token(identity_id).await.expect("token"),
        None
    );

    let first = neoid_identity::AvatarStore::new_token().expect("token");
    let previous = service
        .set_avatar(identity_id, &first, "image/png", 128)
        .await
        .expect("set avatar");
    assert_eq!(previous, None);
    assert_eq!(
        service.avatar_token(identity_id).await.expect("token"),
        Some(first.clone())
    );
    assert!(service.avatar_token_exists(&first).await.expect("exists"));

    let second = neoid_identity::AvatarStore::new_token().expect("token");
    let previous = service
        .set_avatar(identity_id, &second, "image/webp", 256)
        .await
        .expect("replace avatar");
    assert_eq!(previous, Some(first.clone()));
    assert!(
        !service
            .avatar_token_exists(&first)
            .await
            .expect("old token")
    );
    assert!(
        service
            .avatar_token_exists(&second)
            .await
            .expect("new token")
    );

    let removed = service.clear_avatar(identity_id).await.expect("clear");
    assert_eq!(removed, Some(second.clone()));
    assert_eq!(
        service.avatar_token(identity_id).await.expect("token"),
        None
    );
    assert!(
        !service
            .avatar_token_exists(&second)
            .await
            .expect("removed token")
    );
}
