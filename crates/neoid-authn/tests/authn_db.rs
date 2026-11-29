//! Database-backed authentication tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-authn -- --ignored`

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use neoid_authn::{
    AuthnError, AuthnService, Login, SessionConfig, SessionToken, ThrottleConfig, hash_password,
};
use neoid_identity::{
    DiscardingMailer, EmailAddress, IdentityService, Mailer, MailerError, Registration,
};
use neoid_organizations::{
    MembershipService, NewOrganization, OrganizationPolicy, OrganizationService, Slug,
};
use sqlx::PgPool;
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[derive(Default)]
struct ResetMailer {
    tokens: Mutex<Vec<String>>,
    notices: Mutex<Vec<String>>,
}

impl Mailer for ResetMailer {
    fn send_verification(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }

    fn send_password_reset(&self, _to: &str, token: &str) -> Result<(), MailerError> {
        self.tokens.lock().expect("lock").push(token.to_owned());
        Ok(())
    }

    fn send_security_notice(
        &self,
        _to: &str,
        subject: &str,
        _body: &str,
    ) -> Result<(), MailerError> {
        self.notices.lock().expect("lock").push(subject.to_owned());
        Ok(())
    }
}

impl ResetMailer {
    fn try_last(&self) -> Option<String> {
        self.tokens.lock().expect("lock").last().cloned()
    }
}

fn token_of(login: Login) -> SessionToken {
    match login {
        Login::Session { token, .. } => token,
        Login::MfaRequired { .. } => panic!("unexpected MFA challenge"),
        Login::MfaEnrollmentRequired { .. } => panic!("unexpected MFA enrollment"),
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
            step_up: Duration::from_secs(300),
        },
        ThrottleConfig {
            account_threshold: threshold,
            ip_threshold: 5,
            window: Duration::from_secs(60),
            base_backoff: Duration::from_millis(1),
            max_backoff: Duration::from_millis(2),
            lock: Duration::from_secs(1),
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
    let login = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    assert_eq!(
        fixture
            .auth
            .session(login.expose())
            .await
            .expect("session")
            .identity_id,
        fixture.identity_id
    );
    fixture.auth.logout(login.expose()).await.expect("logout");
    let error = fixture
        .auth
        .session(login.expose())
        .await
        .expect_err("revoked");
    assert!(matches!(error, AuthnError::InvalidCredentials));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn locks_after_threshold_and_recovers() {
    let fixture = fixture(2).await;
    let error = fixture
        .auth
        .login(&fixture.email, "wrong password", None)
        .await
        .expect_err("wrong");
    assert!(matches!(error, AuthnError::InvalidCredentials));
    tokio::time::sleep(Duration::from_millis(2)).await;
    let error = fixture
        .auth
        .login(&fixture.email, "wrong password", None)
        .await
        .expect_err("wrong");
    assert!(matches!(error, AuthnError::InvalidCredentials));
    let error = fixture
        .auth
        .login(&fixture.email, "correct horse battery staple", None)
        .await
        .expect_err("locked");
    assert!(matches!(error, AuthnError::Locked(_)));

    tokio::time::sleep(Duration::from_millis(1_100)).await;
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
            .login(&unknown, "whatever value here", Some("203.0.113.1"))
            .await
            .expect_err("unknown"),
        AuthnError::InvalidCredentials
    ));
    assert!(matches!(
        fixture
            .auth
            .login(&fixture.email, "wrong password value", Some("203.0.113.2"))
            .await
            .expect_err("wrong"),
        AuthnError::InvalidCredentials
    ));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reset_changes_password_and_revokes_sessions() {
    let fixture = fixture(10).await;
    let login = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    fixture
        .auth
        .request_password_reset(&fixture.email, Some("203.0.113.5"))
        .await
        .expect("request");
    let mut token = String::new();
    for _ in 0..50 {
        if let Some(value) = fixture.mailer.try_last() {
            token = value;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!token.is_empty(), "reset email was not sent");
    fixture
        .auth
        .confirm_password_reset(&token, "new correct horse battery")
        .await
        .expect("confirm");

    assert!(fixture.auth.session(login.expose()).await.is_err());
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

    let login = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    let rotated = fixture
        .auth
        .switch_organization(login.expose(), organization.id, Some("req-switch"))
        .await
        .expect("switch");

    assert!(fixture.auth.session(login.expose()).await.is_err());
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

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn ip_throttle_does_not_lock_other_addresses() {
    let fixture = fixture(5).await;
    let attacker = "198.51.100.9";
    for index in 0..10 {
        let email = EmailAddress::parse(&format!("probe-{index}-{}@example.com", Uuid::now_v7()))
            .expect("email");
        let _ = fixture
            .auth
            .login(&email, "wrong password", Some(attacker))
            .await;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let error = fixture
        .auth
        .login(
            &fixture.email,
            "correct horse battery staple",
            Some(attacker),
        )
        .await
        .expect_err("attacking ip is locked");
    assert!(matches!(error, AuthnError::Locked(_)), "{error}");

    fixture
        .auth
        .login(
            &fixture.email,
            "correct horse battery staple",
            Some("203.0.113.44"),
        )
        .await
        .expect("other ip is not locked");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reset_requests_are_rate_limited() {
    let fixture = fixture(10).await;
    for _ in 0..8 {
        fixture
            .auth
            .request_password_reset(&fixture.email, Some("203.0.113.8"))
            .await
            .expect("request");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let sent = fixture.mailer.tokens.lock().expect("lock").len();
    assert!(sent <= 5, "reset was not throttled: {sent} emails");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn notifies_new_logins_and_password_changes() {
    let fixture = fixture(10).await;
    let password = "correct horse battery staple";
    fixture
        .auth
        .login(&fixture.email, password, Some("10.0.0.1"))
        .await
        .expect("first login");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fixture.mailer.notices.lock().expect("lock").len(), 1);

    fixture
        .auth
        .login(&fixture.email, password, Some("10.0.0.1"))
        .await
        .expect("same address");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fixture.mailer.notices.lock().expect("lock").len(), 1);

    fixture
        .auth
        .login(&fixture.email, password, Some("10.0.0.2"))
        .await
        .expect("new address");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fixture.mailer.notices.lock().expect("lock").len(), 2);

    fixture
        .auth
        .change_password(
            fixture.identity_id,
            password,
            "an unrelated long passphrase 42",
        )
        .await
        .expect("change password");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fixture.mailer.notices.lock().expect("lock").len(), 3);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn expired_sessions_and_invalid_tokens_are_rejected() {
    let fixture = fixture(10).await;
    let login = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    let session = fixture.auth.session(login.expose()).await.expect("session");
    sqlx::query("UPDATE sessions SET idle_expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(session.session_id)
        .execute(&fixture.pool)
        .await
        .expect("expire idle");
    assert!(fixture.auth.session(login.expose()).await.is_err());

    let login = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    let session = fixture.auth.session(login.expose()).await.expect("session");
    sqlx::query(
        "UPDATE sessions
            SET idle_expires_at = now() - interval '2 seconds',
                absolute_expires_at = now() - interval '1 second'
          WHERE id = $1",
    )
    .bind(session.session_id)
    .execute(&fixture.pool)
    .await
    .expect("expire absolute");
    assert!(fixture.auth.session(login.expose()).await.is_err());
    assert!(fixture.auth.session("not-a-real-token").await.is_err());
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn revokes_all_sessions() {
    let fixture = fixture(10).await;
    let first = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    let second = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    let revoked = fixture
        .auth
        .revoke_all(fixture.identity_id)
        .await
        .expect("revoke all");
    assert_eq!(revoked, 2);
    assert!(fixture.auth.session(first.expose()).await.is_err());
    assert!(fixture.auth.session(second.expose()).await.is_err());
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn expired_and_unknown_reset_tokens_are_rejected() {
    let fixture = fixture(10).await;
    let unknown = EmailAddress::parse("nobody@example.com").expect("email");
    fixture
        .auth
        .request_password_reset(&unknown, Some("203.0.113.20"))
        .await
        .expect("uniform response");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(fixture.mailer.tokens.lock().expect("lock").is_empty());

    fixture
        .auth
        .request_password_reset(&fixture.email, Some("203.0.113.21"))
        .await
        .expect("request");
    let mut token = String::new();
    for _ in 0..50 {
        if let Some(value) = fixture.mailer.try_last() {
            token = value;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!token.is_empty(), "reset email was not sent");
    sqlx::query("UPDATE email_tokens SET expires_at = now() - interval '1 minute'")
        .execute(&fixture.pool)
        .await
        .expect("expire");
    let error = fixture
        .auth
        .confirm_password_reset(&token, "another correct horse")
        .await
        .expect_err("expired token");
    assert!(matches!(error, AuthnError::InvalidCredentials));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn organization_policy_raises_password_minimum_and_tightens_sessions() {
    let fixture = fixture(10).await;
    let organizations = OrganizationService::new(fixture.pool.clone());
    let organization = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("policy-{}", Uuid::now_v7())).expect("slug"),
            name: "Policy org".to_owned(),
            policy: OrganizationPolicy {
                password_min_length: 16,
                session_idle_seconds: 300,
                session_absolute_seconds: 3600,
                ..OrganizationPolicy::default()
            },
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

    let error = fixture
        .auth
        .change_password(
            fixture.identity_id,
            "correct horse battery staple",
            "only-fifteen-ch",
        )
        .await
        .expect_err("too short for the organization");
    assert!(matches!(error, AuthnError::WeakPassword(_)), "{error}");

    fixture
        .auth
        .change_password(
            fixture.identity_id,
            "correct horse battery staple",
            "a different long passphrase",
        )
        .await
        .expect("change password");

    let login = token_of(
        fixture
            .auth
            .login(&fixture.email, "a different long passphrase", None)
            .await
            .expect("login"),
    );
    let session = fixture.auth.session(login.expose()).await.expect("session");
    let row = sqlx::query("SELECT idle_seconds, absolute_seconds FROM sessions WHERE id = $1")
        .bind(session.session_id)
        .fetch_one(&fixture.pool)
        .await
        .expect("limits");
    assert_eq!(row.try_get::<i32, _>("idle_seconds").expect("idle"), 300);
    assert_eq!(
        row.try_get::<i32, _>("absolute_seconds").expect("absolute"),
        3600
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn authentication_events_are_audited() {
    let fixture = fixture(10).await;
    let login = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE actor_identity_id = $1 AND action = 'auth.login.succeeded'
            AND outcome = 'allowed'",
    )
    .bind(fixture.identity_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert_eq!(count, 1);

    fixture.auth.logout(login.expose()).await.expect("logout");
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE actor_identity_id = $1 AND action = 'session.revoked'",
    )
    .bind(fixture.identity_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert!(count >= 1);

    let error = fixture
        .auth
        .login(&fixture.email, "wrong password value", Some("203.0.113.30"))
        .await
        .expect_err("wrong password");
    assert!(matches!(error, AuthnError::InvalidCredentials));
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
          WHERE actor_identity_id = $1 AND action = 'auth.login.failed'
            AND outcome = 'denied'",
    )
    .bind(fixture.identity_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert_eq!(count, 1);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn lists_and_revokes_individual_sessions() {
    let fixture = fixture(10).await;
    let first = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    let second = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    let first_session = fixture.auth.session(first.expose()).await.expect("session");
    let sessions = fixture
        .auth
        .sessions(fixture.identity_id)
        .await
        .expect("list");
    assert_eq!(sessions.len(), 2);
    assert!(
        sessions
            .iter()
            .any(|session| session.id == first_session.session_id)
    );

    assert!(
        fixture
            .auth
            .revoke_session(fixture.identity_id, first_session.session_id)
            .await
            .expect("revoke")
    );
    assert!(fixture.auth.session(first.expose()).await.is_err());
    assert!(fixture.auth.session(second.expose()).await.is_ok());

    assert!(
        !fixture
            .auth
            .revoke_session(fixture.identity_id, Uuid::now_v7())
            .await
            .expect("missing")
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn unknown_and_known_users_take_comparable_time() {
    let fixture = fixture(10).await;
    let unknown = EmailAddress::parse("nobody@example.com").expect("email");

    let started = Instant::now();
    let _ = fixture
        .auth
        .login(&unknown, "wrong password value", Some("198.51.100.1"))
        .await;
    let unknown_elapsed = started.elapsed();

    let started = Instant::now();
    let _ = fixture
        .auth
        .login(&fixture.email, "wrong password value", Some("198.51.100.2"))
        .await;
    let known_elapsed = started.elapsed();

    // Both paths run Argon2id; the ratio stays bounded despite scheduler noise.
    assert!(
        unknown_elapsed >= Duration::from_millis(10),
        "{unknown_elapsed:?}"
    );
    assert!(
        known_elapsed >= Duration::from_millis(10),
        "{known_elapsed:?}"
    );
    let ratio = unknown_elapsed.as_secs_f64() / known_elapsed.as_secs_f64();
    assert!(
        (0.2..=5.0).contains(&ratio),
        "unknown {unknown_elapsed:?} vs known {known_elapsed:?}"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn equal_idle_and_absolute_limits_are_accepted() {
    let fixture = fixture(10).await;
    let organizations = OrganizationService::new(fixture.pool.clone());
    let organization = organizations
        .create(NewOrganization {
            slug: Slug::parse(&format!("equal-{}", Uuid::now_v7())).expect("slug"),
            name: "Equal org".to_owned(),
            policy: OrganizationPolicy {
                session_idle_seconds: 3600,
                session_absolute_seconds: 3600,
                ..OrganizationPolicy::default()
            },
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

    let login = token_of(
        fixture
            .auth
            .login(&fixture.email, "correct horse battery staple", None)
            .await
            .expect("login"),
    );
    let session = fixture.auth.session(login.expose()).await.expect("session");
    let row = sqlx::query("SELECT idle_seconds, absolute_seconds FROM sessions WHERE id = $1")
        .bind(session.session_id)
        .fetch_one(&fixture.pool)
        .await
        .expect("limits");
    assert_eq!(row.try_get::<i32, _>("idle_seconds").expect("idle"), 3600);
    assert_eq!(
        row.try_get::<i32, _>("absolute_seconds").expect("absolute"),
        3600
    );
}
