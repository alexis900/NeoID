//! Database-backed MFA tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-authn -- --ignored`

use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE32_NOPAD;
use neoid_authn::mfa::{TOTP_DIGITS, TOTP_PERIOD, code_at, time_step, unix_now};
use neoid_authn::{
    AuthnError, AuthnService, Login, MfaError, MfaService, SessionConfig, SessionContext,
    ThrottleConfig, hash_password,
};
use neoid_identity::{DiscardingMailer, EmailAddress, IdentityService, Registration};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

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
    email: EmailAddress,
    identity_id: Uuid,
}

const PASSWORD: &str = "correct horse battery staple";

async fn fixture() -> Fixture {
    let pool = pool().await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email = EmailAddress::parse(&format!("mfa-{}@example.com", Uuid::now_v7())).expect("email");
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
    let phc = hash_password(PASSWORD).expect("hash");
    sqlx::query("INSERT INTO password_credentials (identity_id, password_hash) VALUES ($1, $2)")
        .bind(identity_id)
        .bind(phc)
        .execute(&pool)
        .await
        .expect("credentials");

    let auth = AuthnService::new(
        pool.clone(),
        Arc::new(DiscardingMailer),
        SessionConfig {
            idle: Duration::from_secs(3600),
            absolute: Duration::from_secs(7200),
            step_up: Duration::from_secs(300),
        },
        ThrottleConfig::default(),
    )
    .with_mfa(MfaService::new(
        pool.clone(),
        "test-master-key-for-mfa-tests",
    ));
    Fixture {
        pool,
        auth,
        email,
        identity_id,
    }
}

fn secret_bytes(secret: &str) -> Vec<u8> {
    BASE32_NOPAD
        .decode(secret.as_bytes())
        .expect("base32 secret")
}

fn code_for(secret: &str, offset: u64) -> String {
    let step = time_step(unix_now(), TOTP_PERIOD) + offset;
    code_at(&secret_bytes(secret), step, TOTP_DIGITS).expect("code")
}

fn challenge_of(login: Login) -> String {
    match login {
        Login::MfaRequired { challenge, .. } => challenge,
        Login::Session { .. } => panic!("expected an MFA challenge, got a session"),
    }
}

async fn enroll(fixture: &Fixture) -> (Uuid, String, Vec<String>) {
    let enrollment = fixture
        .auth
        .start_mfa_enrollment(fixture.identity_id, "mfa@example.com")
        .await
        .expect("enroll");
    let codes = fixture
        .auth
        .confirm_mfa_enrollment(
            fixture.identity_id,
            enrollment.factor_id,
            &code_for(&enrollment.secret, 0),
        )
        .await
        .expect("confirm");
    // Start every scenario from a factor that has not consumed a step, so a
    // code generated near a 30-second boundary is not mistaken for a replay.
    sqlx::query("UPDATE totp_factors SET last_used_step = 0 WHERE id = $1")
        .bind(enrollment.factor_id)
        .execute(&fixture.pool)
        .await
        .expect("reset replay state");
    (enrollment.factor_id, enrollment.secret, codes)
}

async fn stale_step_up(fixture: &Fixture, session: &SessionContext) {
    sqlx::query("UPDATE sessions SET step_up_at = now() - interval '10 minutes' WHERE id = $1")
        .bind(session.session_id)
        .execute(&fixture.pool)
        .await
        .expect("age the step-up");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn enrollment_forces_second_factor_and_totp_is_single_use() {
    let fixture = fixture().await;
    let (_, secret, codes) = enroll(&fixture).await;
    assert_eq!(codes.len(), 10);
    assert_eq!(
        fixture
            .auth
            .mfa_status(fixture.identity_id)
            .await
            .expect("status")
            .recovery_remaining,
        10
    );

    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let challenge = challenge_of(login);

    let token = fixture
        .auth
        .verify_mfa(&challenge, &code_for(&secret, 1), None)
        .await
        .expect("second factor");
    let session = fixture.auth.session(token.expose()).await.expect("session");
    assert_eq!(session.aal, 2);
    assert!(session.amr.iter().any(|method| method == "totp"));

    let error = fixture
        .auth
        .step_up(token.expose(), &code_for(&secret, 1), None)
        .await
        .expect_err("replayed code");
    assert!(
        matches!(error, AuthnError::Mfa(MfaError::Replayed)),
        "{error}"
    );

    let error = fixture
        .auth
        .verify_mfa(&challenge, &code_for(&secret, 1), None)
        .await
        .expect_err("consumed challenge");
    assert!(matches!(error, AuthnError::Mfa(MfaError::InvalidCode)));
    let _ = fixture.pool;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn recovery_codes_are_single_use() {
    let fixture = fixture().await;
    let (_, _, codes) = enroll(&fixture).await;
    assert_eq!(codes.len(), 10);

    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let challenge = challenge_of(login);
    let token = fixture
        .auth
        .verify_mfa(&challenge, &codes[0], None)
        .await
        .expect("recovery login");
    let session = fixture.auth.session(token.expose()).await.expect("session");
    assert!(session.amr.iter().any(|method| method == "recovery"));
    assert_eq!(session.aal, 2);

    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let challenge = challenge_of(login);
    let error = fixture
        .auth
        .verify_mfa(&challenge, &codes[0], None)
        .await
        .expect_err("reused recovery code");
    assert!(matches!(error, AuthnError::Mfa(MfaError::InvalidCode)));

    // A different recovery code still works.
    fixture
        .auth
        .verify_mfa(&challenge, &codes[1], None)
        .await
        .expect("second recovery code");
    let status = fixture
        .auth
        .mfa_status(fixture.identity_id)
        .await
        .expect("status");
    assert_eq!(status.recovery_remaining, 8);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn step_up_is_required_and_expires() {
    let fixture = fixture().await;
    let (_, secret, _) = enroll(&fixture).await;

    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let challenge = challenge_of(login);
    let token = fixture
        .auth
        .verify_mfa(&challenge, &code_for(&secret, 1), None)
        .await
        .expect("second factor");
    let session = fixture.auth.session(token.expose()).await.expect("session");
    assert!(session.step_up_fresh);
    fixture.auth.require_step_up(&session).await.expect("fresh");

    stale_step_up(&fixture, &session).await;
    let stale = fixture.auth.session(token.expose()).await.expect("session");
    assert!(!stale.step_up_fresh);
    let error = fixture
        .auth
        .require_step_up(&stale)
        .await
        .expect_err("stale step-up");
    assert!(matches!(error, AuthnError::StepUpRequired));

    // Simulate a factor last used in an earlier time step, so the current
    // code is both fresh and valid.
    sqlx::query("UPDATE totp_factors SET last_used_step = 0 WHERE identity_id = $1")
        .bind(fixture.identity_id)
        .execute(&fixture.pool)
        .await
        .expect("reset replay state");
    let rotated = fixture
        .auth
        .step_up(token.expose(), &code_for(&secret, 0), None)
        .await
        .expect("step up");
    let elevated = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("session");
    assert!(elevated.step_up_fresh);
    fixture
        .auth
        .require_step_up(&elevated)
        .await
        .expect("elevated");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn disabling_requires_password_and_step_up() {
    let fixture = fixture().await;
    let (_, secret, _) = enroll(&fixture).await;

    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let challenge = challenge_of(login);
    let token = fixture
        .auth
        .verify_mfa(&challenge, &code_for(&secret, 1), None)
        .await
        .expect("second factor");
    let session = fixture.auth.session(token.expose()).await.expect("session");

    stale_step_up(&fixture, &session).await;
    let stale = fixture.auth.session(token.expose()).await.expect("session");
    let error = fixture
        .auth
        .disable_mfa(&stale, PASSWORD)
        .await
        .expect_err("stale step-up");
    assert!(matches!(error, AuthnError::StepUpRequired));

    let error = fixture
        .auth
        .disable_mfa(&session, "wrong password value")
        .await
        .expect_err("wrong password");
    assert!(matches!(error, AuthnError::InvalidCredentials));

    fixture
        .auth
        .disable_mfa(&session, PASSWORD)
        .await
        .expect("disable");
    let status = fixture
        .auth
        .mfa_status(fixture.identity_id)
        .await
        .expect("status");
    assert!(!status.enabled);
    assert_eq!(status.recovery_remaining, 0);

    fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("password-only login");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn expired_and_unknown_challenges_are_rejected() {
    let fixture = fixture().await;
    let (_, _, _) = enroll(&fixture).await;
    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let challenge = challenge_of(login);
    sqlx::query("UPDATE mfa_challenges SET expires_at = now() - interval '1 minute'")
        .execute(&fixture.pool)
        .await
        .expect("expire");
    let error = fixture
        .auth
        .verify_mfa(&challenge, "000000", None)
        .await
        .expect_err("expired");
    assert!(matches!(error, AuthnError::Mfa(MfaError::InvalidCode)));

    let error = fixture
        .auth
        .verify_mfa("not-a-challenge", "000000", None)
        .await
        .expect_err("unknown");
    assert!(matches!(error, AuthnError::Mfa(MfaError::InvalidCode)));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn mfa_login_throttling_spans_challenges() {
    let fixture = fixture().await;
    let (_, _, _) = enroll(&fixture).await;

    for _ in 0..10 {
        let login = fixture
            .auth
            .login(&fixture.email, PASSWORD, None)
            .await
            .expect("login");
        let challenge = challenge_of(login);
        let error = fixture
            .auth
            .verify_mfa(&challenge, "not-a-code", None)
            .await
            .expect_err("invalid code");
        assert!(matches!(error, AuthnError::Mfa(MfaError::InvalidCode)));
    }

    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let challenge = challenge_of(login);
    let error = fixture
        .auth
        .verify_mfa(&challenge, "not-a-code", None)
        .await
        .expect_err("account locked");
    assert!(matches!(error, AuthnError::Mfa(MfaError::Locked(_))));
}
