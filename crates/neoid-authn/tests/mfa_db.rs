//! Database-backed MFA tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-authn -- --ignored`

use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE32_NOPAD;
use neoid_authn::mfa::{TOTP_DIGITS, TOTP_PERIOD, code_at, time_step, unix_now};
use neoid_authn::{
    AuthnError, AuthnService, Login, MfaError, MfaService, OperatorContext, SessionConfig,
    SessionContext, ThrottleConfig, hash_password,
};
use neoid_core::MasterKeyRing;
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

async fn add_identity(pool: &PgPool) -> (EmailAddress, Uuid) {
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email = EmailAddress::parse(&format!("mfa-{}@example.com", Uuid::now_v7())).expect("email");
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
    let phc = hash_password(PASSWORD).expect("hash");
    sqlx::query("INSERT INTO password_credentials (identity_id, password_hash) VALUES ($1, $2)")
        .bind(identity_id)
        .bind(phc)
        .execute(pool)
        .await
        .expect("credentials");
    (email, identity_id)
}

async fn fixture() -> Fixture {
    let pool = pool().await;
    let (email, identity_id) = add_identity(&pool).await;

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
        MasterKeyRing::single(1, "test-master-key-for-mfa-tests"),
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
        Login::MfaEnrollmentRequired { .. } => {
            panic!("expected an MFA challenge, got an enrollment session")
        }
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
async fn enrollment_rotates_the_session_token() {
    let fixture = fixture().await;
    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let Login::Session { token, .. } = login else {
        panic!("expected a password session");
    };
    let enrollment = fixture
        .auth
        .start_mfa_enrollment(fixture.identity_id, "mfa@example.com")
        .await
        .expect("enroll");
    let (codes, next) = fixture
        .auth
        .confirm_mfa_enrollment_for_token(
            fixture.identity_id,
            enrollment.factor_id,
            &code_for(&enrollment.secret, 0),
            token.expose(),
        )
        .await
        .expect("confirm");
    assert_eq!(codes.len(), 10);
    fixture
        .auth
        .session(token.expose())
        .await
        .expect_err("old token must be invalid");
    let session = fixture
        .auth
        .session(next.expose())
        .await
        .expect("rotated token");
    assert_eq!(session.aal, 2);
    assert!(session.amr.iter().any(|method| method == "totp"));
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
        .verify_mfa(&challenge, &code_for(&secret, 0), None)
        .await
        .expect("second factor");
    let session = fixture.auth.session(token.expose()).await.expect("session");

    stale_step_up(&fixture, &session).await;
    let stale = fixture.auth.session(token.expose()).await.expect("session");
    let error = fixture
        .auth
        .disable_mfa(&stale, PASSWORD, None)
        .await
        .expect_err("stale step-up");
    assert!(matches!(error, AuthnError::StepUpRequired));

    let error = fixture
        .auth
        .disable_mfa(&session, "wrong password value", None)
        .await
        .expect_err("wrong password");
    assert!(matches!(error, AuthnError::InvalidCredentials));

    fixture
        .auth
        .disable_mfa(&session, PASSWORD, None)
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
async fn session_creation_waits_for_the_identity_lock() {
    let fixture = fixture().await;
    let (_, secret, _) = enroll(&fixture).await;
    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let challenge = challenge_of(login);
    let code = code_for(&secret, 0);

    // Simulate reset_mfa/disable_mfa: they hold FOR UPDATE on the identity
    // until the revocation sweep and the audit event commit.
    let mut transaction = fixture.pool.begin().await.expect("transaction");
    sqlx::query("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
        .bind(fixture.identity_id)
        .execute(&mut *transaction)
        .await
        .expect("identity lock");

    let blocked = tokio::time::timeout(
        Duration::from_secs(1),
        fixture.auth.verify_mfa(&challenge, &code, None),
    )
    .await;
    assert!(
        blocked.is_err(),
        "verify_mfa must wait for the identity lock before creating a session"
    );

    transaction.rollback().await.expect("release lock");
    let token = fixture
        .auth
        .verify_mfa(&challenge, &code, None)
        .await
        .expect("second factor after lock release");
    fixture.auth.session(token.expose()).await.expect("session");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reauthentication_throttle_is_per_address() {
    let fixture = fixture().await;
    for _ in 0..10 {
        let error = fixture
            .auth
            .verify_password(
                fixture.identity_id,
                "wrong password value",
                Some("10.0.0.1"),
            )
            .await
            .expect_err("wrong password");
        assert!(matches!(error, AuthnError::InvalidCredentials));
    }
    let locked = fixture
        .auth
        .verify_password(fixture.identity_id, PASSWORD, Some("10.0.0.1"))
        .await
        .expect_err("locked address");
    assert!(matches!(locked, AuthnError::Locked(_)));
    fixture
        .auth
        .verify_password(fixture.identity_id, PASSWORD, Some("10.0.0.2"))
        .await
        .expect("another address is not locked");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn unknown_email_burst_cannot_exceed_the_ip_threshold() {
    let fixture = fixture().await;
    let mut tasks = Vec::new();
    for index in 0..40 {
        let auth = fixture.auth.clone();
        let email = EmailAddress::parse(&format!("unknown-{index}@example.com")).expect("email");
        tasks.push(tokio::spawn(async move {
            auth.login(&email, "wrong password value", Some("10.9.0.6"))
                .await
        }));
    }
    let mut invalid = 0;
    let mut locked = 0;
    for task in tasks {
        match task.await.expect("join") {
            Err(AuthnError::InvalidCredentials) => invalid += 1,
            Err(AuthnError::Locked(_)) => locked += 1,
            other => panic!("unexpected result: {other:?}"),
        }
    }
    assert!(
        invalid < 20,
        "the unknown-email burst must be stopped by the IP throttle: {invalid} verified"
    );
    assert!(locked >= 20, "most of the burst must be locked");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn a_new_reset_request_invalidates_previous_tokens() {
    let fixture = fixture().await;
    fixture
        .auth
        .request_password_reset(&fixture.email, Some("10.9.0.7"))
        .await
        .expect("first reset");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    fixture
        .auth
        .request_password_reset(&fixture.email, Some("10.9.0.7"))
        .await
        .expect("second reset");
    let (unused, total): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE used_at IS NULL), count(*)
           FROM email_tokens
          WHERE identity_id = $1 AND purpose = 'reset_password'",
    )
    .bind(fixture.identity_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("tokens");
    assert_eq!(unused, 1, "only the newest reset token may remain valid");
    assert_eq!(total, 2);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_password_reset_requests_are_throttled() {
    let fixture = fixture().await;
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let auth = fixture.auth.clone();
        let email = fixture.email.clone();
        tasks.push(tokio::spawn(async move {
            auth.request_password_reset(&email, Some("10.9.0.5")).await
        }));
    }
    for task in tasks {
        task.await.expect("join").expect("reset request");
    }
    let tokens: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM email_tokens
          WHERE identity_id = $1 AND purpose = 'reset_password'",
    )
    .bind(fixture.identity_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("tokens");
    assert_eq!(tokens, 1, "only one reset request may pass the throttle");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_login_burst_cannot_exceed_the_threshold() {
    let fixture = fixture().await;
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let auth = fixture.auth.clone();
        let email = fixture.email.clone();
        tasks.push(tokio::spawn(async move {
            auth.login(&email, "wrong password value", Some("10.9.0.2"))
                .await
        }));
    }
    let mut invalid = 0;
    let mut locked = 0;
    for task in tasks {
        match task.await.expect("join") {
            Err(AuthnError::InvalidCredentials) => invalid += 1,
            Err(AuthnError::Locked(_)) => locked += 1,
            other => panic!("unexpected result: {other:?}"),
        }
    }
    assert!(
        invalid <= 10,
        "the burst must not exceed the login threshold: {invalid} verified"
    );
    assert_eq!(invalid + locked, 20);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_reauth_burst_cannot_exceed_the_threshold() {
    let fixture = fixture().await;
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let auth = fixture.auth.clone();
        let identity_id = fixture.identity_id;
        tasks.push(tokio::spawn(async move {
            auth.verify_password(identity_id, "wrong password value", Some("10.9.0.1"))
                .await
        }));
    }
    let mut invalid = 0;
    let mut locked = 0;
    for task in tasks {
        match task.await.expect("join") {
            Err(AuthnError::InvalidCredentials) => invalid += 1,
            Err(AuthnError::Locked(_)) => locked += 1,
            other => panic!("unexpected result: {other:?}"),
        }
    }
    assert_eq!(invalid, 10, "only the threshold attempts may be verified");
    assert_eq!(locked, 10, "the rest of the burst must be rejected");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn distributed_reauthentication_is_globally_throttled() {
    let fixture = fixture().await;
    for attempt in 0..100_u16 {
        let ip = format!("10.1.{}.{}", attempt / 250, attempt % 250 + 1);
        let error = fixture
            .auth
            .verify_password(fixture.identity_id, "wrong password value", Some(&ip))
            .await
            .expect_err("wrong password");
        assert!(matches!(error, AuthnError::InvalidCredentials));
    }
    let locked = fixture
        .auth
        .verify_password(fixture.identity_id, PASSWORD, Some("10.2.0.1"))
        .await
        .expect_err("global lock");
    assert!(matches!(locked, AuthnError::Locked(_)));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn password_change_attempts_are_throttled() {
    let fixture = fixture().await;
    let first = "a different long passphrase one";
    for _ in 0..10 {
        let error = fixture
            .auth
            .change_password_with_ip(
                fixture.identity_id,
                "wrong password value",
                first,
                Some("10.0.0.3"),
            )
            .await
            .expect_err("wrong password");
        assert!(matches!(error, AuthnError::InvalidCredentials));
    }
    let locked = fixture
        .auth
        .change_password_with_ip(fixture.identity_id, PASSWORD, first, Some("10.0.0.3"))
        .await
        .expect_err("locked address");
    assert!(matches!(locked, AuthnError::Locked(_)));
    fixture
        .auth
        .change_password_with_ip(
            fixture.identity_id,
            PASSWORD,
            "a different long passphrase two",
            Some("10.0.0.4"),
        )
        .await
        .expect("correct password from another address");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn login_waits_for_a_password_change_lock() {
    let fixture = fixture().await;
    let new_password = "a different long passphrase";
    let mut transaction = fixture.pool.begin().await.expect("transaction");
    sqlx::query("SELECT id FROM identities WHERE id = $1 FOR UPDATE")
        .bind(fixture.identity_id)
        .execute(&mut *transaction)
        .await
        .expect("identity lock");

    let auth = fixture.auth.clone();
    let email = fixture.email.clone();
    let login = tokio::spawn(async move { auth.login(&email, PASSWORD, None).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !login.is_finished(),
        "login must wait for the identity lock before verifying the password"
    );
    let phc = hash_password(new_password).expect("hash");
    sqlx::query("UPDATE password_credentials SET password_hash = $2 WHERE identity_id = $1")
        .bind(fixture.identity_id)
        .bind(phc)
        .execute(&mut *transaction)
        .await
        .expect("change password in the locked transaction");
    transaction.commit().await.expect("commit");

    let result = login.await.expect("join");
    assert!(
        matches!(result, Err(AuthnError::InvalidCredentials)),
        "the old password must fail after the change commits"
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    fixture
        .auth
        .login(&fixture.email, new_password, None)
        .await
        .expect("new password");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_password_changes_accept_only_one_old_password() {
    let fixture = fixture().await;
    let first_new = "a different long passphrase one";
    let second_new = "a different long passphrase two";
    let auth = fixture.auth.clone();
    let (first, second) = tokio::join!(
        auth.change_password(fixture.identity_id, PASSWORD, first_new),
        auth.change_password(fixture.identity_id, PASSWORD, second_new),
    );
    let winner = match (first.is_ok(), second.is_ok()) {
        (true, false) => first_new,
        (false, true) => second_new,
        _ => panic!("exactly one change must win"),
    };

    fixture
        .auth
        .login(&fixture.email, winner, None)
        .await
        .expect("new password");
    fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect_err("old password");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_verify_mfa_does_not_exhaust_the_pool() {
    let fixture = fixture().await;
    let (_, _, first_codes) = enroll(&fixture).await;

    let (second_email, second_id) = add_identity(&fixture.pool).await;
    let second_enrollment = fixture
        .auth
        .start_mfa_enrollment(second_id, second_email.normalized())
        .await
        .expect("second enroll");
    fixture
        .auth
        .confirm_mfa_enrollment(
            second_id,
            second_enrollment.factor_id,
            &code_for(&second_enrollment.secret, 0),
        )
        .await
        .expect("second confirm");
    sqlx::query("UPDATE totp_factors SET last_used_step = 0 WHERE id = $1")
        .bind(second_enrollment.factor_id)
        .execute(&fixture.pool)
        .await
        .expect("reset second replay state");

    let first = challenge_of(
        fixture
            .auth
            .login(&fixture.email, PASSWORD, None)
            .await
            .expect("first login"),
    );
    let second = challenge_of(
        fixture
            .auth
            .login(&second_email, PASSWORD, None)
            .await
            .expect("second login"),
    );

    // The fixture pool has two connections. Each verify_mfa must use a single
    // connection from lock to session insert, or both calls deadlock.
    let auth = fixture.auth.clone();
    let first_code = first_codes[0].clone();
    let second_code = code_for(&second_enrollment.secret, 0);
    let (first_result, second_result) = tokio::join!(
        auth.verify_mfa(&first, &first_code, None),
        auth.verify_mfa(&second, &second_code, None),
    );
    first_result.expect("first second factor");
    second_result.expect("second second factor");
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
async fn confirmation_rejects_an_invalid_code() {
    let fixture = fixture().await;
    let enrollment = fixture
        .auth
        .start_mfa_enrollment(fixture.identity_id, "mfa@example.com")
        .await
        .expect("enroll");
    let bytes = secret_bytes(&enrollment.secret);
    let far_step = time_step(unix_now(), TOTP_PERIOD) + 10;
    let invalid = code_at(&bytes, far_step, TOTP_DIGITS).expect("code");
    let error = fixture
        .auth
        .confirm_mfa_enrollment(fixture.identity_id, enrollment.factor_id, &invalid)
        .await
        .expect_err("invalid code must not confirm");
    assert!(matches!(error, AuthnError::Mfa(MfaError::InvalidCode)));
    assert!(
        !fixture
            .auth
            .mfa_status(fixture.identity_id)
            .await
            .expect("status")
            .enabled
    );

    let codes = fixture
        .auth
        .confirm_mfa_enrollment(
            fixture.identity_id,
            enrollment.factor_id,
            &code_for(&enrollment.secret, 0),
        )
        .await
        .expect("valid code confirms");
    assert_eq!(codes.len(), 10);
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn organization_requires_mfa_enrollment() {
    let fixture = fixture().await;
    let organization = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, mfa_required)
         VALUES ($1, $2, 'Requires MFA', true)",
    )
    .bind(organization)
    .bind(format!("mfa-{}", organization.simple()))
    .execute(&fixture.pool)
    .await
    .expect("organization");
    sqlx::query(
        "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
         VALUES ($1, $2, $3, 'active', now())",
    )
    .bind(Uuid::now_v7())
    .bind(organization)
    .bind(fixture.identity_id)
    .execute(&fixture.pool)
    .await
    .expect("membership");

    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let Login::MfaEnrollmentRequired { token, identity_id } = login else {
        panic!("expected an MFA enrollment session");
    };
    let context = fixture.auth.session(token.expose()).await.expect("session");
    assert!(context.mfa_enrollment_required);
    assert_eq!(context.aal, 1);
    let session_id = context.session_id;

    let enrollment = fixture
        .auth
        .start_mfa_enrollment(identity_id, "required-mfa@example.com")
        .await
        .expect("enroll");
    let codes = fixture
        .auth
        .confirm_mfa_enrollment_for_session(
            identity_id,
            enrollment.factor_id,
            &code_for(&enrollment.secret, 0),
            session_id,
        )
        .await
        .expect("confirm");
    assert_eq!(codes.len(), 10);
    let context = fixture.auth.session(token.expose()).await.expect("session");
    assert!(!context.mfa_enrollment_required);
    assert_eq!(context.aal, 2);

    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(organization)
        .execute(&fixture.pool)
        .await
        .expect("cleanup organization");
    sqlx::query("DELETE FROM identities WHERE id = $1")
        .bind(fixture.identity_id)
        .execute(&fixture.pool)
        .await
        .expect("cleanup identity");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn administrator_reset_disables_mfa_and_revokes_sessions() {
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
        .expect("session");
    assert!(
        fixture
            .auth
            .mfa_status(fixture.identity_id)
            .await
            .expect("status")
            .enabled
    );

    let actor = Uuid::now_v7();
    fixture
        .auth
        .reset_mfa(actor, fixture.identity_id, None)
        .await
        .expect("reset");
    let audited: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_events
              WHERE action = 'admin.user.mfa.reset' AND actor_identity_id = $1
         )",
    )
    .bind(actor)
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert!(audited, "the reset must be audited atomically");

    assert!(
        !fixture
            .auth
            .mfa_status(fixture.identity_id)
            .await
            .expect("status")
            .enabled
    );
    assert!(
        fixture.auth.session(token.expose()).await.is_err(),
        "the reset must revoke existing sessions"
    );
}

async fn session_after_enrollment(fixture: &Fixture, secret: &str) -> String {
    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let challenge = challenge_of(login);
    fixture
        .auth
        .verify_mfa(&challenge, &code_for(secret, 1), None)
        .await
        .expect("session")
        .expose()
        .to_owned()
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reset_mfa_rolls_back_when_auditing_fails() {
    let fixture = fixture().await;
    let (_, secret, _) = enroll(&fixture).await;
    let token = session_after_enrollment(&fixture, &secret).await;
    let actor = Uuid::now_v7();
    let suffix = fixture.identity_id.simple();
    let function = format!("neoid_fail_audit_{suffix}");
    sqlx::query(&format!(
        "CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'forced audit failure'; END $$"
    ))
    .execute(&fixture.pool)
    .await
    .expect("function");
    sqlx::query(&format!(
        "CREATE TRIGGER neoid_fail_audit_{suffix}
         BEFORE INSERT ON audit_events
         FOR EACH ROW WHEN (NEW.action = 'admin.user.mfa.reset'
                            AND NEW.metadata->>'user_id' = '{}')
         EXECUTE FUNCTION {function}()",
        fixture.identity_id
    ))
    .execute(&fixture.pool)
    .await
    .expect("trigger");

    let result = fixture
        .auth
        .reset_mfa(actor, fixture.identity_id, None)
        .await;
    assert!(result.is_err(), "audit failure must fail the reset");
    assert!(
        fixture
            .auth
            .mfa_status(fixture.identity_id)
            .await
            .expect("status")
            .enabled,
        "the factor must remain enabled"
    );
    assert!(
        fixture.auth.session(&token).await.is_ok(),
        "sessions must remain valid"
    );
    let codes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE identity_id = $1")
            .bind(fixture.identity_id)
            .fetch_one(&fixture.pool)
            .await
            .expect("codes");
    assert!(codes > 0, "recovery codes must remain");

    sqlx::query(&format!(
        "DROP TRIGGER neoid_fail_audit_{suffix} ON audit_events"
    ))
    .execute(&fixture.pool)
    .await
    .expect("drop trigger");
    sqlx::query(&format!("DROP FUNCTION {function}()"))
        .execute(&fixture.pool)
        .await
        .expect("drop function");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reset_mfa_rolls_back_when_session_revocation_fails() {
    let fixture = fixture().await;
    let (_, secret, _) = enroll(&fixture).await;
    let token = session_after_enrollment(&fixture, &secret).await;
    let actor = Uuid::now_v7();
    let suffix = fixture.identity_id.simple();
    let function = format!("neoid_fail_revoke_{suffix}");
    sqlx::query(&format!(
        "CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'forced revoke failure'; END $$"
    ))
    .execute(&fixture.pool)
    .await
    .expect("function");
    sqlx::query(&format!(
        "CREATE TRIGGER neoid_fail_revoke_{suffix}
         BEFORE UPDATE ON sessions
         FOR EACH ROW WHEN (NEW.identity_id = '{}'
                            AND NEW.revoke_reason = 'admin mfa reset')
         EXECUTE FUNCTION {function}()",
        fixture.identity_id
    ))
    .execute(&fixture.pool)
    .await
    .expect("trigger");

    let result = fixture
        .auth
        .reset_mfa(actor, fixture.identity_id, None)
        .await;
    assert!(result.is_err(), "revocation failure must fail the reset");
    assert!(
        fixture
            .auth
            .mfa_status(fixture.identity_id)
            .await
            .expect("status")
            .enabled,
        "the factor must remain enabled"
    );
    assert!(
        fixture.auth.session(&token).await.is_ok(),
        "sessions must remain valid"
    );

    sqlx::query(&format!(
        "DROP TRIGGER neoid_fail_revoke_{suffix} ON sessions"
    ))
    .execute(&fixture.pool)
    .await
    .expect("drop trigger");
    sqlx::query(&format!("DROP FUNCTION {function}()"))
        .execute(&fixture.pool)
        .await
        .expect("drop function");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn enrollment_rolls_back_when_the_session_cannot_be_upgraded() {
    let fixture = fixture().await;
    let enrollment = fixture
        .auth
        .start_mfa_enrollment(fixture.identity_id, "rollback@example.com")
        .await
        .expect("enroll");
    let result = fixture
        .auth
        .confirm_mfa_enrollment_for_session(
            fixture.identity_id,
            enrollment.factor_id,
            &code_for(&enrollment.secret, 0),
            Uuid::now_v7(),
        )
        .await;
    assert!(matches!(result, Err(AuthnError::NotFound)));
    assert!(
        !fixture
            .auth
            .mfa_status(fixture.identity_id)
            .await
            .expect("status")
            .enabled,
        "a failed session upgrade must not confirm the factor"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn reset_mfa_rejects_unknown_or_self() {
    let fixture = fixture().await;
    let actor = Uuid::now_v7();
    assert!(matches!(
        fixture.auth.reset_mfa(actor, Uuid::now_v7(), None).await,
        Err(AuthnError::NotFound)
    ));
    assert!(matches!(
        fixture
            .auth
            .reset_mfa(fixture.identity_id, fixture.identity_id, None)
            .await,
        Err(AuthnError::Conflict)
    ));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn mfa_login_throttling_spans_challenges() {
    let fixture = fixture().await;
    let (_, _, _) = enroll(&fixture).await;

    let mut locked = false;
    for _ in 0..12 {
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
        if matches!(error, AuthnError::Mfa(MfaError::Locked(_))) {
            locked = true;
            break;
        }
        assert!(matches!(error, AuthnError::Mfa(MfaError::InvalidCode)));
    }
    assert!(locked, "the account must lock within 12 attempts");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn operator_cli_reset_disables_mfa_and_audits_without_actor() {
    let fixture = fixture().await;
    let (_, secret, _) = enroll(&fixture).await;
    let token = session_after_enrollment(&fixture, &secret).await;

    let context = OperatorContext {
        host: "test-host",
        environment: "test",
        reason: "regression test",
        request_id: "00000000-0000-0000-0000-000000000002",
    };
    let revoked = neoid_authn::reset_mfa_for_operator(
        fixture.pool.clone(),
        MasterKeyRing::single(1, "test-master-key-for-mfa-tests"),
        fixture.identity_id,
        &context,
    )
    .await
    .expect("operator reset");

    assert!(revoked >= 1);
    assert!(
        !fixture
            .auth
            .mfa_status(fixture.identity_id)
            .await
            .expect("status")
            .enabled
    );
    assert!(
        fixture.auth.session(&token).await.is_err(),
        "the operator reset must revoke every session"
    );
    let audited: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_events
              WHERE action = 'admin.user.mfa.reset'
                AND actor_identity_id IS NULL
                AND metadata->>'operator' = 'cli'
                AND metadata->>'operator_identity_id' IS NULL
                AND metadata->>'host' = 'test-host'
                AND metadata->>'environment' = 'test'
                AND metadata->>'reason' = 'regression test'
                AND metadata->>'operation_id' = '00000000-0000-0000-0000-000000000002'
                AND metadata->>'result' = 'completed'
                AND metadata->>'user_id' = $1
         )",
    )
    .bind(fixture.identity_id.to_string())
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert!(audited, "the CLI reset must be auditable");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn operator_cli_reset_rejects_an_unknown_identity() {
    let fixture = fixture().await;
    let context = OperatorContext {
        host: "test-host",
        environment: "test",
        reason: "regression test",
        request_id: "00000000-0000-0000-0000-000000000003",
    };
    let result = neoid_authn::reset_mfa_for_operator(
        fixture.pool.clone(),
        MasterKeyRing::single(1, "test-master-key-for-mfa-tests"),
        Uuid::now_v7(),
        &context,
    )
    .await;
    assert!(matches!(result, Err(AuthnError::NotFound)));
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn expired_sessions_emit_an_audit_event() {
    let fixture = fixture().await;
    let login = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login");
    let Login::Session { token, .. } = login else {
        panic!("expected a session");
    };
    sqlx::query(
        "UPDATE sessions SET idle_expires_at = now() - interval '1 minute' WHERE token_hash = $1",
    )
    .bind(neoid_identity::token::hash(token.expose()).as_slice())
    .execute(&fixture.pool)
    .await
    .expect("expire");
    fixture
        .auth
        .session(token.expose())
        .await
        .expect_err("expired session");
    let audited: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_events
                         WHERE action = 'session.expired' AND actor_identity_id = $1)",
    )
    .bind(fixture.identity_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert!(audited);
}
