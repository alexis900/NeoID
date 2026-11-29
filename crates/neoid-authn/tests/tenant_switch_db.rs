//! Database-backed organization-switch MFA tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-authn --test tenant_switch_db -- --ignored`

use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE32_NOPAD;
use neoid_authn::mfa::{TOTP_DIGITS, TOTP_PERIOD, code_at, time_step, unix_now};
use neoid_authn::{
    AuthnError, AuthnService, Login, MfaRequirement, MfaService, SessionConfig, SessionService,
    ThrottleConfig, hash_password,
};
use neoid_core::MasterKeyRing;
use neoid_identity::{DiscardingMailer, EmailAddress, IdentityService, Registration};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(8)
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

async fn fixture() -> Fixture {
    let pool = pool().await;
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email =
        EmailAddress::parse(&format!("switch-{}@example.com", Uuid::now_v7())).expect("email");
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
    sqlx::query("INSERT INTO password_credentials (identity_id, password_hash) VALUES ($1, $2)")
        .bind(identity_id)
        .bind(hash_password(PASSWORD).expect("hash"))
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
        MasterKeyRing::single(1, "test-master-key-for-tenant-switch"),
    ));
    Fixture {
        pool,
        auth,
        email,
        identity_id,
    }
}

impl Fixture {
    async fn organization(&self, mfa_required: bool) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organizations
                (id, slug, name, mfa_required, session_idle_seconds, session_absolute_seconds)
             VALUES ($1, $2, 'Switch test', $3, 3600, 7200)",
        )
        .bind(id)
        .bind(format!("switch-{}", id.simple()))
        .bind(mfa_required)
        .execute(&self.pool)
        .await
        .expect("organization");
        id
    }

    async fn organization_with_limits(&self, idle: i32, absolute: i32) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO organizations
                (id, slug, name, mfa_required, session_idle_seconds, session_absolute_seconds)
             VALUES ($1, $2, 'Switch limits', false, $3, $4)",
        )
        .bind(id)
        .bind(format!("switch-{}", id.simple()))
        .bind(idle)
        .bind(absolute)
        .execute(&self.pool)
        .await
        .expect("organization");
        id
    }

    async fn join(&self, organization_id: Uuid) {
        sqlx::query(
            "INSERT INTO memberships (id, organization_id, identity_id, status, joined_at)
             VALUES ($1, $2, $3, 'active', now())",
        )
        .bind(Uuid::now_v7())
        .bind(organization_id)
        .bind(self.identity_id)
        .execute(&self.pool)
        .await
        .expect("membership");
    }

    async fn login(&self) -> String {
        match self
            .auth
            .login(&self.email, PASSWORD, None)
            .await
            .expect("login")
        {
            Login::Session { token, .. } => token.expose().to_owned(),
            other => panic!("expected a session, got {other:?}"),
        }
    }

    async fn enroll_factor(&self) -> (Uuid, String) {
        let enrollment = self
            .auth
            .start_mfa_enrollment(self.identity_id, "switch@example.com")
            .await
            .expect("enroll");
        let code = code_for(&enrollment.secret, 0);
        self.auth
            .confirm_mfa_enrollment(self.identity_id, enrollment.factor_id, &code)
            .await
            .expect("confirm");
        sqlx::query("UPDATE totp_factors SET last_used_step = 0 WHERE id = $1")
            .bind(enrollment.factor_id)
            .execute(&self.pool)
            .await
            .expect("reset replay state");
        (enrollment.factor_id, enrollment.secret)
    }

    async fn login_with_factor(&self, secret: &str) -> String {
        let Login::MfaRequired { challenge, .. } = self
            .auth
            .login(&self.email, PASSWORD, None)
            .await
            .expect("login")
        else {
            panic!("expected an MFA challenge");
        };
        self.auth
            .verify_mfa(&challenge, &code_for(secret, 1), None)
            .await
            .expect("verify")
            .expose()
            .to_owned()
    }

    async fn cleanup(self) {
        sqlx::query("DELETE FROM identities WHERE id = $1")
            .bind(self.identity_id)
            .execute(&self.pool)
            .await
            .expect("cleanup identity");
    }
}

fn code_for(secret: &str, offset: u64) -> String {
    let bytes = BASE32_NOPAD.decode(secret.as_bytes()).expect("base32");
    let step = time_step(unix_now(), TOTP_PERIOD) + offset;
    code_at(&bytes, step, TOTP_DIGITS).expect("code")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switch_to_non_mfa_tenant_keeps_the_session_unrestricted() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let target = fixture.organization(false).await;
    fixture.join(target).await;

    let rotated = fixture
        .auth
        .switch_organization(&token, target, None)
        .await
        .expect("switch");
    let context = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("session");
    assert_eq!(context.organization_id, Some(target));
    assert_eq!(context.aal, 1);
    assert!(!context.mfa_enrollment_required);
    assert!(!context.mfa_verification_required);
    assert!(
        fixture.auth.session(&token).await.is_err(),
        "the previous token must be invalidated"
    );
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switch_to_mfa_tenant_without_factor_restricts_the_session() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let target = fixture.organization(true).await;
    fixture.join(target).await;

    let rotated = fixture
        .auth
        .switch_organization(&token, target, None)
        .await
        .expect("switch");
    let context = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("session");
    assert_eq!(context.organization_id, Some(target));
    assert_eq!(context.aal, 1);
    assert!(context.mfa_enrollment_required);
    assert!(!context.mfa_verification_required);

    // The restricted session can enroll and unlock the tenant.
    let enrollment = fixture
        .auth
        .start_mfa_enrollment(fixture.identity_id, "switch@example.com")
        .await
        .expect("enroll");
    let codes = fixture
        .auth
        .confirm_mfa_enrollment_for_session(
            fixture.identity_id,
            enrollment.factor_id,
            &code_for(&enrollment.secret, 0),
            context.session_id,
        )
        .await
        .expect("confirm");
    assert_eq!(codes.len(), 10);
    let context = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("session");
    assert_eq!(context.aal, 2);
    assert!(!context.mfa_enrollment_required);
    assert!(!context.mfa_verification_required);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switch_to_mfa_tenant_with_factor_and_aal1_requires_step_up() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let (_, secret) = fixture.enroll_factor().await;
    let target = fixture.organization(true).await;
    fixture.join(target).await;

    let denied = fixture.auth.switch_organization(&token, target, None).await;
    assert!(matches!(denied, Err(AuthnError::StepUpRequired)));
    let context = fixture
        .auth
        .session(&token)
        .await
        .expect("the source session must survive a refused switch");
    assert_eq!(context.organization_id, None);
    assert_eq!(context.aal, 1);
    assert!(!context.mfa_enrollment_required);

    let elevated = fixture
        .auth
        .step_up(&token, &code_for(&secret, 1), None)
        .await
        .expect("step-up");
    let rotated = fixture
        .auth
        .switch_organization(elevated.expose(), target, None)
        .await
        .expect("switch after step-up");
    let context = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("session");
    assert_eq!(context.organization_id, Some(target));
    assert_eq!(context.aal, 2);
    assert!(!context.mfa_enrollment_required);
    assert!(!context.mfa_verification_required);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switch_to_mfa_tenant_with_aal2_is_allowed_and_keeps_assurance() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let (_, secret) = fixture.enroll_factor().await;
    let token = fixture.login_with_factor(&secret).await;
    let target = fixture.organization(true).await;
    fixture.join(target).await;

    let rotated = fixture
        .auth
        .switch_organization(&token, target, None)
        .await
        .expect("switch");
    let context = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("session");
    assert_eq!(context.organization_id, Some(target));
    assert_eq!(context.aal, 2);
    assert!(context.amr.iter().any(|method| method == "totp"));
    assert!(!context.mfa_enrollment_required);
    assert!(!context.mfa_verification_required);

    // Moving back to a tenant without MFA must not downgrade the assurance.
    let plain = fixture.organization(false).await;
    fixture.join(plain).await;
    let rotated = fixture
        .auth
        .switch_organization(rotated.expose(), plain, None)
        .await
        .expect("switch back");
    let context = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("session");
    assert_eq!(context.organization_id, Some(plain));
    assert_eq!(context.aal, 2);
    assert!(!context.mfa_enrollment_required);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switch_to_a_foreign_tenant_is_denied() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let foreign = fixture.organization(false).await;

    let result = fixture
        .auth
        .switch_organization(&token, foreign, None)
        .await;
    assert!(matches!(result, Err(AuthnError::Tenant(_))));
    let context = fixture
        .auth
        .session(&token)
        .await
        .expect("the session must survive");
    assert_eq!(context.organization_id, None);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switch_with_a_revoked_or_expired_session_is_rejected() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let target = fixture.organization(false).await;
    fixture.join(target).await;

    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE identity_id = $1")
        .bind(fixture.identity_id)
        .execute(&fixture.pool)
        .await
        .expect("revoke");
    assert!(matches!(
        fixture.auth.switch_organization(&token, target, None).await,
        Err(AuthnError::InvalidCredentials)
    ));

    let token = fixture.login().await;
    sqlx::query(
        "UPDATE sessions SET idle_expires_at = now() - interval '1 second' WHERE identity_id = $1",
    )
    .bind(fixture.identity_id)
    .execute(&fixture.pool)
    .await
    .expect("expire");
    assert!(matches!(
        fixture.auth.switch_organization(&token, target, None).await,
        Err(AuthnError::InvalidCredentials)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switch_applies_the_target_limits_without_extending_the_absolute_deadline() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let target = fixture.organization_with_limits(300, 3600).await;
    fixture.join(target).await;

    let rotated = fixture
        .auth
        .switch_organization(&token, target, None)
        .await
        .expect("switch");
    let context = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("session");
    let (idle, absolute, bounded): (i32, i32, bool) = sqlx::query_as(
        "SELECT idle_seconds, absolute_seconds,
                absolute_expires_at <= now() + interval '3600 seconds'
           FROM sessions WHERE id = $1",
    )
    .bind(context.session_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("limits");
    assert_eq!(idle, 300);
    assert_eq!(absolute, 3600);
    assert!(bounded);
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_switches_leave_exactly_one_valid_token() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let first = fixture.organization(false).await;
    let second = fixture.organization(false).await;
    fixture.join(first).await;
    fixture.join(second).await;

    let (left, right) = tokio::join!(
        fixture.auth.switch_organization(&token, first, None),
        fixture.auth.switch_organization(&token, second, None)
    );
    let successes = [&left, &right]
        .iter()
        .filter(|result| result.is_ok())
        .count();
    assert_eq!(successes, 1, "exactly one rotation must win");
    let winner = left.ok().or_else(|| right.ok()).expect("one token");
    let context = fixture
        .auth
        .session(winner.expose())
        .await
        .expect("winning session");
    assert!(context.organization_id == Some(first) || context.organization_id == Some(second));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn tenant_policy_is_re_evaluated_for_the_destination() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let target = fixture.organization(true).await;
    fixture.join(target).await;

    // The session predates the membership and has no active tenant MFA flag.
    let context = fixture.auth.session(&token).await.expect("session");
    assert!(!context.mfa_enrollment_required);
    assert_eq!(
        fixture
            .auth
            .tenant_mfa_requirement(fixture.identity_id, context.aal, target)
            .await
            .expect("requirement"),
        MfaRequirement::Enrollment
    );

    let (_, secret) = fixture.enroll_factor().await;
    assert_eq!(
        fixture
            .auth
            .tenant_mfa_requirement(fixture.identity_id, 1, target)
            .await
            .expect("requirement"),
        MfaRequirement::Verification
    );
    assert_eq!(
        fixture
            .auth
            .tenant_mfa_requirement(fixture.identity_id, 2, target)
            .await
            .expect("requirement"),
        MfaRequirement::None
    );
    let _ = secret;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn switching_to_a_laxer_tenant_never_relaxes_the_session_limits() {
    let fixture = fixture().await;
    let strict = fixture.organization_with_limits(300, 3600).await;
    fixture.join(strict).await;
    let token = fixture.login().await;
    let lax = fixture.organization_with_limits(86_400, 604_800).await;
    fixture.join(lax).await;

    let rotated = fixture
        .auth
        .switch_organization(&token, lax, None)
        .await
        .expect("switch");
    let context = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("session");
    let (idle, absolute): (i32, i32) =
        sqlx::query_as("SELECT idle_seconds, absolute_seconds FROM sessions WHERE id = $1")
            .bind(context.session_id)
            .fetch_one(&fixture.pool)
            .await
            .expect("limits");
    assert!(idle <= 300, "idle must not grow: {idle}");
    assert!(absolute <= 3600, "absolute must not grow: {absolute}");
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn a_stale_token_cannot_inherit_a_step_up() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let target = fixture.organization(true).await;
    fixture.join(target).await;
    let (_, secret) = fixture.enroll_factor().await;

    // The real flow rotates the token; the old token is then stale.
    let rotated = fixture
        .auth
        .step_up(&token, &code_for(&secret, 1), None)
        .await
        .expect("step-up")
        .expose()
        .to_owned();
    let sessions = SessionService::new(fixture.pool.clone(), SessionConfig::default());
    assert!(
        sessions.elevate_and_rotate(&token, "totp").await.is_err(),
        "a rotated token must not be elevated"
    );
    let context = fixture
        .auth
        .session(&rotated)
        .await
        .expect("rotated session");
    assert_eq!(context.aal, 2);
    let _ = target;
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn suspended_identities_stop_validating_and_cannot_finish_mfa() {
    let fixture = fixture().await;
    let organization = fixture.organization(false).await;
    fixture.join(organization).await;
    let token = fixture.login().await;

    sqlx::query("UPDATE identities SET status = 'suspended' WHERE id = $1")
        .bind(fixture.identity_id)
        .execute(&fixture.pool)
        .await
        .expect("suspend");
    assert!(matches!(
        fixture.auth.session(&token).await,
        Err(AuthnError::InvalidCredentials)
    ));

    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(fixture.identity_id)
        .execute(&fixture.pool)
        .await
        .expect("reactivate");
    let (_, secret) = fixture.enroll_factor().await;
    let Login::MfaRequired { challenge, .. } = fixture
        .auth
        .login(&fixture.email, PASSWORD, None)
        .await
        .expect("login")
    else {
        panic!("expected a challenge");
    };
    sqlx::query("UPDATE identities SET status = 'suspended' WHERE id = $1")
        .bind(fixture.identity_id)
        .execute(&fixture.pool)
        .await
        .expect("suspend");
    assert!(matches!(
        fixture
            .auth
            .verify_mfa(&challenge, &code_for(&secret, 1), None)
            .await,
        Err(AuthnError::Inactive)
    ));
    fixture.cleanup().await;
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn losing_the_membership_drops_the_active_tenant() {
    let fixture = fixture().await;
    let source = fixture.organization(false).await;
    fixture.join(source).await;
    let token = fixture.login().await;
    let target = fixture.organization(true).await;
    fixture.join(target).await;
    let rotated = fixture
        .auth
        .switch_organization(&token, target, None)
        .await
        .expect("switch");

    sqlx::query("DELETE FROM memberships WHERE organization_id = $1 AND identity_id = $2")
        .bind(target)
        .bind(fixture.identity_id)
        .execute(&fixture.pool)
        .await
        .expect("remove membership");

    let context = fixture
        .auth
        .session(rotated.expose())
        .await
        .expect("the session must stay usable");
    assert_eq!(context.organization_id, None);
    assert!(!context.mfa_enrollment_required);
    assert!(!context.mfa_verification_required);
    fixture.cleanup().await;
}
