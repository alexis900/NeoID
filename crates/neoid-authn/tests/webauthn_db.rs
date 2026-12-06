//! Database-backed WebAuthn tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-authn -- --ignored`
//!
//! A full registration ceremony needs a real authenticator signature. These
//! tests cover the challenge lifecycle, persistence, policy and audit paths
//! without inventing cryptographic results.

use std::sync::Arc;
use std::time::Duration;

use neoid_authn::{
    AuthnError, AuthnService, MfaService, SessionConfig, ThrottleConfig, WebauthnError,
    WebauthnService, hash_password,
};
use neoid_core::MasterKeyRing;
use neoid_identity::{DiscardingMailer, EmailAddress, IdentityService, Registration};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use url::Url;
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
    webauthn: WebauthnService,
    mfa: MfaService,
    email: EmailAddress,
    identity_id: Uuid,
}

const PASSWORD: &str = "correct horse battery staple";

async fn add_identity(pool: &PgPool) -> (EmailAddress, Uuid) {
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email =
        EmailAddress::parse(&format!("webauthn-{}@example.com", Uuid::now_v7())).expect("email");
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
    let ring = MasterKeyRing::single(1, "test-master-key-for-webauthn");
    let mfa = MfaService::new(pool.clone(), ring);
    let webauthn = WebauthnService::new(
        pool.clone(),
        "id.example.com",
        &Url::parse("https://id.example.com").expect("origin"),
        "NeoID",
    )
    .expect("webauthn");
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
    .with_mfa(mfa.clone())
    .with_webauthn(webauthn.clone());
    Fixture {
        pool,
        auth,
        webauthn,
        mfa,
        email,
        identity_id,
    }
}

fn bogus_registration() -> webauthn_rs::prelude::RegisterPublicKeyCredential {
    serde_json::from_value(serde_json::json!({
        "id": "bogus",
        "rawId": "eA",
        "type": "public-key",
        "response": {
            "clientDataJSON": "eA",
            "attestationObject": "eA"
        },
        "clientExtensionResults": {}
    }))
    .expect("bogus registration parses")
}

fn bogus_assertion() -> webauthn_rs::prelude::PublicKeyCredential {
    serde_json::from_value(serde_json::json!({
        "id": "bogus",
        "rawId": "eA",
        "type": "public-key",
        "response": {
            "clientDataJSON": "eA",
            "authenticatorData": "eA",
            "signature": "eA"
        },
        "clientExtensionResults": {}
    }))
    .expect("bogus assertion parses")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn registration_challenges_are_single_live_and_failures_are_bounded() {
    let fixture = fixture().await;
    let first = fixture
        .auth
        .start_webauthn_registration(fixture.identity_id, fixture.email.normalized())
        .await
        .expect("first registration");
    let second = fixture
        .auth
        .start_webauthn_registration(fixture.identity_id, fixture.email.normalized())
        .await
        .expect("second registration");
    assert_ne!(first.challenge_id, second.challenge_id);

    let (live, consumed): (i64, i64) = sqlx::query_as(
        "SELECT count(*) FILTER (WHERE consumed_at IS NULL), count(*) FILTER (WHERE consumed_at IS NOT NULL)
           FROM webauthn_challenges
          WHERE identity_id = $1 AND kind = 'registration'",
    )
    .bind(fixture.identity_id)
    .fetch_one(&fixture.pool)
    .await
    .expect("challenges");
    assert_eq!(live, 1, "only the newest registration challenge is live");
    assert_eq!(consumed, 1, "the previous challenge is burned");

    let mut transaction = fixture.pool.begin().await.expect("transaction");
    let error = fixture
        .webauthn
        .consume_registration_in(
            &mut transaction,
            fixture.identity_id,
            second.challenge_id,
            &bogus_registration(),
            "Mi móvil",
        )
        .await
        .expect_err("invalid attestation");
    assert!(
        matches!(
            error,
            WebauthnError::Core(_) | WebauthnError::InvalidCredential
        ),
        "{error}"
    );
    let attempts: i16 =
        sqlx::query_scalar("SELECT attempts FROM webauthn_challenges WHERE id = $1")
            .bind(second.challenge_id)
            .fetch_one(&mut *transaction)
            .await
            .expect("attempts");
    assert_eq!(attempts, 1);
    transaction.rollback().await.expect("rollback");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn authentication_requires_a_registered_passkey() {
    let fixture = fixture().await;
    let challenge = fixture
        .mfa
        .create_challenge(fixture.identity_id, None)
        .await
        .expect("login challenge");
    let error = fixture
        .auth
        .start_webauthn_login(&challenge, None)
        .await
        .expect_err("no passkeys");
    assert!(
        matches!(error, AuthnError::Webauthn(WebauthnError::NotEnabled)),
        "{error}"
    );
    let error = fixture
        .auth
        .verify_webauthn(Uuid::now_v7(), &bogus_assertion(), None)
        .await
        .expect_err("unknown challenge");
    assert!(
        matches!(error, AuthnError::Webauthn(WebauthnError::InvalidChallenge)),
        "{error}"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn passkey_step_up_requires_a_registered_passkey() {
    let fixture = fixture().await;
    let sessions = neoid_authn::SessionService::new(fixture.pool.clone(), SessionConfig::default());
    let token = sessions
        .create(fixture.identity_id, None, None)
        .await
        .expect("session");
    let session = fixture
        .auth
        .session(token.expose())
        .await
        .expect("session context");

    let error = fixture
        .auth
        .start_webauthn_step_up(&session, None)
        .await
        .expect_err("no passkeys");
    assert!(
        matches!(error, AuthnError::Webauthn(WebauthnError::NotEnabled)),
        "{error}"
    );
    let error = fixture
        .auth
        .verify_webauthn_step_up(token.expose(), Uuid::now_v7(), &bogus_assertion(), None)
        .await
        .expect_err("unknown challenge");
    assert!(
        matches!(
            error,
            AuthnError::Webauthn(
                WebauthnError::InvalidChallenge | WebauthnError::CorruptCredential
            )
        ),
        "{error}"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn a_passkey_is_a_second_factor_for_step_up() {
    let fixture = fixture().await;
    let repository = neoid_identity::WebauthnCredentialService::new(fixture.pool.clone());
    let mut transaction = fixture.pool.begin().await.expect("transaction");
    repository
        .insert_in(
            &mut transaction,
            fixture.identity_id,
            Uuid::now_v7().as_bytes(),
            &serde_json::json!({ "placeholder": true }),
            "Portátil",
        )
        .await
        .expect("insert");
    transaction.commit().await.expect("commit");

    let sessions = neoid_authn::SessionService::new(fixture.pool.clone(), SessionConfig::default());
    let token = sessions
        .create(fixture.identity_id, None, None)
        .await
        .expect("session");
    let stale = fixture
        .auth
        .session(token.expose())
        .await
        .expect("session context");
    assert!(
        matches!(
            fixture.auth.require_step_up(&stale).await,
            Err(AuthnError::StepUpRequired)
        ),
        "a passkey-only identity must require a fresh step-up"
    );

    sqlx::query("UPDATE sessions SET step_up_at = now(), aal = 2 WHERE token_hash = $1")
        .bind(neoid_identity::token::hash(token.expose()).as_slice())
        .execute(&fixture.pool)
        .await
        .expect("elevate");
    let fresh = fixture
        .auth
        .session(token.expose())
        .await
        .expect("session context");
    fixture
        .auth
        .require_step_up(&fresh)
        .await
        .expect("fresh step-up");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn credential_store_lifecycle_and_policy() {
    let fixture = fixture().await;
    let repository = neoid_identity::WebauthnCredentialService::new(fixture.pool.clone());
    let credential_id = Uuid::now_v7().as_bytes().to_vec();
    let mut transaction = fixture.pool.begin().await.expect("transaction");
    let id = repository
        .insert_in(
            &mut transaction,
            fixture.identity_id,
            &credential_id,
            &serde_json::json!({ "placeholder": true }),
            "Portátil",
        )
        .await
        .expect("insert");
    transaction.commit().await.expect("commit");

    let list = repository.list(fixture.identity_id).await.expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "Portátil");

    let renamed = repository
        .rename(fixture.identity_id, id, "Móvil")
        .await
        .expect("rename")
        .expect("present");
    assert_eq!(renamed.name, "Móvil");

    assert!(
        fixture
            .auth
            .has_second_factor(fixture.identity_id)
            .await
            .expect("policy"),
        "a registered passkey is a second factor when WebAuthn is enabled"
    );

    let without_webauthn = AuthnService::new(
        fixture.pool.clone(),
        Arc::new(DiscardingMailer),
        SessionConfig::default(),
        ThrottleConfig::default(),
    )
    .with_mfa(fixture.mfa.clone());
    assert!(
        !without_webauthn
            .has_second_factor(fixture.identity_id)
            .await
            .expect("policy"),
        "credentials must not satisfy policy while WebAuthn is disabled"
    );

    assert!(
        repository
            .delete(fixture.identity_id, id)
            .await
            .expect("delete")
    );
    assert!(
        repository
            .list(fixture.identity_id)
            .await
            .expect("list")
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn deleting_a_passkey_requires_password_and_is_audited() {
    let fixture = fixture().await;
    let sessions = neoid_authn::SessionService::new(fixture.pool.clone(), SessionConfig::default());
    let token = sessions
        .create(fixture.identity_id, None, None)
        .await
        .expect("session");

    let repository = neoid_identity::WebauthnCredentialService::new(fixture.pool.clone());
    let mut transaction = fixture.pool.begin().await.expect("transaction");
    let id = repository
        .insert_in(
            &mut transaction,
            fixture.identity_id,
            Uuid::now_v7().as_bytes(),
            &serde_json::json!({ "placeholder": true }),
            "Portátil",
        )
        .await
        .expect("insert");
    transaction.commit().await.expect("commit");

    sqlx::query("UPDATE sessions SET step_up_at = now(), aal = 2 WHERE token_hash = $1")
        .bind(neoid_identity::token::hash(token.expose()).as_slice())
        .execute(&fixture.pool)
        .await
        .expect("elevate");
    let session = fixture
        .auth
        .session(token.expose())
        .await
        .expect("session context");

    let error = fixture
        .auth
        .delete_passkey(&session, id, "wrong password", None, None)
        .await
        .expect_err("wrong password");
    assert!(matches!(error, AuthnError::InvalidCredentials));
    assert!(
        !repository
            .list(fixture.identity_id)
            .await
            .expect("list")
            .is_empty()
    );

    fixture
        .auth
        .delete_passkey(&session, id, PASSWORD, None, Some("request-1"))
        .await
        .expect("delete");
    let audited: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_events
              WHERE action = 'auth.webauthn.removed'
                AND actor_identity_id = $1
                AND resource = $2
         )",
    )
    .bind(fixture.identity_id)
    .bind(id.to_string())
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert!(audited, "removing a passkey must be audited");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn administrative_reset_removes_passkeys() {
    let fixture = fixture().await;
    let repository = neoid_identity::WebauthnCredentialService::new(fixture.pool.clone());
    let mut transaction = fixture.pool.begin().await.expect("transaction");
    repository
        .insert_in(
            &mut transaction,
            fixture.identity_id,
            Uuid::now_v7().as_bytes(),
            &serde_json::json!({ "placeholder": true }),
            "Portátil",
        )
        .await
        .expect("insert");
    transaction.commit().await.expect("commit");

    let actor = Uuid::now_v7();
    fixture
        .auth
        .reset_mfa(actor, fixture.identity_id, None)
        .await
        .expect("reset");
    let mut connection = fixture.pool.acquire().await.expect("connection");
    assert_eq!(
        repository
            .count_in(&mut connection, fixture.identity_id)
            .await
            .expect("count"),
        0
    );
    let audited: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM audit_events
              WHERE action = 'admin.user.mfa.reset'
                AND actor_identity_id = $1
                AND metadata->>'passkeys_removed' = '1'
         )",
    )
    .bind(actor)
    .fetch_one(&fixture.pool)
    .await
    .expect("audit");
    assert!(audited, "the reset must report the removed passkeys");
}
