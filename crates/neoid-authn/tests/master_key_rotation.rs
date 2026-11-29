//! Master key rotation for TOTP secrets.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-authn --test master_key_rotation -- --ignored`

use std::sync::Arc;

use data_encoding::BASE32_NOPAD;
use neoid_authn::mfa::{TOTP_DIGITS, TOTP_PERIOD, code_at, time_step, unix_now};
use neoid_authn::{
    MfaError, MfaService, reencrypt_totp_secrets_for_identity, verify_totp_secrets_for_identity,
};
use neoid_core::MasterKeyRing;
use neoid_identity::{DiscardingMailer, EmailAddress, IdentityService, Registration};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

const OLD_KEY: &str = "old-master-key-for-mfa-rotation";
const NEW_KEY: &str = "new-master-key-for-mfa-rotation";

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect")
}

async fn identity(pool: &PgPool) -> Uuid {
    let identities = IdentityService::new(pool.clone(), Arc::new(DiscardingMailer));
    let email =
        EmailAddress::parse(&format!("rotation-{}@example.com", Uuid::now_v7())).expect("email");
    let id = identities
        .register(Registration::new(email))
        .await
        .expect("identity");
    sqlx::query("UPDATE identity_emails SET verified_at = now() WHERE identity_id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("verify");
    sqlx::query("UPDATE identities SET status = 'active' WHERE id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("activate");
    id
}

fn code_for(secret: &str, offset: u64) -> String {
    let bytes = BASE32_NOPAD.decode(secret.as_bytes()).expect("base32");
    let step = time_step(unix_now(), TOTP_PERIOD) + offset;
    code_at(&bytes, step, TOTP_DIGITS).expect("code")
}

async fn reset_replay(pool: &PgPool, id: Uuid) {
    sqlx::query("UPDATE totp_factors SET last_used_step = 0 WHERE identity_id = $1")
        .bind(id)
        .execute(pool)
        .await
        .expect("reset replay");
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn rotation_preserves_totp_and_recovery_codes() {
    let pool = pool().await;
    let id = identity(&pool).await;
    let old = MasterKeyRing::single(1, OLD_KEY);
    let service = MfaService::new(pool.clone(), old);
    let enrollment = service
        .start_enrollment(id, "rotation@example.com")
        .await
        .expect("enroll");
    let codes = service
        .confirm_enrollment(id, enrollment.factor_id, &code_for(&enrollment.secret, 0))
        .await
        .expect("confirm");
    assert_eq!(codes.len(), 10);

    // TOTP works before the rotation.
    let code = code_for(&enrollment.secret, 1);
    assert_eq!(
        service
            .verify_identity_code(id, &code, None)
            .await
            .expect("pre-rotation"),
        "totp"
    );
    reset_replay(&pool, id).await;

    // Rotate v1 -> v2 with both keys available.
    let rotation = MasterKeyRing::new(2, NEW_KEY.into(), Some((1, OLD_KEY.into())));
    assert_eq!(
        reencrypt_totp_secrets_for_identity(&pool, &rotation, 2, id)
            .await
            .expect("reencrypt"),
        1
    );
    assert_eq!(
        verify_totp_secrets_for_identity(&pool, &rotation, id)
            .await
            .expect("verify"),
        1
    );

    // A service that only holds the new key keeps working after a restart.
    let new_service = MfaService::new(pool.clone(), MasterKeyRing::single(2, NEW_KEY));
    let code = code_for(&enrollment.secret, 1);
    assert_eq!(
        new_service
            .verify_identity_code(id, &code, None)
            .await
            .expect("post-rotation"),
        "totp"
    );
    assert_eq!(
        new_service
            .verify_identity_code(id, &codes[0], None)
            .await
            .expect("recovery after rotation"),
        "recovery"
    );

    // A wrong key is an operational error, but recovery codes remain usable.
    reset_replay(&pool, id).await;
    let broken = MfaService::new(pool.clone(), MasterKeyRing::single(3, "wrong-master-key"));
    let code = code_for(&enrollment.secret, 1);
    let error = broken
        .verify_identity_code(id, &code, None)
        .await
        .expect_err("wrong key must fail");
    assert!(matches!(error, MfaError::Crypto(_)));
    assert_eq!(
        broken
            .verify_identity_code(id, &codes[1], None)
            .await
            .expect("recovery fallback"),
        "recovery"
    );

    // Repeated rotation is a no-op.
    assert_eq!(
        reencrypt_totp_secrets_for_identity(&pool, &rotation, 2, id)
            .await
            .expect("idempotent"),
        0
    );

    // A wrong previous key aborts instead of writing partial data.
    let wrong = MasterKeyRing::new(3, "third-key".into(), Some((2, "wrong-previous".into())));
    assert!(
        reencrypt_totp_secrets_for_identity(&pool, &wrong, 3, id)
            .await
            .is_err()
    );

    // Reverse to v1 while the previous key is configured.
    assert_eq!(
        reencrypt_totp_secrets_for_identity(&pool, &rotation, 1, id)
            .await
            .expect("reverse"),
        1
    );
    assert_eq!(
        verify_totp_secrets_for_identity(&pool, &MasterKeyRing::single(1, OLD_KEY), id)
            .await
            .expect("verify reverse"),
        1
    );

    sqlx::query("DELETE FROM identities WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("cleanup");
}
