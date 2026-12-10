//! Master key rotation for SMTP and OAuth2 credentials.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-email --test master_key_rotation -- --ignored`

use neoid_core::MasterKeyRing;
use neoid_core::config::{EmailAuth, EmailMode};
use neoid_email::{EmailSettings, EmailSettingsService, reencrypt_credentials, verify_credentials};
use sqlx::PgPool;
use sqlx::Row as _;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

const KEY_V1: &str = "email-master-key-v1";
const KEY_V2: &str = "email-master-key-v2";
const KEY_V3: &str = "email-master-key-v3";

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("connect")
}

async fn actor(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO identities (id, status, display_name) VALUES ($1, 'active', 'test')")
        .bind(id)
        .execute(pool)
        .await
        .expect("identity");
    id
}

fn settings(auth: EmailAuth) -> EmailSettings {
    EmailSettings {
        mode: EmailMode::Smtp,
        auth,
        host: "smtp.example.com".to_owned(),
        port: 587,
        username: "no-reply@example.com".to_owned(),
        from: "no-reply@example.com".to_owned(),
        from_name: String::new(),
        tls: true,
        password_configured: true,
        oauth2_configured: auth == EmailAuth::OAuth2,
    }
}

async fn stored(pool: &PgPool) -> (Option<Vec<u8>>, i16, i16, Option<Vec<u8>>, i16, i16) {
    let row = sqlx::query(
        "SELECT password_ciphertext, password_key_version, password_crypto_version,
                oauth2_refresh_ciphertext, oauth2_refresh_key_version,
                oauth2_refresh_crypto_version
           FROM email_settings WHERE id",
    )
    .fetch_one(pool)
    .await
    .expect("row");
    (
        row.try_get("password_ciphertext").expect("password"),
        row.try_get("password_key_version")
            .expect("password version"),
        row.try_get("password_crypto_version")
            .expect("password crypto version"),
        row.try_get("oauth2_refresh_ciphertext").expect("refresh"),
        row.try_get("oauth2_refresh_key_version")
            .expect("refresh version"),
        row.try_get("oauth2_refresh_crypto_version")
            .expect("refresh crypto version"),
    )
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
#[allow(clippy::too_many_lines)]
async fn rotation_preserves_smtp_and_oauth2_credentials() {
    let pool = pool().await;
    sqlx::query("DELETE FROM email_settings")
        .execute(&pool)
        .await
        .expect("reset settings");
    let actor = actor(&pool).await;

    let v1 = EmailSettingsService::new(pool.clone(), MasterKeyRing::single(1, KEY_V1));
    v1.update(
        &settings(EmailAuth::Password),
        Some("smtp-password"),
        None,
        actor,
    )
    .await
    .expect("store password");
    let (password_v1, password_version, _, _, _, _) = stored(&pool).await;
    assert!(password_v1.is_some());
    assert_eq!(password_version, 1);

    // v1 -> v2.
    let v2_ring = MasterKeyRing::new(2, KEY_V2.into(), Some((1, KEY_V1.into())));
    assert_eq!(
        reencrypt_credentials(&pool, &v2_ring, 2)
            .await
            .expect("reencrypt password"),
        1
    );
    assert_eq!(
        verify_credentials(&pool, &v2_ring)
            .await
            .expect("verify v2"),
        1
    );
    let (password_v2, password_version, _, _, refresh_null_version, refresh_null_crypto) =
        stored(&pool).await;
    assert_eq!(password_version, 2);
    assert_eq!(refresh_null_version, 2);
    assert_eq!(refresh_null_crypto, 2);
    assert_ne!(password_v1, password_v2);

    // Store and rotate the OAuth2 refresh token.
    let v2 = EmailSettingsService::new(pool.clone(), MasterKeyRing::single(2, KEY_V2));
    v2.connect_oauth2("refresh-token-v2")
        .await
        .expect("connect");
    let (_, _, _, refresh_v2, refresh_version, _) = stored(&pool).await;
    assert!(refresh_v2.is_some());
    assert_eq!(refresh_version, 2);

    let v3_ring = MasterKeyRing::new(3, KEY_V3.into(), Some((2, KEY_V2.into())));
    assert_eq!(
        reencrypt_credentials(&pool, &v3_ring, 3)
            .await
            .expect("reencrypt refresh"),
        1
    );
    assert_eq!(
        verify_credentials(&pool, &v3_ring)
            .await
            .expect("verify v3"),
        1
    );
    let (_, _, _, refresh_v3, refresh_version, _) = stored(&pool).await;
    assert_eq!(refresh_version, 3);
    assert_ne!(refresh_v2, refresh_v3);

    // A wrong key is reported, not silently converted into empty credentials.
    let wrong = EmailSettingsService::new(pool.clone(), MasterKeyRing::single(4, "wrong-key"));
    assert!(
        wrong
            .get()
            .await
            .expect("get only reads flags")
            .expect("row")
            .oauth2_configured
    );
    assert!(
        verify_credentials(&pool, &MasterKeyRing::single(4, "wrong-key"))
            .await
            .is_err()
    );

    // Reverse migration to v2 and idempotency.
    assert_eq!(
        reencrypt_credentials(&pool, &v3_ring, 2)
            .await
            .expect("reverse"),
        1
    );
    assert_eq!(
        verify_credentials(&pool, &MasterKeyRing::single(2, KEY_V2))
            .await
            .expect("verify reverse"),
        1
    );
    assert_eq!(
        reencrypt_credentials(&pool, &v3_ring, 2)
            .await
            .expect("idempotent"),
        0
    );

    sqlx::query("DELETE FROM email_settings")
        .execute(&pool)
        .await
        .expect("cleanup settings");
    sqlx::query("DELETE FROM identities WHERE id = $1")
        .bind(actor)
        .execute(&pool)
        .await
        .expect("cleanup identity");
}
