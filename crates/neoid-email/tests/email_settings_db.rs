//! Email settings and OAuth2 token storage.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-email -- --ignored`
//!
//! The test resets the single `email_settings` row in the target database.

use neoid_core::MasterKeyRing;
use neoid_core::config::{EmailAuth, EmailMode};
use neoid_email::EmailSettingsService;
use sqlx::PgPool;
use sqlx::Row as _;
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

async fn actor(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO identities (id, status, display_name) VALUES ($1, 'active', 'test')")
        .bind(id)
        .execute(pool)
        .await
        .expect("identity");
    id
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn stores_oauth2_tokens_encrypted_and_clears_them() {
    let pool = pool().await;
    sqlx::query("DELETE FROM email_settings")
        .execute(&pool)
        .await
        .expect("reset settings");
    let actor = actor(&pool).await;
    let service = EmailSettingsService::new(
        pool.clone(),
        MasterKeyRing::single(1, "test-master-key-used-only-here"),
    );

    service
        .connect_oauth2("refresh-token-value")
        .await
        .expect("connect");
    let settings = service.get().await.expect("get").expect("row");
    assert_eq!(settings.auth, EmailAuth::OAuth2);
    assert!(settings.oauth2_configured);
    assert!(!settings.password_configured);

    let row = sqlx::query(
        "SELECT oauth2_refresh_ciphertext, oauth2_refresh_nonce,
                oauth2_connected_at IS NOT NULL AS connected
           FROM email_settings WHERE id",
    )
    .fetch_one(&pool)
    .await
    .expect("row");
    let ciphertext: Vec<u8> = row
        .try_get::<Option<Vec<u8>>, _>("oauth2_refresh_ciphertext")
        .expect("ciphertext")
        .expect("present");
    assert_ne!(ciphertext, b"refresh-token-value");
    assert!(
        row.try_get::<Option<Vec<u8>>, _>("oauth2_refresh_nonce")
            .expect("nonce")
            .is_some()
    );
    assert!(row.try_get::<bool, _>("connected").expect("connected"));

    let settings = neoid_email::EmailSettings {
        mode: EmailMode::Smtp,
        auth: EmailAuth::Password,
        host: "smtp.example.com".to_owned(),
        port: 587,
        username: "no-reply@example.com".to_owned(),
        from: "no-reply@example.com".to_owned(),
        from_name: String::new(),
        tls: true,
        password_configured: true,
        oauth2_configured: false,
    };
    service
        .update(&settings, Some("password-value"), None, actor)
        .await
        .expect("update");
    let settings = service.get().await.expect("get").expect("row");
    assert_eq!(settings.auth, EmailAuth::Password);
    assert!(!settings.oauth2_configured);
    assert!(settings.password_configured);

    service
        .connect_oauth2("another-token")
        .await
        .expect("connect");
    service.disconnect_oauth2().await.expect("disconnect");
    let settings = service.get().await.expect("get").expect("row");
    assert_eq!(settings.auth, EmailAuth::Password);
    assert!(!settings.oauth2_configured);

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
