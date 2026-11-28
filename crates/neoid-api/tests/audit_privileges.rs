//! Audit table privileges.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api -- --ignored`

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("connect")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn app_role_cannot_mutate_audit_events() {
    let pool = pool().await;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'neoid_app')")
            .fetch_one(&pool)
            .await
            .expect("role lookup");
    if !exists {
        return;
    }

    for privilege in ["UPDATE", "DELETE"] {
        let allowed: bool =
            sqlx::query_scalar("SELECT has_table_privilege('neoid_app', 'audit_events', $1)")
                .bind(privilege)
                .fetch_one(&pool)
                .await
                .expect("privilege lookup");
        assert!(!allowed, "neoid_app must not have {privilege}");
    }

    let insert: bool =
        sqlx::query_scalar("SELECT has_table_privilege('neoid_app', 'audit_events', 'INSERT')")
            .fetch_one(&pool)
            .await
            .expect("insert privilege");
    assert!(insert, "neoid_app must be able to append events");
}
