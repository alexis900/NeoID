//! Audit hash-chain tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-api --test audit_chain -- --ignored`

use neoid_audit::{AuditError, AuditService};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Transaction};

async fn serialize_tests(pool: &PgPool) -> Transaction<'_, Postgres> {
    let mut transaction = pool.begin().await.expect("test lock transaction");
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('neoid.audit.tests', 0))")
        .execute(&mut *transaction)
        .await
        .expect("test lock");
    transaction
}

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
    PgPoolOptions::new()
        .max_connections(4)
        .connect(&url)
        .await
        .expect("connect")
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn detects_tampering_and_restores_the_tail() {
    let pool = pool().await;
    let _guard = serialize_tests(&pool).await;
    let audit = AuditService::new(pool.clone());
    let before = audit.verify_chain().await.expect("initial chain");
    assert_eq!(audit.backfill_chain().await.expect("idempotent"), 0);

    audit
        .record_allowed(None, None, "test.chain.append", Some("test"), None)
        .await
        .expect("append");
    let id: i64 =
        sqlx::query_scalar("SELECT max(id) FROM audit_events WHERE action = 'test.chain.append'")
            .fetch_one(&pool)
            .await
            .expect("test event");

    // Block new appends while the event is tampered, so no other test writes
    // a dependent row in the middle of the check.
    let mut connection = pool.acquire().await.expect("connection");
    sqlx::query("SELECT pg_advisory_lock(hashtextextended('neoid.audit.chain.v1', 0))")
        .execute(&mut *connection)
        .await
        .expect("lock chain");

    sqlx::query("UPDATE audit_events SET action = 'tampered' WHERE id = $1")
        .bind(id)
        .execute(&mut *connection)
        .await
        .expect("tamper");
    let error = audit
        .verify_chain()
        .await
        .expect_err("tampering is detected");
    assert!(
        matches!(error, AuditError::ChainBroken { id: broken } if broken == id),
        "unexpected error: {error:?}"
    );

    sqlx::query("UPDATE audit_events SET action = 'test.chain.append' WHERE id = $1")
        .bind(id)
        .execute(&mut *connection)
        .await
        .expect("restore");
    let after = audit.verify_chain().await.expect("restored chain");
    assert!(after > before, "chain count regressed: {before} -> {after}");

    sqlx::query("SELECT pg_advisory_unlock(hashtextextended('neoid.audit.chain.v1', 0))")
        .execute(&mut *connection)
        .await
        .expect("unlock chain");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn concurrent_appends_preserve_the_chain() {
    let pool = pool().await;
    let _guard = serialize_tests(&pool).await;
    let audit = AuditService::new(pool.clone());
    let before = audit.verify_chain().await.expect("initial chain");

    let mut tasks = Vec::new();
    for index in 0..20 {
        let audit = audit.clone();
        tasks.push(tokio::spawn(async move {
            audit
                .record_allowed(
                    None,
                    None,
                    "test.chain.concurrent",
                    Some(&format!("worker-{index}")),
                    None,
                )
                .await
                .expect("append");
        }));
    }
    for task in tasks {
        task.await.expect("task");
    }

    let after = audit.verify_chain().await.expect("chain after concurrency");
    assert!(
        after.saturating_sub(before) >= 20,
        "chain count regressed: {before} -> {after}"
    );
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn deleting_an_identity_keeps_the_chain_verifiable() {
    let pool = pool().await;
    let _guard = serialize_tests(&pool).await;
    let audit = AuditService::new(pool.clone());
    let identity = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO identities (id, status, display_name)
         VALUES ($1, 'active', 'audit-delete')",
    )
    .bind(identity)
    .execute(&pool)
    .await
    .expect("identity");
    audit
        .record_allowed(
            Some(identity),
            None,
            "test.chain.identity_deleted",
            Some("test"),
            None,
        )
        .await
        .expect("append");
    sqlx::query("DELETE FROM identities WHERE id = $1")
        .bind(identity)
        .execute(&pool)
        .await
        .expect("delete identity");
    audit.verify_chain().await.expect("chain remains intact");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn deleting_an_organization_keeps_the_chain_verifiable() {
    let pool = pool().await;
    let _guard = serialize_tests(&pool).await;
    let audit = AuditService::new(pool.clone());
    let organization = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO organizations (id, slug, name)
         VALUES ($1, $2, 'audit-delete')",
    )
    .bind(organization)
    .bind(format!("audit-{}", organization.simple()))
    .execute(&pool)
    .await
    .expect("organization");
    audit
        .record_allowed(
            None,
            Some(organization),
            "test.chain.organization_deleted",
            Some("test"),
            None,
        )
        .await
        .expect("append");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(organization)
        .execute(&pool)
        .await
        .expect("delete organization");
    audit.verify_chain().await.expect("chain remains intact");
}

#[tokio::test]
#[ignore = "requires PostgreSQL"]
async fn audit_events_have_no_mutable_foreign_keys() {
    let pool = pool().await;
    let foreign_keys: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint
          WHERE conrelid = 'audit_events'::regclass AND contype = 'f'",
    )
    .fetch_one(&pool)
    .await
    .expect("constraints");
    assert_eq!(foreign_keys, 0, "audit events must keep historical ids");
}
