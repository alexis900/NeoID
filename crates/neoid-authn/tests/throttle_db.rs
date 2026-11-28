//! PostgreSQL-backed throttle tests.
//!
//! `TEST_DATABASE_URL=... cargo test -p neoid-authn -- --ignored`

use neoid_authn::ThrottleConfig;
use neoid_authn::throttle::DbThrottle;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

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
async fn counters_are_shared_and_survive_a_restart() {
    let pool = pool().await;
    let account = format!("account-{}", Uuid::now_v7());
    let ip = format!("ip-{}", Uuid::now_v7());
    let scope = format!("test-{}", Uuid::now_v7());
    let first = DbThrottle::new(pool.clone(), ThrottleConfig::default(), scope.clone());

    for _ in 0..10 {
        first
            .record_failure(&account, &ip)
            .await
            .expect("record failure");
    }
    assert!(
        first.check(&account, &ip).await.expect("check").is_some(),
        "the account must be locked after the threshold"
    );

    // Another process using the same database sees the same counter.
    let second = DbThrottle::new(pool.clone(), ThrottleConfig::default(), scope.clone());
    assert!(
        second.check(&account, &ip).await.expect("check").is_some(),
        "a second instance must share the lock"
    );

    // A restart creates a fresh in-process object; the database keeps state.
    drop(first);
    drop(second);
    let restarted = DbThrottle::new(pool, ThrottleConfig::default(), scope);
    assert!(
        restarted
            .check(&account, &ip)
            .await
            .expect("check")
            .is_some(),
        "the lock must survive a restart"
    );
}
