//! Database pool and migrations.

use std::time::Duration;

use anyhow::{Context, Result};
use neoid_core::Config;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
const STATEMENT_TIMEOUT_MS: u64 = 15_000;
const LOCK_TIMEOUT_MS: u64 = 5_000;
const IDLE_TRANSACTION_TIMEOUT_MS: u64 = 30_000;

/// Opens a pooled connection to PostgreSQL.
pub async fn connect(config: &Config) -> Result<PgPool> {
    PgPoolOptions::new()
        .max_connections(config.database.max_connections)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .after_connect(|connection, _metadata| {
            Box::pin(async move {
                for statement in [
                    format!("SET statement_timeout = {STATEMENT_TIMEOUT_MS}"),
                    format!("SET lock_timeout = {LOCK_TIMEOUT_MS}"),
                    format!(
                        "SET idle_in_transaction_session_timeout = {IDLE_TRANSACTION_TIMEOUT_MS}"
                    ),
                ] {
                    sqlx::query(&statement).execute(&mut *connection).await?;
                }
                Ok(())
            })
        })
        .connect(config.database.url.expose())
        .await
        .context("cannot connect to PostgreSQL")
}

/// Applies pending migrations.
///
/// `sqlx` takes a PostgreSQL advisory lock, so concurrent runs are safe and
/// the operation is idempotent. The server never migrates on its own.
pub async fn migrate(pool: &PgPool) -> Result<()> {
    sqlx::migrate!("../../migrations")
        .run(pool)
        .await
        .context("cannot apply migrations")
}
