//! Shared axum application state.

use std::sync::Arc;

use sqlx::PgPool;

use crate::metrics::Metrics;

/// State handed to every handler.
#[derive(Clone)]
pub struct AppState {
    pool: PgPool,
    metrics: Arc<Metrics>,
    metrics_enabled: bool,
}

impl AppState {
    /// Builds the state from its dependencies.
    #[must_use]
    pub fn new(pool: PgPool, metrics_enabled: bool) -> Self {
        Self {
            pool,
            metrics: Arc::new(Metrics::default()),
            metrics_enabled,
        }
    }

    /// Database pool.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Shared metrics registry.
    #[must_use]
    pub fn metrics(&self) -> &Metrics {
        &self.metrics
    }

    /// Whether `/metrics` is exposed.
    #[must_use]
    pub fn metrics_enabled(&self) -> bool {
        self.metrics_enabled
    }
}
