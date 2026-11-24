//! Shared axum application state.

use std::sync::Arc;

use sqlx::PgPool;

use neoid_identity::DiscardingMailer;
use neoid_organizations::MembershipService;

use crate::metrics::Metrics;

/// State handed to every handler.
#[derive(Clone)]
pub struct AppState {
    pool: PgPool,
    metrics: Arc<Metrics>,
    metrics_enabled: bool,
    memberships: MembershipService,
}

impl AppState {
    /// Builds the state from its dependencies.
    #[must_use]
    pub fn new(pool: PgPool, metrics_enabled: bool) -> Self {
        let memberships = MembershipService::new(pool.clone(), Arc::new(DiscardingMailer));
        Self {
            pool,
            metrics: Arc::new(Metrics::default()),
            metrics_enabled,
            memberships,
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

    /// Membership and tenancy service.
    #[must_use]
    pub fn memberships(&self) -> &MembershipService {
        &self.memberships
    }

    /// Whether `/metrics` is exposed.
    #[must_use]
    pub fn metrics_enabled(&self) -> bool {
        self.metrics_enabled
    }
}
