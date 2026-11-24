//! Shared axum application state.

use std::sync::Arc;

use sqlx::PgPool;

use neoid_authn::{AuthnService, SessionConfig, ThrottleConfig};
use neoid_identity::DiscardingMailer;
use neoid_organizations::{MembershipService, OrganizationService};

use crate::metrics::Metrics;

/// State handed to every handler.
#[derive(Clone)]
pub struct AppState {
    pool: PgPool,
    metrics: Arc<Metrics>,
    metrics_enabled: bool,
    memberships: MembershipService,
    organizations: OrganizationService,
    auth: AuthnService,
    cookie_secure: bool,
}

impl AppState {
    /// Builds the state from its dependencies.
    #[must_use]
    pub fn new(pool: PgPool, metrics_enabled: bool) -> Self {
        let memberships = MembershipService::new(pool.clone(), Arc::new(DiscardingMailer));
        let organizations = OrganizationService::new(pool.clone());
        let auth = AuthnService::new(
            pool.clone(),
            Arc::new(DiscardingMailer),
            SessionConfig::default(),
            ThrottleConfig::default(),
        );
        Self {
            pool,
            metrics: Arc::new(Metrics::default()),
            metrics_enabled,
            memberships,
            organizations,
            auth,
            cookie_secure: false,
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

    /// Enables `Secure` cookies and the `__Host-` prefix.
    #[must_use]
    pub fn with_cookie_secure(mut self, secure: bool) -> Self {
        self.cookie_secure = secure;
        self
    }

    /// Organization service.
    #[must_use]
    pub fn organizations(&self) -> &OrganizationService {
        &self.organizations
    }

    /// Authentication service.
    #[must_use]
    pub fn auth(&self) -> &AuthnService {
        &self.auth
    }

    /// Whether cookies must be `Secure`.
    #[must_use]
    pub fn cookie_secure(&self) -> bool {
        self.cookie_secure
    }

    /// Whether `/metrics` is exposed.
    #[must_use]
    pub fn metrics_enabled(&self) -> bool {
        self.metrics_enabled
    }
}
