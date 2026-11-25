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
    trusted_proxies: Vec<String>,
    issuer_origin: Option<String>,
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
            trusted_proxies: Vec::new(),
            issuer_origin: None,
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

    /// Trusted proxy addresses or CIDRs for forwarded headers.
    #[must_use]
    pub fn with_trusted_proxies(mut self, proxies: Vec<String>) -> Self {
        self.trusted_proxies = proxies;
        self
    }

    /// Public issuer origin, used to validate the `Origin` header.
    #[must_use]
    pub fn with_issuer_origin(mut self, origin: String) -> Self {
        self.issuer_origin = Some(origin);
        self
    }

    /// Trusted proxies.
    #[must_use]
    pub fn trusted_proxies(&self) -> &[String] {
        &self.trusted_proxies
    }

    /// Expected browser origin, if configured.
    #[must_use]
    pub fn issuer_origin(&self) -> Option<&str> {
        self.issuer_origin.as_deref()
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
