//! Shared axum application state.

use std::collections::HashMap;
use std::sync::Arc;

use sqlx::PgPool;

use neoid_admin::AdminService;
use neoid_applications::ApplicationService;
use neoid_authn::{AuthnService, SessionConfig, ThrottleConfig};
use neoid_authz::AuthorizationService;
use neoid_core::config::Secret;
use neoid_core::crypto::MasterKeyRing;
use neoid_email::EmailSettingsService;
use neoid_identity::mailer::Mailer;
use neoid_identity::{DiscardingMailer, IdentityService};
use neoid_oidc::OidcService;
use neoid_organizations::{MembershipService, OrganizationService};
use neoid_settings::SettingsService;

use crate::metrics::Metrics;

/// State handed to every handler.
// Configuration flags are independent facts, not states of one machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
pub struct AppState {
    pool: PgPool,
    metrics: Arc<Metrics>,
    metrics_enabled: bool,
    memberships: MembershipService,
    organizations: OrganizationService,
    auth: AuthnService,
    authz: AuthorizationService,
    cookie_secure: bool,
    csrf_enabled: bool,
    admin_mfa_required: bool,
    production: bool,
    trusted_proxies: Vec<String>,
    issuer_origin: Option<String>,
    settings: SettingsService,
    admin: AdminService,
    applications: ApplicationService,
    oidc: Option<OidcService>,
    identities: IdentityService,
    avatar_store: Option<neoid_identity::AvatarStore>,
    mailer: Arc<dyn Mailer>,
    email_settings: Option<EmailSettingsService>,
    mail_gateway_tokens: Vec<(String, Secret)>,
    mail_gateway_senders: HashMap<String, String>,
    mail_gateway_rate_limit: u16,
}

impl AppState {
    /// Builds the state from its dependencies.
    #[must_use]
    pub fn new(pool: PgPool, metrics_enabled: bool) -> Self {
        Self::with_mailer(pool, metrics_enabled, Arc::new(DiscardingMailer))
    }

    /// Builds the state with the configured mailer.
    #[must_use]
    pub fn with_mailer(pool: PgPool, metrics_enabled: bool, mailer: Arc<dyn Mailer>) -> Self {
        let memberships = MembershipService::new(pool.clone(), Arc::clone(&mailer));
        let organizations = OrganizationService::new(pool.clone());
        let settings = SettingsService::new(pool.clone());
        let admin = AdminService::new(pool.clone());
        let applications = ApplicationService::new(pool.clone());
        let identities = IdentityService::new(pool.clone(), Arc::clone(&mailer));
        let auth = AuthnService::new(
            pool.clone(),
            Arc::clone(&mailer),
            SessionConfig::default(),
            ThrottleConfig::default(),
        );
        let authz = AuthorizationService::new(pool.clone());
        Self {
            pool,
            metrics: Arc::new(Metrics::default()),
            metrics_enabled,
            memberships,
            organizations,
            auth,
            authz,
            cookie_secure: false,
            csrf_enabled: true,
            admin_mfa_required: true,
            production: false,
            trusted_proxies: Vec::new(),
            issuer_origin: None,
            settings,
            admin,
            applications,
            oidc: None,
            identities,
            avatar_store: None,
            mailer,
            email_settings: None,
            mail_gateway_tokens: Vec::new(),
            mail_gateway_senders: HashMap::new(),
            mail_gateway_rate_limit: 60,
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

    /// Enables or disables CSRF token validation. Tests may disable it.
    #[must_use]
    pub fn with_csrf(mut self, enabled: bool) -> Self {
        self.csrf_enabled = enabled;
        self
    }

    /// Marks the instance as a production deployment.
    #[must_use]
    pub fn with_production(mut self, production: bool) -> Self {
        self.production = production;
        self
    }

    /// Requires every platform administrator to have a second factor.
    ///
    /// The default is `true`. Tests that exercise unrelated administrator
    /// endpoints can opt out; production code does not expose a configuration
    /// switch for this policy.
    #[must_use]
    pub fn with_admin_mfa_required(mut self, required: bool) -> Self {
        self.admin_mfa_required = required;
        self
    }

    /// Whether platform administrators must have a second factor.
    #[must_use]
    pub fn admin_mfa_required(&self) -> bool {
        self.admin_mfa_required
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

    /// Attaches the editable email configuration.
    #[must_use]
    pub fn with_email_service(
        mut self,
        settings: EmailSettingsService,
        mailer: Arc<dyn Mailer>,
    ) -> Self {
        self.email_settings = Some(settings);
        self.mailer = mailer;
        self
    }

    /// Outbound mailer.
    #[must_use]
    pub fn mailer(&self) -> &Arc<dyn Mailer> {
        &self.mailer
    }

    /// Enables the internal email gateway with one token per service.
    #[must_use]
    pub fn with_mail_gateway_tokens(
        mut self,
        tokens: Vec<(String, Secret)>,
        rate_limit: u16,
    ) -> Self {
        self.mail_gateway_tokens = tokens;
        self.mail_gateway_rate_limit = rate_limit;
        self
    }

    /// Service tokens accepted by the internal email gateway.
    #[must_use]
    pub fn mail_gateway_tokens(&self) -> &[(String, Secret)] {
        &self.mail_gateway_tokens
    }

    /// Per-service delivery limit per minute.
    #[must_use]
    pub fn mail_gateway_rate_limit(&self) -> u16 {
        self.mail_gateway_rate_limit
    }

    /// Per-service visible sender names for the email gateway.
    #[must_use]
    pub fn with_mail_gateway_senders(mut self, senders: HashMap<String, String>) -> Self {
        self.mail_gateway_senders = senders;
        self
    }

    /// Visible sender name configured for a gateway service, if any.
    #[must_use]
    pub fn mail_gateway_sender(&self, service: &str) -> Option<&str> {
        self.mail_gateway_senders.get(service).map(String::as_str)
    }

    /// Email settings service, when configured.
    #[must_use]
    pub fn email_settings(&self) -> Option<&EmailSettingsService> {
        self.email_settings.as_ref()
    }

    /// Identity profile service.
    #[must_use]
    pub fn identities(&self) -> &IdentityService {
        &self.identities
    }

    /// Attaches the avatar file store.
    #[must_use]
    pub fn with_avatar_store(mut self, store: neoid_identity::AvatarStore) -> Self {
        self.avatar_store = Some(store);
        self
    }

    /// Avatar file store, when configured.
    #[must_use]
    pub fn avatar_store(&self) -> Option<&neoid_identity::AvatarStore> {
        self.avatar_store.as_ref()
    }

    /// Public URL for an avatar token.
    #[must_use]
    pub fn avatar_url(&self, token: &str) -> String {
        match self.issuer_origin.as_deref() {
            Some(origin) => format!("{}/avatars/{token}", origin.trim_end_matches('/')),
            None => format!("/avatars/{token}"),
        }
    }

    /// Appends and queries the audit trail.
    #[must_use]
    pub fn audit(&self) -> neoid_audit::AuditService {
        neoid_audit::AuditService::new(self.pool.clone())
    }

    /// Administration service.
    #[must_use]
    pub fn admin(&self) -> &AdminService {
        &self.admin
    }

    /// Applications and OAuth clients.
    #[must_use]
    pub fn applications(&self) -> &ApplicationService {
        &self.applications
    }

    /// Attaches the OIDC/OAuth authorization server.
    #[must_use]
    pub fn with_oidc(mut self, oidc: OidcService) -> Self {
        self.oidc = Some(oidc);
        self
    }

    /// Loads the signing key and attaches the OIDC server.
    pub async fn with_oidc_configured(
        mut self,
        issuer: &str,
        ring: MasterKeyRing,
    ) -> Result<Self, neoid_oidc::ServerError> {
        let oidc = OidcService::new(
            self.pool.clone(),
            issuer,
            ring,
            self.applications.clone(),
            self.authz.clone(),
        )
        .await?;
        self.oidc = Some(oidc);
        Ok(self)
    }

    /// OIDC/OAuth authorization server, when configured.
    #[must_use]
    pub fn oidc(&self) -> Option<&OidcService> {
        self.oidc.as_ref()
    }

    /// Settings service.
    #[must_use]
    pub fn settings(&self) -> &SettingsService {
        &self.settings
    }

    /// Whether an identity is a platform administrator.
    pub async fn is_admin(&self, identity: uuid::Uuid) -> bool {
        self.admin_status(identity).await.unwrap_or(false)
    }

    /// Whether an identity is a platform administrator, propagating database
    /// failures so security gates can fail closed.
    pub async fn admin_status(
        &self,
        identity: uuid::Uuid,
    ) -> Result<bool, neoid_admin::AdminError> {
        self.admin.is_platform_admin(identity).await
    }

    /// Authentication service.
    #[must_use]
    pub fn auth(&self) -> &AuthnService {
        &self.auth
    }

    /// Authorization, roles and groups.
    #[must_use]
    pub fn authz(&self) -> &AuthorizationService {
        &self.authz
    }

    /// Enables TOTP storage and encryption with the instance master key ring.
    #[must_use]
    pub fn with_key_ring(mut self, ring: MasterKeyRing, issuer: impl Into<String>) -> Self {
        let mfa = neoid_authn::MfaService::new(self.pool.clone(), ring).with_issuer(issuer);
        self.auth = self.auth.clone().with_mfa(mfa);
        self
    }

    /// Enables passkeys when the relying party is configured.
    ///
    /// The configuration is validated before the server starts; a missing
    /// relying party keeps WebAuthn disabled instead of failing the process.
    pub fn with_webauthn(
        mut self,
        config: &neoid_core::WebauthnConfig,
    ) -> Result<Self, neoid_authn::WebauthnError> {
        if !config.is_enabled() {
            return Ok(self);
        }
        let origin = config
            .origin()
            .ok_or(neoid_authn::WebauthnError::Disabled)?;
        let service = neoid_authn::WebauthnService::new(
            self.pool.clone(),
            config.id(),
            &origin,
            config.name(),
        )?;
        self.auth = self.auth.clone().with_webauthn(service);
        Ok(self)
    }

    /// Convenience for tests and single-generation setups.
    #[must_use]
    pub fn with_master_key(self, master_key: &str, issuer: impl Into<String>) -> Self {
        self.with_key_ring(MasterKeyRing::single(1, master_key), issuer)
    }

    /// Whether cookies must be `Secure`.
    #[must_use]
    pub fn cookie_secure(&self) -> bool {
        self.cookie_secure
    }

    /// Whether CSRF tokens are enforced.
    #[must_use]
    pub fn csrf_enabled(&self) -> bool {
        self.csrf_enabled
    }

    /// Whether this is a production deployment.
    #[must_use]
    pub fn production(&self) -> bool {
        self.production
    }

    /// Whether `/metrics` is exposed.
    #[must_use]
    pub fn metrics_enabled(&self) -> bool {
        self.metrics_enabled
    }
}
