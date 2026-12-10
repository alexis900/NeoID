//! Configuration loading, environment overrides and fail-fast validation.
//!
//! Values come from a TOML file and may be overridden with `NEOID_*`
//! environment variables. Invalid or insecure production settings are
//! rejected before the server starts.

use std::fmt;
use std::net::SocketAddr;
use std::path::Path as FsPath;

use serde::Deserialize;
use url::Url;
use zeroize::Zeroize as _;

/// Runtime environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    /// Local development and tests.
    Development,
    /// Deployed service.
    Production,
}

impl Environment {
    /// Whether this environment applies production-only rules.
    #[must_use]
    pub fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

/// A configuration value that must never appear in logs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Creates a secret from a plain string.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Borrows the plain value. Only use it where the value is consumed.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns true when the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Length in bytes, safe to report in validation errors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Secret(***)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl From<String> for Secret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for Secret {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<Deserializer>(deserializer: Deserializer) -> Result<Self, Deserializer::Error>
    where
        Deserializer: serde::Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self)
    }
}

/// Database settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// PostgreSQL connection string. Treated as a secret.
    ///
    /// Optional in the file: deployments supply it through
    /// `NEOID_DATABASE_URL` or `NEOID_DATABASE_URL_FILE`.
    #[serde(default)]
    pub url: Secret,
    /// Upper bound of pooled connections.
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: Secret::default(),
            max_connections: default_max_connections(),
        }
    }
}

fn default_max_connections() -> u32 {
    10
}

/// Security settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Send cookies only over HTTPS. Required in production.
    #[serde(default)]
    pub cookie_secure: bool,
    /// Key material for encrypting sensitive values at rest.
    #[serde(default)]
    pub master_key: Secret,
    /// Previous key material, kept only while a rotation is in progress.
    #[serde(default)]
    pub master_key_previous: Secret,
    /// Generation of `master_key`. Rows store the generation they use.
    #[serde(default = "default_master_key_version")]
    pub master_key_version: i16,
    /// IP addresses or CIDR blocks allowed to set forwarding headers.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            cookie_secure: false,
            master_key: Secret::default(),
            master_key_previous: Secret::default(),
            master_key_version: default_master_key_version(),
            trusted_proxies: Vec::new(),
        }
    }
}

impl SecurityConfig {
    /// Builds the key ring used by the encryption services.
    #[must_use]
    pub fn key_ring(&self) -> crate::crypto::MasterKeyRing {
        let previous = (!self.master_key_previous.is_empty()).then(|| {
            (
                self.master_key_version.saturating_sub(1),
                self.master_key_previous.clone(),
            )
        });
        crate::crypto::MasterKeyRing::new(
            self.master_key_version,
            self.master_key.clone(),
            previous,
        )
    }
}

const fn default_master_key_version() -> i16 {
    1
}

/// Email delivery mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailMode {
    /// Do not deliver; only used in tests and early development.
    #[default]
    Discard,
    /// Write `.eml` files to a directory.
    File,
    /// Deliver through SMTP.
    Smtp,
}

/// What to do with outbound email.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailAuth {
    /// SMTP AUTH PLAIN/LOGIN with a password.
    #[default]
    Password,
    /// XOAUTH2 with an access token obtained from a refresh token.
    OAuth2,
}

/// OAuth2 client for outbound SMTP.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuth2Config {
    /// Application (client) id registered in the identity provider.
    #[serde(default)]
    pub client_id: String,
    /// Directory tenant; `consumers` for personal Microsoft accounts.
    #[serde(default = "default_oauth2_tenant")]
    pub tenant: String,
    /// Client secret; empty for a public client.
    #[serde(default)]
    pub client_secret: Secret,
    /// Space-separated scopes.
    #[serde(default = "default_oauth2_scope")]
    pub scope: String,
    /// Refresh token, only supplied at runtime from the database.
    #[serde(skip)]
    pub refresh_token: Secret,
}

impl OAuth2Config {
    /// Whether an application id has been configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.client_id.trim().is_empty()
    }

    /// Token endpoint for the configured tenant.
    #[must_use]
    pub fn token_endpoint(&self) -> String {
        format!(
            "{}/oauth2/v2.0/token",
            self.authority().trim_end_matches('/')
        )
    }

    /// Device authorization endpoint for the configured tenant.
    #[must_use]
    pub fn device_code_endpoint(&self) -> String {
        format!(
            "{}/oauth2/v2.0/devicecode",
            self.authority().trim_end_matches('/')
        )
    }

    fn authority(&self) -> String {
        let tenant = self.tenant.trim();
        let tenant = if tenant.is_empty() {
            "consumers"
        } else {
            tenant
        };
        format!("https://login.microsoftonline.com/{tenant}")
    }
}

impl Default for OAuth2Config {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            tenant: default_oauth2_tenant(),
            client_secret: Secret::default(),
            scope: default_oauth2_scope(),
            refresh_token: Secret::default(),
        }
    }
}

/// Outbound email settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    /// Delivery mode.
    #[serde(default)]
    pub mode: EmailMode,
    /// SMTP authentication method.
    #[serde(default)]
    pub auth: EmailAuth,
    /// OAuth2 client used when `auth` is `oauth2`.
    #[serde(default)]
    pub oauth2: OAuth2Config,
    /// SMTP host.
    #[serde(default)]
    pub host: String,
    /// SMTP port.
    #[serde(default = "default_smtp_port")]
    pub port: u16,
    /// SMTP username.
    #[serde(default)]
    pub username: String,
    /// SMTP password.
    #[serde(default)]
    pub password: Secret,
    /// Envelope sender.
    #[serde(default = "default_mail_from")]
    pub from: String,
    /// Visible sender name shown by mail clients. Empty keeps the address.
    #[serde(default)]
    pub from_name: String,
    /// Directory for `file` mode.
    #[serde(default = "default_mail_directory")]
    pub directory: String,
    /// Require TLS for SMTP (disable only for a local sink).
    #[serde(default = "default_mail_tls")]
    pub tls: bool,
    /// Shared secret that lets internal services send email through this
    /// instance. When empty, the gateway endpoint is disabled.
    #[serde(default)]
    pub gateway_token: Secret,
    /// Per-service tokens in `service=token` form, comma separated. When set,
    /// these replace `gateway_token`.
    #[serde(default)]
    pub gateway_tokens: Secret,
    /// Per-service visible sender names in `service=Name` form, comma separated.
    #[serde(default)]
    pub gateway_senders: Secret,
    /// Per-service delivery limit per minute.
    #[serde(default = "default_gateway_rate_limit")]
    pub gateway_rate_limit: u16,
}

impl Default for EmailConfig {
    fn default() -> Self {
        Self {
            mode: EmailMode::Discard,
            auth: EmailAuth::Password,
            oauth2: OAuth2Config::default(),
            host: String::new(),
            port: default_smtp_port(),
            username: String::new(),
            password: Secret::default(),
            from: default_mail_from(),
            from_name: String::new(),
            directory: default_mail_directory(),
            tls: default_mail_tls(),
            gateway_token: Secret::default(),
            gateway_tokens: Secret::default(),
            gateway_senders: Secret::default(),
            gateway_rate_limit: default_gateway_rate_limit(),
        }
    }
}

fn default_smtp_port() -> u16 {
    587
}

fn default_mail_from() -> String {
    "no-reply@localhost".to_owned()
}

fn default_mail_directory() -> String {
    "var/mail".to_owned()
}

fn default_gateway_rate_limit() -> u16 {
    60
}

fn default_mail_tls() -> bool {
    true
}

/// Profile image storage.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AvatarConfig {
    /// Directory that holds the uploaded images.
    #[serde(default = "default_avatar_directory")]
    pub directory: std::path::PathBuf,
    /// Maximum accepted upload size in bytes.
    #[serde(default = "default_avatar_max_bytes")]
    pub max_bytes: usize,
}

impl Default for AvatarConfig {
    fn default() -> Self {
        Self {
            directory: default_avatar_directory(),
            max_bytes: default_avatar_max_bytes(),
        }
    }
}

fn default_avatar_directory() -> std::path::PathBuf {
    std::path::PathBuf::from("var/avatars")
}

fn default_avatar_max_bytes() -> usize {
    2 * 1024 * 1024
}

fn default_oauth2_tenant() -> String {
    "consumers".to_owned()
}

fn default_oauth2_scope() -> String {
    "https://outlook.office.com/SMTP.Send offline_access".to_owned()
}

/// Platform administrators identified by identity id.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Identities allowed to change instance-wide settings.
    #[serde(default)]
    pub identity_ids: Vec<uuid::Uuid>,
}

/// Metrics settings.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Expose `/metrics`. Disabled by default.
    #[serde(default)]
    pub enabled: bool,
}

/// WebAuthn relying-party settings.
///
/// WebAuthn cannot use an IP address as relying-party identifier, so the
/// feature stays disabled until both `rp_id` and `rp_origin` point at a DNS
/// name served over HTTPS. The rest of the issuer configuration is independent.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebauthnConfig {
    /// Relying-party identifier; must be the console domain or a parent domain.
    #[serde(default)]
    pub rp_id: String,
    /// Browser origin where the console runs, for example
    /// `https://10-0-1-10.sslip.io`.
    #[serde(default)]
    pub rp_origin: String,
    /// Human-readable relying-party name shown by authenticators.
    #[serde(default = "default_webauthn_rp_name")]
    pub rp_name: String,
}

fn default_webauthn_rp_name() -> String {
    "NeoID".to_owned()
}

impl WebauthnConfig {
    /// Whether both relying-party values are present.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        !self.rp_id.trim().is_empty() && !self.rp_origin.trim().is_empty()
    }

    /// Parsed RP origin, if configured.
    #[must_use]
    pub fn origin(&self) -> Option<Url> {
        Url::parse(self.rp_origin.trim()).ok()
    }

    /// Trimmed relying-party identifier.
    #[must_use]
    pub fn id(&self) -> &str {
        self.rp_id.trim()
    }

    /// Trimmed relying-party display name, defaulting to `NeoID`.
    #[must_use]
    pub fn name(&self) -> &str {
        let name = self.rp_name.trim();
        if name.is_empty() { "NeoID" } else { name }
    }
}

/// Validated application configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Runtime environment.
    pub environment: Environment,
    /// Public issuer identifier.
    pub issuer: Url,
    /// Address the HTTP server binds to.
    pub listen: SocketAddr,
    /// Database settings.
    #[serde(default)]
    pub database: DatabaseConfig,
    /// Security settings.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Metrics settings.
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// WebAuthn/passkey settings.
    #[serde(default)]
    pub webauthn: WebauthnConfig,
    /// Platform administrators.
    #[serde(default)]
    pub admin: AdminConfig,
    /// Outbound email.
    #[serde(default)]
    pub email: EmailConfig,
    /// Profile images.
    #[serde(default)]
    pub avatar: AvatarConfig,
}

/// Configuration failure. Never includes secret values.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read configuration at {path}: {source}")]
    Read {
        /// Path that was attempted.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid TOML or has the wrong shape.
    #[error("cannot parse configuration: {0}")]
    Parse(#[from] toml::de::Error),
    /// A value parsed but violates a rule.
    #[error("{field}: {reason}")]
    Invalid {
        /// Dotted field or variable name.
        field: String,
        /// Human-readable reason.
        reason: String,
    },
    /// A `*_FILE` secret could not be read.
    #[error("cannot read {variable} from {path}: {source}")]
    SecretFile {
        /// Variable whose value comes from a file.
        variable: &'static str,
        /// File that was attempted.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// An environment override could not be parsed.
    #[error("invalid value for {variable}")]
    Environment {
        /// Variable name.
        variable: &'static str,
    },
}

impl Config {
    /// Reads, overrides, parses and validates configuration.
    pub fn load(path: impl AsRef<FsPath>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.display().to_string(),
            source,
        })?;
        let mut config: Self = toml::from_str(&content)?;
        let overrides = read_environment()?;
        config.apply_environment(|name| overrides.get(name).cloned())?;
        config.validate()?;
        Ok(config)
    }

    /// Parses configuration from a TOML string without reading the environment.
    pub fn from_toml(content: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(content)?;
        config.validate()?;
        Ok(config)
    }

    /// Applies `NEOID_*` overrides using the given lookup function.
    #[allow(clippy::too_many_lines)]
    pub fn apply_environment(
        &mut self,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<(), ConfigError> {
        if let Some(value) = lookup("NEOID_ENVIRONMENT") {
            self.environment = match value.as_str() {
                "development" => Environment::Development,
                "production" => Environment::Production,
                _ => {
                    return Err(ConfigError::Environment {
                        variable: "NEOID_ENVIRONMENT",
                    });
                }
            };
        }
        if let Some(value) = lookup("NEOID_ISSUER") {
            self.issuer = value.parse().map_err(|_| ConfigError::Environment {
                variable: "NEOID_ISSUER",
            })?;
        }
        if let Some(value) = lookup("NEOID_LISTEN") {
            self.listen = value.parse().map_err(|_| ConfigError::Environment {
                variable: "NEOID_LISTEN",
            })?;
        }
        if let Some(value) = lookup("NEOID_DATABASE_URL") {
            self.database.url = Secret::new(value);
        }
        if let Some(value) = lookup("NEOID_DATABASE_MAX_CONNECTIONS") {
            self.database.max_connections =
                value.parse().map_err(|_| ConfigError::Environment {
                    variable: "NEOID_DATABASE_MAX_CONNECTIONS",
                })?;
        }
        if let Some(value) = lookup("NEOID_COOKIE_SECURE") {
            self.security.cookie_secure = value.parse().map_err(|_| ConfigError::Environment {
                variable: "NEOID_COOKIE_SECURE",
            })?;
        }
        if let Some(value) = lookup("NEOID_MASTER_KEY") {
            self.security.master_key = Secret::new(value);
        }
        if let Some(value) = lookup("NEOID_MASTER_KEY_PREVIOUS") {
            self.security.master_key_previous = Secret::new(value);
        }
        if let Some(value) = lookup("NEOID_MASTER_KEY_VERSION") {
            self.security.master_key_version =
                value.parse().map_err(|_| ConfigError::Environment {
                    variable: "NEOID_MASTER_KEY_VERSION",
                })?;
        }
        if let Some(value) = lookup("NEOID_METRICS_ENABLED") {
            self.metrics.enabled = value.parse().map_err(|_| ConfigError::Environment {
                variable: "NEOID_METRICS_ENABLED",
            })?;
        }
        if let Some(value) = lookup("NEOID_WEBAUTHN_RP_ID") {
            self.webauthn.rp_id = value;
        }
        if let Some(value) = lookup("NEOID_WEBAUTHN_RP_ORIGIN") {
            self.webauthn.rp_origin = value;
        }
        if let Some(value) = lookup("NEOID_WEBAUTHN_RP_NAME") {
            self.webauthn.rp_name = value;
        }
        if let Some(value) = lookup("NEOID_EMAIL_MODE") {
            self.email.mode = match value.as_str() {
                "discard" => EmailMode::Discard,
                "file" => EmailMode::File,
                "smtp" => EmailMode::Smtp,
                _ => {
                    return Err(ConfigError::Environment {
                        variable: "NEOID_EMAIL_MODE",
                    });
                }
            };
        }
        if let Some(value) = lookup("NEOID_EMAIL_HOST") {
            self.email.host = value;
        }
        if let Some(value) = lookup("NEOID_EMAIL_PORT") {
            self.email.port = value.parse().map_err(|_| ConfigError::Environment {
                variable: "NEOID_EMAIL_PORT",
            })?;
        }
        if let Some(value) = lookup("NEOID_EMAIL_USERNAME") {
            self.email.username = value;
        }
        if let Some(value) = lookup("NEOID_EMAIL_PASSWORD") {
            self.email.password = Secret::new(value);
        }
        if let Some(value) = lookup("NEOID_EMAIL_FROM") {
            self.email.from = value;
        }
        if let Some(value) = lookup("NEOID_EMAIL_FROM_NAME") {
            self.email.from_name = value;
        }
        if let Some(value) = lookup("NEOID_EMAIL_DIRECTORY") {
            self.email.directory = value;
        }
        if let Some(value) = lookup("NEOID_EMAIL_TLS") {
            self.email.tls = value.parse().map_err(|_| ConfigError::Environment {
                variable: "NEOID_EMAIL_TLS",
            })?;
        }
        if let Some(value) = lookup("NEOID_EMAIL_GATEWAY_TOKEN") {
            self.email.gateway_token = Secret::new(value);
        }
        if let Some(value) = lookup("NEOID_EMAIL_GATEWAY_TOKENS") {
            self.email.gateway_tokens = Secret::new(value);
        }
        if let Some(value) = lookup("NEOID_EMAIL_GATEWAY_SENDERS") {
            self.email.gateway_senders = Secret::new(value);
        }
        if let Some(value) = lookup("NEOID_EMAIL_GATEWAY_RATE_LIMIT") {
            self.email.gateway_rate_limit =
                value.parse().map_err(|_| ConfigError::Environment {
                    variable: "NEOID_EMAIL_GATEWAY_RATE_LIMIT",
                })?;
        }
        if let Some(value) = lookup("NEOID_EMAIL_AUTH") {
            self.email.auth = match value.as_str() {
                "password" => EmailAuth::Password,
                "oauth2" => EmailAuth::OAuth2,
                _ => {
                    return Err(ConfigError::Environment {
                        variable: "NEOID_EMAIL_AUTH",
                    });
                }
            };
        }
        if let Some(value) = lookup("NEOID_EMAIL_OAUTH2_CLIENT_ID") {
            self.email.oauth2.client_id = value;
        }
        if let Some(value) = lookup("NEOID_EMAIL_OAUTH2_TENANT") {
            self.email.oauth2.tenant = value;
        }
        if let Some(value) = lookup("NEOID_EMAIL_OAUTH2_CLIENT_SECRET") {
            self.email.oauth2.client_secret = Secret::new(value);
        }
        if let Some(value) = lookup("NEOID_EMAIL_OAUTH2_SCOPE") {
            self.email.oauth2.scope = value;
        }
        if let Some(value) = lookup("NEOID_AVATAR_DIRECTORY") {
            self.avatar.directory = std::path::PathBuf::from(value);
        }
        if let Some(value) = lookup("NEOID_AVATAR_MAX_BYTES") {
            self.avatar.max_bytes = value.parse().map_err(|_| ConfigError::Environment {
                variable: "NEOID_AVATAR_MAX_BYTES",
            })?;
        }
        if let Some(value) = lookup("NEOID_ADMIN_IDENTITIES") {
            let mut identities = Vec::new();
            for item in value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
            {
                let identity = item.parse().map_err(|_| ConfigError::Environment {
                    variable: "NEOID_ADMIN_IDENTITIES",
                })?;
                identities.push(identity);
            }
            self.admin.identity_ids = identities;
        }
        if let Some(value) = lookup("NEOID_TRUSTED_PROXIES") {
            self.security.trusted_proxies = value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect();
        }
        Ok(())
    }

    /// Applies the rules that depend on the environment.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<(), ConfigError> {
        let production = self.environment.is_production();

        if production && self.issuer.scheme() != "https" {
            return Err(invalid("issuer", "must use https in production"));
        }
        if self.issuer.cannot_be_a_base() || self.issuer.host().is_none() {
            return Err(invalid("issuer", "must be an absolute URL with a host"));
        }
        if self.issuer.query().is_some() || self.issuer.fragment().is_some() {
            return Err(invalid("issuer", "must not contain a query or fragment"));
        }
        if self.issuer.path().len() > 1 && self.issuer.path().ends_with('/') {
            return Err(invalid("issuer", "must not end with a slash"));
        }

        if self.database.url.is_empty() {
            return Err(invalid("database.url", "must not be empty"));
        }
        if !(self.database.url.expose().starts_with("postgres://")
            || self.database.url.expose().starts_with("postgresql://"))
        {
            return Err(invalid("database.url", "must be a postgres:// URL"));
        }
        if production {
            let url = Url::parse(self.database.url.expose())
                .map_err(|_| invalid("database.url", "must be a valid URL"))?;
            let ssl_mode = url
                .query_pairs()
                .find(|(key, _)| key == "sslmode")
                .map(|(_, value)| value.into_owned());
            if !matches!(ssl_mode.as_deref(), Some("verify-full" | "verify-ca")) {
                return Err(invalid(
                    "database.url",
                    "must use sslmode=verify-full or verify-ca in production",
                ));
            }
        }
        if self.database.max_connections == 0 {
            return Err(invalid("database.max_connections", "must be at least 1"));
        }

        if production && !self.security.cookie_secure {
            return Err(invalid(
                "security.cookie_secure",
                "must be true in production",
            ));
        }
        if self.email.mode == EmailMode::Smtp
            && (self.email.host.is_empty() || self.email.port == 0 || self.email.from.is_empty())
        {
            return Err(invalid("email", "smtp mode requires host, port and from"));
        }
        if self.email.mode == EmailMode::File && self.email.directory.is_empty() {
            return Err(invalid("email.directory", "must not be empty"));
        }
        if !self.email.gateway_token.is_empty() && self.email.gateway_token.len() < 32 {
            return Err(invalid("email.gateway_token", "must be at least 32 bytes"));
        }
        if !self.email.gateway_tokens.is_empty() {
            for entry in self.email.gateway_tokens.expose().split(',') {
                let Some((service, token)) = entry.trim().split_once('=') else {
                    return Err(invalid(
                        "email.gateway_tokens",
                        "entries must use service=token",
                    ));
                };
                if service.trim().is_empty() || token.trim().len() < 32 {
                    return Err(invalid(
                        "email.gateway_tokens",
                        "each service needs a name and a token of at least 32 bytes",
                    ));
                }
            }
        }
        self.validate_avatar()?;
        if self.email.mode == EmailMode::Smtp
            && self.email.auth == EmailAuth::OAuth2
            && !self.email.oauth2.is_configured()
        {
            return Err(invalid(
                "email.oauth2",
                "oauth2 authentication requires a client id",
            ));
        }
        if production && self.security.master_key.len() < 32 {
            return Err(invalid(
                "security.master_key",
                "must be at least 32 bytes in production",
            ));
        }
        if self.security.master_key_version < 1 {
            return Err(invalid("security.master_key_version", "must be at least 1"));
        }
        if !self.security.master_key_previous.is_empty() {
            if self.security.master_key_version < 2 {
                return Err(invalid(
                    "security.master_key_previous",
                    "requires security.master_key_version >= 2",
                ));
            }
            if self.security.master_key_previous == self.security.master_key {
                return Err(invalid(
                    "security.master_key_previous",
                    "must differ from security.master_key",
                ));
            }
            if production && self.security.master_key_previous.len() < 32 {
                return Err(invalid(
                    "security.master_key_previous",
                    "must be at least 32 bytes in production",
                ));
            }
        }
        for proxy in &self.security.trusted_proxies {
            if !is_address_or_cidr(proxy) {
                return Err(invalid(
                    "security.trusted_proxies",
                    "must contain IP addresses or CIDR blocks",
                ));
            }
        }

        self.validate_webauthn(production)?;

        Ok(())
    }

    fn validate_avatar(&self) -> Result<(), ConfigError> {
        if self.avatar.directory.as_os_str().is_empty() {
            return Err(invalid("avatar.directory", "must not be empty"));
        }
        if !(1024..=2 * 1024 * 1024).contains(&self.avatar.max_bytes) {
            return Err(invalid(
                "avatar.max_bytes",
                "must be between 1024 and 2097152 bytes",
            ));
        }
        Ok(())
    }

    fn validate_webauthn(&self, production: bool) -> Result<(), ConfigError> {
        let rp_id = self.webauthn.id();
        let rp_origin = self.webauthn.rp_origin.trim();
        match (rp_id.is_empty(), rp_origin.is_empty()) {
            (true, true) => Ok(()),
            (false, false) => {
                let origin = Url::parse(rp_origin).map_err(|_| {
                    invalid("webauthn.rp_origin", "must be an absolute URL with a host")
                })?;
                if origin.query().is_some() || origin.fragment().is_some() || origin.path() != "/" {
                    return Err(invalid(
                        "webauthn.rp_origin",
                        "must be a bare origin without path, query or fragment",
                    ));
                }
                let secure_scheme = origin.scheme() == "https"
                    || (!production
                        && origin.scheme() == "http"
                        && matches!(origin.host_str(), Some("localhost" | "127.0.0.1")));
                if !secure_scheme {
                    return Err(invalid(
                        "webauthn.rp_origin",
                        "must use https (http is only accepted for localhost in development)",
                    ));
                }
                let Some(domain) = origin.domain() else {
                    return Err(invalid(
                        "webauthn.rp_origin",
                        "must use a DNS domain; WebAuthn does not accept IP addresses",
                    ));
                };
                if domain != rp_id && !domain.ends_with(&format!(".{rp_id}")) {
                    return Err(invalid(
                        "webauthn.rp_id",
                        "must be the rp_origin domain or a parent domain",
                    ));
                }
                Ok(())
            }
            _ => Err(invalid(
                "webauthn",
                "rp_id and rp_origin must be configured together",
            )),
        }
    }
}

/// Environment variables understood by [`Config::apply_environment`].
const ENVIRONMENT_VARIABLES: &[&str] = &[
    "NEOID_ENVIRONMENT",
    "NEOID_ISSUER",
    "NEOID_LISTEN",
    "NEOID_DATABASE_URL",
    "NEOID_DATABASE_MAX_CONNECTIONS",
    "NEOID_COOKIE_SECURE",
    "NEOID_MASTER_KEY",
    "NEOID_MASTER_KEY_PREVIOUS",
    "NEOID_MASTER_KEY_VERSION",
    "NEOID_METRICS_ENABLED",
    "NEOID_WEBAUTHN_RP_ID",
    "NEOID_WEBAUTHN_RP_ORIGIN",
    "NEOID_WEBAUTHN_RP_NAME",
    "NEOID_TRUSTED_PROXIES",
    "NEOID_ADMIN_IDENTITIES",
    "NEOID_EMAIL_MODE",
    "NEOID_EMAIL_HOST",
    "NEOID_EMAIL_PORT",
    "NEOID_EMAIL_USERNAME",
    "NEOID_EMAIL_PASSWORD",
    "NEOID_EMAIL_FROM",
    "NEOID_EMAIL_FROM_NAME",
    "NEOID_EMAIL_DIRECTORY",
    "NEOID_EMAIL_TLS",
    "NEOID_EMAIL_GATEWAY_TOKEN",
    "NEOID_EMAIL_GATEWAY_TOKENS",
    "NEOID_EMAIL_GATEWAY_SENDERS",
    "NEOID_EMAIL_GATEWAY_RATE_LIMIT",
    "NEOID_EMAIL_AUTH",
    "NEOID_EMAIL_OAUTH2_CLIENT_ID",
    "NEOID_EMAIL_OAUTH2_TENANT",
    "NEOID_EMAIL_OAUTH2_CLIENT_SECRET",
    "NEOID_EMAIL_OAUTH2_SCOPE",
    "NEOID_AVATAR_DIRECTORY",
    "NEOID_AVATAR_MAX_BYTES",
];

/// Reads every override from the process environment.
///
/// A variable may be replaced by a `_FILE` companion holding the value, which
/// is how Docker secrets and systemd `LoadCredential` pass secrets without
/// exposing them in `docker inspect` or the environment.
fn read_environment() -> Result<std::collections::BTreeMap<&'static str, String>, ConfigError> {
    resolve_environment(
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path),
    )
}

fn resolve_environment(
    lookup: impl Fn(&str) -> Option<String>,
    read_file: impl Fn(&str) -> Result<String, std::io::Error>,
) -> Result<std::collections::BTreeMap<&'static str, String>, ConfigError> {
    let mut values = std::collections::BTreeMap::new();
    for &variable in ENVIRONMENT_VARIABLES {
        if let Some(value) = lookup(variable) {
            values.insert(variable, value);
            continue;
        }
        let file_variable = format!("{variable}_FILE");
        if let Some(path) = lookup(&file_variable) {
            let value = read_file(&path).map_err(|source| ConfigError::SecretFile {
                variable,
                path: path.clone(),
                source,
            })?;
            values.insert(variable, value.trim_end_matches(['\n', '\r']).to_owned());
        }
    }
    Ok(values)
}

fn invalid(field: &str, reason: &str) -> ConfigError {
    ConfigError::Invalid {
        field: field.to_owned(),
        reason: reason.to_owned(),
    }
}

/// Returns true when `ip` matches an address or CIDR in `entries`.
#[must_use]
pub fn is_trusted_proxy(ip: std::net::IpAddr, entries: &[String]) -> bool {
    entries.iter().any(|entry| matches_network(ip, entry))
}

fn matches_network(ip: std::net::IpAddr, entry: &str) -> bool {
    if let Ok(single) = entry.parse::<std::net::IpAddr>() {
        return single == ip;
    }
    let Some((address, prefix)) = entry.split_once('/') else {
        return false;
    };
    let Ok(network) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match (ip, network) {
        (std::net::IpAddr::V4(ip), std::net::IpAddr::V4(network)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            u32::from(ip) & mask == u32::from(network) & mask
        }
        (std::net::IpAddr::V6(ip), std::net::IpAddr::V6(network)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            u128::from(ip) & mask == u128::from(network) & mask
        }
        _ => false,
    }
}

fn is_address_or_cidr(value: &str) -> bool {
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(address) = address.parse::<std::net::IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match address {
        std::net::IpAddr::V4(_) => prefix <= 32,
        std::net::IpAddr::V6(_) => prefix <= 128,
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, ConfigError, Environment, Secret};

    const DEVELOPMENT: &str = r#"
        environment = "development"
        issuer = "http://localhost:8080"
        listen = "127.0.0.1:8080"

        [database]
        url = "postgres://neoid:neoid@localhost:5432/neoid"
    "#;

    const PRODUCTION: &str = r#"
        environment = "production"
        issuer = "https://id.example.com"
        listen = "0.0.0.0:8080"

        [database]
        url = "postgres://neoid:secret@db:5432/neoid?sslmode=verify-full"

        [security]
        cookie_secure = true
        master_key = "0123456789abcdef0123456789abcdef"

        [metrics]
        enabled = true
    "#;

    fn production_with(change: impl FnOnce(&mut Config)) -> Result<Config, ConfigError> {
        let mut config = Config::from_toml(PRODUCTION).expect("valid production config");
        change(&mut config);
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn accepts_a_valid_development_config() {
        let config = Config::from_toml(DEVELOPMENT).expect("valid");
        assert_eq!(config.environment, Environment::Development);
        assert_eq!(config.listen.port(), 8080);
        assert_eq!(config.database.max_connections, 10);
        assert!(!config.security.cookie_secure);
    }

    #[test]
    fn accepts_a_valid_production_config() {
        let config = Config::from_toml(PRODUCTION).expect("valid");
        assert!(config.environment.is_production());
        assert!(config.metrics.enabled);
        assert_eq!(config.security.master_key.len(), 32);
    }

    #[test]
    fn validates_gateway_service_tokens() {
        production_with(|config| {
            config.email.gateway_tokens = Secret::new(
                "neolist=0123456789abcdef0123456789abcdef,neodos=fedcba9876543210fedcba9876543210",
            );
            config.email.gateway_rate_limit = 30;
        })
        .expect("valid per-service tokens");

        let invalid = production_with(|config| {
            config.email.gateway_tokens = Secret::new("neolist=short");
        });
        assert!(invalid.is_err());
    }

    #[test]
    fn accepts_webauthn_with_a_dns_origin() {
        let config = production_with(|config| {
            config.webauthn.rp_id = "10-0-1-10.sslip.io".to_owned();
            config.webauthn.rp_origin = "https://10-0-1-10.sslip.io".to_owned();
        })
        .expect("valid webauthn");
        assert!(config.webauthn.is_enabled());
        assert_eq!(config.webauthn.id(), "10-0-1-10.sslip.io");
    }

    #[test]
    fn rejects_an_ip_webauthn_origin() {
        let error = production_with(|config| {
            config.webauthn.rp_id = "10.0.1.10".to_owned();
            config.webauthn.rp_origin = "https://10.0.1.10".to_owned();
        })
        .expect_err("ip origins are not valid rp ids");
        assert!(error.to_string().contains("rp_origin"), "{error}");
    }

    #[test]
    fn requires_both_webauthn_values() {
        let error = production_with(|config| {
            config.webauthn.rp_id = "id.example.com".to_owned();
        })
        .expect_err("partial configuration is rejected");
        assert!(error.to_string().contains("webauthn"), "{error}");
    }

    #[test]
    fn allows_http_localhost_webauthn_only_in_development() {
        let mut config = Config::from_toml(DEVELOPMENT).expect("valid");
        config.webauthn.rp_id = "localhost".to_owned();
        config.webauthn.rp_origin = "http://localhost:8080".to_owned();
        config.validate().expect("development localhost is allowed");

        let error = production_with(|config| {
            config.webauthn.rp_id = "localhost".to_owned();
            config.webauthn.rp_origin = "http://localhost:8080".to_owned();
        })
        .expect_err("http is not accepted in production");
        assert!(error.to_string().contains("rp_origin"), "{error}");
    }

    #[test]
    fn rejects_http_issuer_in_production() {
        let error = production_with(|config| {
            config.issuer = "http://id.example.com".parse().expect("url");
        })
        .expect_err("must fail");
        assert!(error.to_string().contains("issuer"));
    }

    #[test]
    fn rejects_insecure_cookies_in_production() {
        let error =
            production_with(|config| config.security.cookie_secure = false).expect_err("must fail");
        assert!(error.to_string().contains("cookie_secure"));
    }

    #[test]
    fn rejects_short_master_key_in_production() {
        let error = production_with(|config| config.security.master_key = Secret::from("short"))
            .expect_err("must fail");
        assert!(error.to_string().contains("master_key"));
    }

    #[test]
    fn parses_platform_administrators() {
        let mut config = Config::from_toml(PRODUCTION).expect("valid");
        let identity = "085592d9-c876-4311-93bf-d300c28982c7";
        config
            .apply_environment(|name| {
                (name == "NEOID_ADMIN_IDENTITIES").then(|| identity.to_owned())
            })
            .expect("override");
        assert_eq!(config.admin.identity_ids.len(), 1);

        let error = config
            .apply_environment(|name| (name == "NEOID_ADMIN_IDENTITIES").then(|| "nope".to_owned()))
            .expect_err("invalid uuid");
        assert!(matches!(error, ConfigError::Environment { .. }));
    }

    #[test]
    fn rejects_plaintext_database_connections_in_production() {
        let error = production_with(|config| {
            config.database.url = Secret::from("postgres://neoid:secret@db:5432/neoid");
        })
        .expect_err("must fail");
        assert!(error.to_string().contains("sslmode"), "{error}");
    }

    #[test]
    fn matches_trusted_proxies() {
        let entries = vec!["10.0.0.1".to_owned(), "192.168.0.0/16".to_owned()];
        assert!(super::is_trusted_proxy(
            "10.0.0.1".parse().expect("ip"),
            &entries
        ));
        assert!(super::is_trusted_proxy(
            "192.168.4.9".parse().expect("ip"),
            &entries
        ));
        assert!(!super::is_trusted_proxy(
            "10.0.0.2".parse().expect("ip"),
            &entries
        ));
        assert!(!super::is_trusted_proxy(
            "172.16.0.1".parse().expect("ip"),
            &entries
        ));
    }

    #[test]
    fn rejects_non_postgres_database_urls() {
        let error = production_with(|config| config.database.url = Secret::from("mysql://db"));
        assert!(error.is_err());
    }

    #[test]
    fn rejects_issuer_with_query() {
        let error = production_with(|config| {
            config.issuer = "https://id.example.com?debug=1".parse().expect("url");
        })
        .expect_err("must fail");
        assert!(error.to_string().contains("query"));
    }

    #[test]
    fn accepts_ip_addresses_and_cidr_blocks_as_proxies() {
        production_with(|config| {
            config.security.trusted_proxies =
                vec!["10.0.0.1".to_owned(), "192.168.0.0/16".to_owned()];
        })
        .expect("valid proxies");

        let error = production_with(|config| {
            config.security.trusted_proxies = vec!["not-an-address".to_owned()];
        })
        .expect_err("must fail");
        assert!(error.to_string().contains("trusted_proxies"));
    }

    #[test]
    fn applies_environment_overrides() {
        let mut config = Config::from_toml(DEVELOPMENT).expect("valid");
        config
            .apply_environment(|name| match name {
                "NEOID_LISTEN" => Some("0.0.0.0:9090".to_owned()),
                "NEOID_DATABASE_URL" => Some("postgres://user:pass@db/neoid".to_owned()),
                "NEOID_TRUSTED_PROXIES" => Some("10.0.0.1, 10.0.0.0/8".to_owned()),
                "NEOID_METRICS_ENABLED" => Some("true".to_owned()),
                _ => None,
            })
            .expect("overrides apply");
        config.validate().expect("still valid");

        assert_eq!(config.listen.port(), 9090);
        assert_eq!(
            config.database.url.expose(),
            "postgres://user:pass@db/neoid"
        );
        assert_eq!(config.security.trusted_proxies.len(), 2);
        assert!(config.metrics.enabled);
    }

    #[test]
    fn rejects_invalid_environment_override() {
        let mut config = Config::from_toml(DEVELOPMENT).expect("valid");
        let error = config
            .apply_environment(|name| (name == "NEOID_COOKIE_SECURE").then(|| "maybe".to_owned()))
            .expect_err("must fail");
        assert!(matches!(error, ConfigError::Environment { .. }));
    }

    #[test]
    fn reads_overrides_from_files() {
        let lookup = |name: &str| match name {
            "NEOID_DATABASE_URL_FILE" => Some("/run/secrets/database_url".to_owned()),
            "NEOID_MASTER_KEY_FILE" => Some("/run/secrets/master_key".to_owned()),
            _ => None,
        };
        let read = |path: &str| {
            Ok(if path.ends_with("database_url") {
                "postgres://neoid:secret@db:5432/neoid\n".to_owned()
            } else {
                "0123456789abcdef0123456789abcdef".to_owned()
            })
        };
        let values = super::resolve_environment(lookup, read).expect("resolves");
        assert_eq!(
            values.get("NEOID_DATABASE_URL").map(String::as_str),
            Some("postgres://neoid:secret@db:5432/neoid")
        );
        assert_eq!(values.get("NEOID_MASTER_KEY").map(String::len), Some(32));
    }

    #[test]
    fn reports_unreadable_secret_files() {
        let lookup = |name: &str| (name == "NEOID_MASTER_KEY_FILE").then(|| "/missing".to_owned());
        let error = super::resolve_environment(lookup, |_| {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        })
        .expect_err("must fail");
        assert!(matches!(error, ConfigError::SecretFile { .. }));
    }

    #[test]
    fn accepts_a_database_url_from_the_environment() {
        let content = r#"
            environment = "production"
            issuer = "https://id.example.com"
            listen = "0.0.0.0:8080"

            [security]
            cookie_secure = true
            master_key = "0123456789abcdef0123456789abcdef"
        "#;
        let mut config: Config = toml::from_str(content).expect("parses without a database");
        assert!(config.database.url.is_empty());
        config
            .apply_environment(|name| {
                (name == "NEOID_DATABASE_URL")
                    .then(|| "postgres://neoid:secret@db:5432/neoid?sslmode=verify-full".to_owned())
            })
            .expect("override");
        config.validate().expect("valid");
    }

    #[test]
    fn never_prints_secrets() {
        let config = Config::from_toml(PRODUCTION).expect("valid");
        let debug = format!("{config:?}");
        assert!(!debug.contains("0123456789abcdef"), "{debug}");
        assert!(!debug.contains("neoid:secret"), "{debug}");
        assert!(debug.contains("Secret(***)"));
    }

    #[test]
    fn never_prints_oauth2_secrets() {
        let mut config = Config::from_toml(PRODUCTION).expect("valid");
        config.email.oauth2.client_secret = Secret::new("client-secret-value");
        config.email.oauth2.refresh_token = Secret::new("refresh-token-value");
        let debug = format!("{config:?}");
        assert!(!debug.contains("client-secret-value"), "{debug}");
        assert!(!debug.contains("refresh-token-value"), "{debug}");
    }

    #[test]
    fn defaults_master_key_version_to_one() {
        let config = Config::from_toml(DEVELOPMENT).expect("valid");
        assert_eq!(config.security.master_key_version, 1);
        assert!(config.security.master_key_previous.is_empty());
        let ring = config.security.key_ring();
        assert_eq!(ring.active_version(), 1);
        assert_eq!(ring.previous_version(), None);
    }

    #[test]
    fn builds_a_key_ring_with_a_previous_key() {
        let mut config = Config::from_toml(PRODUCTION).expect("valid");
        config.security.master_key = Secret::new("new-master-key-0123456789abcdef0");
        config.security.master_key_previous = Secret::new("old-master-key-0123456789abcdef0");
        config.security.master_key_version = 2;
        config.validate().expect("valid rotation config");
        let ring = config.security.key_ring();
        assert_eq!(ring.active_version(), 2);
        assert_eq!(ring.previous_version(), Some(1));
        assert_eq!(ring.active_key(), "new-master-key-0123456789abcdef0");
        assert_eq!(
            ring.key_for(1).expect("previous"),
            "old-master-key-0123456789abcdef0"
        );
    }

    #[test]
    fn rejects_previous_key_without_a_bumped_version() {
        let error = production_with(|config| {
            config.security.master_key_previous = Secret::new("old-master-key-0123456789abcdef");
        })
        .expect_err("must fail");
        assert!(error.to_string().contains("master_key_previous"));
    }

    #[test]
    fn rejects_a_previous_key_equal_to_the_active_one() {
        let error = production_with(|config| {
            config.security.master_key_previous = Secret::new("0123456789abcdef0123456789abcdef");
            config.security.master_key_version = 2;
        })
        .expect_err("must fail");
        assert!(error.to_string().contains("master_key_previous"));
    }

    #[test]
    fn applies_master_key_version_overrides() {
        let mut config = Config::from_toml(DEVELOPMENT).expect("valid");
        config
            .apply_environment(|name| match name {
                "NEOID_MASTER_KEY_VERSION" => Some("3".to_owned()),
                "NEOID_MASTER_KEY_PREVIOUS" => Some("old-key".to_owned()),
                _ => None,
            })
            .expect("overrides");
        assert_eq!(config.security.master_key_version, 3);
        assert_eq!(config.security.master_key_previous.expose(), "old-key");
    }
}
