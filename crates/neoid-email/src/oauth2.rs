//! OAuth2 tokens for SMTP `XOAUTH2` authentication.
//!
//! Providers such as Outlook.com and Exchange Online no longer accept a
//! username and password over SMTP. The server keeps a refresh token (encrypted
//! in `email_settings`) and exchanges it for short-lived access tokens, which
//! `lettre` sends with the `XOAUTH2` mechanism.
//!
//! The refresh token is obtained once with the device authorization grant from
//! [`start_device_flow`] and [`wait_for_device_token`], used by the
//! `neoid-server email-oauth2` command.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use neoid_core::config::OAuth2Config;
use serde::Deserialize;
use thiserror::Error;

/// Refresh an access token this long before it actually expires.
const EXPIRY_SKEW: Duration = Duration::from_secs(60);

/// Fallback lifetime when a token response omits `expires_in`.
const DEFAULT_LIFETIME: u64 = 3600;

/// An access token and, when the provider rotates it, the new refresh token.
#[derive(Debug, Clone)]
pub struct TokenGrant {
    /// Token sent as the SMTP password with `XOAUTH2`.
    pub access_token: String,
    /// Replacement refresh token, if the provider returned one.
    pub refresh_token: Option<String>,
}

/// OAuth2 failures. Messages never include token values.
#[derive(Debug, Error)]
pub enum OAuth2Error {
    /// No client id or refresh token is available.
    #[error("oauth2 is not configured")]
    NotConfigured,
    /// The HTTP request could not be completed.
    #[error("oauth2 transport failed")]
    Transport,
    /// The endpoint returned an unexpected status.
    #[error("oauth2 endpoint returned status {0}")]
    Status(u16),
    /// The response body could not be understood.
    #[error("oauth2 response is invalid")]
    Protocol,
    /// The user did not authorize the device code in time.
    #[error("the device code expired")]
    Expired,
    /// The user rejected the device code.
    #[error("the authorization was denied")]
    Denied,
}

/// HTTP transport used to reach the token endpoint.
trait TokenSource: Send + Sync {
    fn post(&self, url: &str, form: &[(&str, &str)]) -> Result<(u16, String), OAuth2Error>;
}

/// Real transport backed by `ureq`.
struct HttpSource;

impl TokenSource for HttpSource {
    fn post(&self, url: &str, form: &[(&str, &str)]) -> Result<(u16, String), OAuth2Error> {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(15))
            .build();
        match agent.post(url).send_form(form) {
            Ok(response) => Ok((
                response.status(),
                response.into_string().map_err(|_| OAuth2Error::Protocol)?,
            )),
            Err(ureq::Error::Status(status, response)) => {
                Ok((status, response.into_string().unwrap_or_default()))
            }
            Err(ureq::Error::Transport(_)) => Err(OAuth2Error::Transport),
        }
    }
}

#[derive(Debug, Deserialize)]
struct TokenPayload {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DevicePayload {
    #[serde(default)]
    device_code: String,
    #[serde(default)]
    user_code: String,
    #[serde(default)]
    verification_uri: String,
    #[serde(default = "default_interval")]
    interval: u64,
    #[serde(default = "default_device_expiry")]
    expires_in: u64,
}

const fn default_interval() -> u64 {
    5
}

const fn default_device_expiry() -> u64 {
    900
}

/// A pending device authorization.
#[derive(Debug, Clone)]
pub struct DeviceFlow {
    /// Opaque code used while polling.
    pub device_code: String,
    /// Code the user types at `verification_uri`.
    pub user_code: String,
    /// Page where the code is entered.
    pub verification_uri: String,
    /// Seconds between polls.
    pub interval: u64,
    /// Seconds until the code expires.
    pub expires_in: u64,
}

/// Result of one token request.
enum Exchange {
    /// The provider issued a token.
    Grant(Grant),
    /// The device authorization is still pending.
    Pending,
    /// The provider asked to slow down the polling.
    SlowDown,
}

struct Grant {
    access_token: String,
    refresh_token: Option<String>,
    lifetime: Duration,
}

struct CachedToken {
    access_token: String,
    refresh_token: String,
    expires_at: Instant,
}

/// Exchanges refresh tokens for access tokens and caches the result.
pub struct TokenProvider {
    config: OAuth2Config,
    source: Box<dyn TokenSource>,
    cache: Mutex<Option<CachedToken>>,
}

impl TokenProvider {
    /// Builds a provider for the configured client.
    #[must_use]
    pub fn new(config: OAuth2Config) -> Self {
        Self::with_source(config, Box::new(HttpSource))
    }

    fn with_source(config: OAuth2Config, source: Box<dyn TokenSource>) -> Self {
        Self {
            config,
            source,
            cache: Mutex::new(None),
        }
    }

    /// Returns a valid access token for the given refresh token.
    ///
    /// Reuses the cached token until it is within [`EXPIRY_SKEW`] of expiring.
    ///
    /// # Errors
    ///
    /// Fails when OAuth2 is not configured or the provider rejects the token.
    pub fn access_token(&self, refresh_token: &str) -> Result<TokenGrant, OAuth2Error> {
        if !self.config.is_configured() || refresh_token.trim().is_empty() {
            return Err(OAuth2Error::NotConfigured);
        }
        {
            let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(cached) = cache.as_ref()
                && cached.refresh_token == refresh_token
                && cached.expires_at > Instant::now() + EXPIRY_SKEW
            {
                return Ok(TokenGrant {
                    access_token: cached.access_token.clone(),
                    refresh_token: None,
                });
            }
        }

        let mut form = vec![
            ("grant_type", "refresh_token".to_owned()),
            ("client_id", self.config.client_id.trim().to_owned()),
            ("refresh_token", refresh_token.to_owned()),
            ("scope", self.config.scope.clone()),
        ];
        if !self.config.client_secret.is_empty() {
            form.push((
                "client_secret",
                self.config.client_secret.expose().to_owned(),
            ));
        }
        let form: Vec<(&str, &str)> = form
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        let Exchange::Grant(grant) = self.exchange(&self.config.token_endpoint(), &form)? else {
            return Err(OAuth2Error::Protocol);
        };

        let cached_refresh = grant
            .refresh_token
            .clone()
            .unwrap_or_else(|| refresh_token.to_owned());
        {
            let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            *cache = Some(CachedToken {
                access_token: grant.access_token.clone(),
                refresh_token: cached_refresh,
                expires_at: Instant::now() + grant.lifetime,
            });
        }
        Ok(TokenGrant {
            access_token: grant.access_token,
            refresh_token: grant.refresh_token,
        })
    }

    fn exchange(&self, url: &str, form: &[(&str, &str)]) -> Result<Exchange, OAuth2Error> {
        let (status, body) = self.source.post(url, form)?;
        let payload: TokenPayload =
            serde_json::from_str(&body).map_err(|_| OAuth2Error::Protocol)?;
        if status != 200 {
            return Err(match payload.error.as_deref() {
                Some("authorization_pending") => return Ok(Exchange::Pending),
                Some("slow_down") => return Ok(Exchange::SlowDown),
                Some("expired_token" | "code_expired" | "bad_verification_code") => {
                    OAuth2Error::Expired
                }
                Some("access_denied") => OAuth2Error::Denied,
                _ => OAuth2Error::Status(status),
            });
        }
        let access_token = payload
            .access_token
            .filter(|value| !value.is_empty())
            .ok_or(OAuth2Error::Protocol)?;
        Ok(Exchange::Grant(Grant {
            access_token,
            refresh_token: payload.refresh_token.filter(|value| !value.is_empty()),
            lifetime: Duration::from_secs(payload.expires_in.unwrap_or(DEFAULT_LIFETIME).max(60)),
        }))
    }
}

/// Starts the device authorization grant.
///
/// # Errors
///
/// Fails when OAuth2 is not configured or the provider cannot be reached.
pub fn start_device_flow(config: &OAuth2Config) -> Result<DeviceFlow, OAuth2Error> {
    if !config.is_configured() {
        return Err(OAuth2Error::NotConfigured);
    }
    let mut form = vec![
        ("client_id", config.client_id.trim().to_owned()),
        ("scope", config.scope.clone()),
    ];
    if !config.client_secret.is_empty() {
        form.push(("client_secret", config.client_secret.expose().to_owned()));
    }
    let form: Vec<(&str, &str)> = form
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    let (status, body) = HttpSource.post(&config.device_code_endpoint(), &form)?;
    if status != 200 {
        return Err(OAuth2Error::Status(status));
    }
    let payload: DevicePayload = serde_json::from_str(&body).map_err(|_| OAuth2Error::Protocol)?;
    if payload.device_code.is_empty() || payload.user_code.is_empty() {
        return Err(OAuth2Error::Protocol);
    }
    Ok(DeviceFlow {
        device_code: payload.device_code,
        user_code: payload.user_code,
        verification_uri: payload.verification_uri,
        interval: payload.interval.max(1),
        expires_in: payload.expires_in.max(1),
    })
}

/// Polls the token endpoint until the user authorizes the device code.
///
/// # Errors
///
/// Fails on expiry, denial, configuration problems or transport errors.
pub fn wait_for_device_token(
    config: &OAuth2Config,
    flow: &DeviceFlow,
) -> Result<TokenGrant, OAuth2Error> {
    let deadline = Instant::now() + Duration::from_secs(flow.expires_in);
    let mut interval = flow.interval.max(1);
    loop {
        if Instant::now() >= deadline {
            return Err(OAuth2Error::Expired);
        }
        std::thread::sleep(Duration::from_secs(interval));
        let mut form = vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
            ),
            ("client_id", config.client_id.trim().to_owned()),
            ("device_code", flow.device_code.clone()),
        ];
        if !config.client_secret.is_empty() {
            form.push(("client_secret", config.client_secret.expose().to_owned()));
        }
        let form: Vec<(&str, &str)> = form
            .iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect();
        let provider = TokenProvider::new(config.clone());
        match provider.exchange(&config.token_endpoint(), &form)? {
            Exchange::Grant(grant) => {
                return Ok(TokenGrant {
                    access_token: grant.access_token,
                    refresh_token: grant.refresh_token,
                });
            }
            Exchange::Pending => {}
            Exchange::SlowDown => interval = interval.saturating_add(5),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{OAuth2Config, OAuth2Error, TokenProvider, TokenSource};

    #[derive(Default)]
    struct FakeSource {
        calls: AtomicUsize,
        expires_in: u64,
        rotate: bool,
    }

    impl TokenSource for Arc<FakeSource> {
        fn post(&self, _url: &str, _form: &[(&str, &str)]) -> Result<(u16, String), OAuth2Error> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            let refresh = if self.rotate {
                format!(r#","refresh_token":"rotated-{call}""#)
            } else {
                String::new()
            };
            Ok((
                200,
                format!(
                    r#"{{"access_token":"token-{call}","expires_in":{}{refresh}}}"#,
                    self.expires_in
                ),
            ))
        }
    }

    fn provider(expires_in: u64, rotate: bool) -> (TokenProvider, Arc<FakeSource>) {
        let config = OAuth2Config {
            client_id: "client".to_owned(),
            ..OAuth2Config::default()
        };
        let source = Arc::new(FakeSource {
            calls: AtomicUsize::new(0),
            expires_in,
            rotate,
        });
        let provider = TokenProvider::with_source(config, Box::new(Arc::clone(&source)));
        (provider, source)
    }

    #[test]
    fn reuses_a_fresh_token() {
        let (provider, source) = provider(3600, false);
        let first = provider.access_token("refresh").expect("first");
        let second = provider.access_token("refresh").expect("second");
        assert_eq!(first.access_token, second.access_token);
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn refreshes_an_expiring_token() {
        let (provider, source) = provider(30, false);
        let first = provider.access_token("refresh").expect("first");
        let second = provider.access_token("refresh").expect("second");
        assert_ne!(first.access_token, second.access_token);
        assert_eq!(source.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn returns_rotated_refresh_token() {
        let (provider, source) = provider(3600, true);
        let grant = provider.access_token("refresh").expect("grant");
        assert_eq!(grant.refresh_token.as_deref(), Some("rotated-0"));
        let cached = provider.access_token("rotated-0").expect("cached");
        assert!(cached.refresh_token.is_none());
        assert_eq!(source.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rejects_missing_configuration() {
        let provider = TokenProvider::with_source(
            OAuth2Config::default(),
            Box::new(Arc::new(FakeSource::default())),
        );
        assert!(matches!(
            provider.access_token("refresh"),
            Err(OAuth2Error::NotConfigured)
        ));
    }

    #[test]
    fn rejects_pending_on_refresh() {
        struct Pending;

        impl TokenSource for Pending {
            fn post(
                &self,
                _url: &str,
                _form: &[(&str, &str)],
            ) -> Result<(u16, String), OAuth2Error> {
                Ok((400, r#"{"error":"authorization_pending"}"#.to_owned()))
            }
        }

        let config = OAuth2Config {
            client_id: "client".to_owned(),
            ..OAuth2Config::default()
        };
        let provider = TokenProvider::with_source(config, Box::new(Pending));
        assert!(matches!(
            provider.access_token("refresh"),
            Err(OAuth2Error::Protocol)
        ));
    }
}
