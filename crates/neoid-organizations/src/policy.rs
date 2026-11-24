//! Organization security policy.

use serde::{Deserialize, Serialize};

/// Defaults from `docs/security/controls.md`.
pub const DEFAULT_SESSION_IDLE_SECONDS: u32 = 1_800;
/// Default absolute session lifetime: 12 hours.
pub const DEFAULT_SESSION_ABSOLUTE_SECONDS: u32 = 43_200;
/// Default minimum password length; organizations may raise it, never below 10.
pub const DEFAULT_PASSWORD_MIN_LENGTH: u8 = 12;

/// Controls an organization can tighten.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrganizationPolicy {
    /// Require a second factor for every member.
    pub mfa_required: bool,
    /// Inactivity before a session expires.
    pub session_idle_seconds: u32,
    /// Hard cap on a session lifetime.
    pub session_absolute_seconds: u32,
    /// Minimum password length.
    pub password_min_length: u8,
    /// Domains allowed to self-register, lowercased. Empty means any.
    pub allowed_email_domains: Vec<String>,
}

impl Default for OrganizationPolicy {
    fn default() -> Self {
        Self {
            mfa_required: false,
            session_idle_seconds: DEFAULT_SESSION_IDLE_SECONDS,
            session_absolute_seconds: DEFAULT_SESSION_ABSOLUTE_SECONDS,
            password_min_length: DEFAULT_PASSWORD_MIN_LENGTH,
            allowed_email_domains: Vec::new(),
        }
    }
}

/// Why a policy was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Idle timeout outside 5 minutes and 24 hours.
    #[error("session_idle_seconds must be between 300 and 86400")]
    Idle,
    /// Absolute timeout outside 1 hour and 7 days.
    #[error("session_absolute_seconds must be between 3600 and 604800")]
    Absolute,
    /// Absolute timeout shorter than the idle timeout.
    #[error("session_absolute_seconds cannot be shorter than session_idle_seconds")]
    Window,
    /// Password length outside 10 and 128.
    #[error("password_min_length must be between 10 and 128")]
    Password,
    /// A domain is not a bare domain name.
    #[error("allowed_email_domains contains an invalid domain")]
    Domain,
    /// Too many domains.
    #[error("allowed_email_domains cannot contain more than 100 entries")]
    TooManyDomains,
}

impl OrganizationPolicy {
    /// Validates ranges and returns the policy with normalized domains.
    pub fn validate(mut self) -> Result<Self, PolicyError> {
        if !(300..=86_400).contains(&self.session_idle_seconds) {
            return Err(PolicyError::Idle);
        }
        if !(3_600..=604_800).contains(&self.session_absolute_seconds) {
            return Err(PolicyError::Absolute);
        }
        if self.session_absolute_seconds < self.session_idle_seconds {
            return Err(PolicyError::Window);
        }
        if !(10..=128).contains(&self.password_min_length) {
            return Err(PolicyError::Password);
        }
        if self.allowed_email_domains.len() > 100 {
            return Err(PolicyError::TooManyDomains);
        }

        let mut domains = Vec::with_capacity(self.allowed_email_domains.len());
        for domain in &self.allowed_email_domains {
            let normalized = domain.trim().to_lowercase();
            if normalized.is_empty()
                || normalized.len() > 253
                || !normalized.contains('.')
                || normalized.starts_with('.')
                || normalized.ends_with('.')
                || normalized.contains("..")
                || normalized
                    .split('.')
                    .any(|label| label.starts_with('-') || label.ends_with('-'))
            {
                return Err(PolicyError::Domain);
            }
            domains.push(normalized);
        }
        domains.sort();
        domains.dedup();
        self.allowed_email_domains = domains;

        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{OrganizationPolicy, PolicyError};

    #[test]
    fn defaults_are_valid() {
        OrganizationPolicy::default().validate().expect("valid");
    }

    #[test]
    fn enforces_window_and_ranges() {
        let policy = OrganizationPolicy {
            session_idle_seconds: 200,
            ..OrganizationPolicy::default()
        };
        assert_eq!(policy.validate().unwrap_err(), PolicyError::Idle);

        let policy = OrganizationPolicy {
            session_absolute_seconds: 600,
            ..OrganizationPolicy::default()
        };
        assert_eq!(policy.validate().unwrap_err(), PolicyError::Absolute);

        let policy = OrganizationPolicy {
            session_idle_seconds: 7_200,
            session_absolute_seconds: 3_600,
            ..OrganizationPolicy::default()
        };
        assert_eq!(policy.validate().unwrap_err(), PolicyError::Window);

        let policy = OrganizationPolicy {
            password_min_length: 8,
            ..OrganizationPolicy::default()
        };
        assert_eq!(policy.validate().unwrap_err(), PolicyError::Password);
    }

    #[test]
    fn normalizes_and_deduplicates_domains() {
        let policy = OrganizationPolicy {
            allowed_email_domains: vec![
                " Acme.COM ".to_owned(),
                "acme.com".to_owned(),
                "labs.acme.com".to_owned(),
            ],
            ..OrganizationPolicy::default()
        }
        .validate()
        .expect("valid");
        assert_eq!(
            policy.allowed_email_domains,
            vec!["acme.com".to_owned(), "labs.acme.com".to_owned()]
        );
    }

    #[test]
    fn rejects_invalid_domains() {
        let policy = OrganizationPolicy {
            allowed_email_domains: vec!["not-a-domain".to_owned()],
            ..OrganizationPolicy::default()
        };
        assert_eq!(policy.validate().unwrap_err(), PolicyError::Domain);
    }
}
