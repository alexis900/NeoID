//! Normalized email address.

use std::fmt;

/// Maximum length for an email address.
const MAX_LENGTH: usize = 254;
/// Maximum length for the local part.
const MAX_LOCAL: usize = 64;
/// Maximum length for the domain.
const MAX_DOMAIN: usize = 253;

/// A validated email address with a normalized form for comparisons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailAddress {
    original: String,
    normalized: String,
}

/// Why an email address was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EmailError {
    /// The address is empty after trimming.
    #[error("email is empty")]
    Empty,
    /// The address is longer than the maximum.
    #[error("email is longer than {MAX_LENGTH} characters")]
    TooLong,
    /// The address does not have exactly one `@`.
    #[error("email must contain exactly one @")]
    Shape,
    /// The local part is invalid.
    #[error("email local part is invalid")]
    Local,
    /// The domain is invalid.
    #[error("email domain is invalid")]
    Domain,
}

impl EmailAddress {
    /// Parses and normalizes an email address.
    pub fn parse(raw: &str) -> Result<Self, EmailError> {
        let original = raw.trim();
        if original.is_empty() {
            return Err(EmailError::Empty);
        }
        if original.len() > MAX_LENGTH {
            return Err(EmailError::TooLong);
        }
        if original.chars().any(char::is_whitespace) {
            return Err(EmailError::Shape);
        }

        let (local, domain) = original.rsplit_once('@').ok_or(EmailError::Shape)?;
        if local.is_empty() || domain.is_empty() || local.contains('@') {
            return Err(EmailError::Shape);
        }
        if local.len() > MAX_LOCAL
            || local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
        {
            return Err(EmailError::Local);
        }
        if domain.len() > MAX_DOMAIN
            || !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
            || domain
                .split('.')
                .any(|label| label.starts_with('-') || label.ends_with('-'))
        {
            return Err(EmailError::Domain);
        }

        let normalized = original.to_lowercase();
        if normalized.len() > MAX_LENGTH {
            return Err(EmailError::TooLong);
        }

        Ok(Self {
            original: original.to_owned(),
            normalized,
        })
    }

    /// Lowercased form used for uniqueness and lookups.
    #[must_use]
    pub fn normalized(&self) -> &str {
        &self.normalized
    }

    /// Address as the user wrote it, trimmed.
    #[must_use]
    pub fn original(&self) -> &str {
        &self.original
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.original)
    }
}

#[cfg(test)]
mod tests {
    use super::{EmailAddress, EmailError};

    #[test]
    fn normalizes_case_and_outer_whitespace() {
        let email = EmailAddress::parse("  Ada.Lovelace@Example.COM  ").expect("valid");
        assert_eq!(email.normalized(), "ada.lovelace@example.com");
        assert_eq!(email.original(), "Ada.Lovelace@Example.COM");
    }

    #[test]
    fn rejects_malformed_addresses() {
        for raw in [
            "",
            "ada",
            "ada@",
            "@example.com",
            "ada@@example.com",
            "ada lovelace@example.com",
            "ada@localhost",
            ".ada@example.com",
            "ada..lovelace@example.com",
            "ada@-example.com",
        ] {
            assert!(
                EmailAddress::parse(raw).is_err(),
                "accepted invalid email: {raw:?}"
            );
        }
    }

    #[test]
    fn reports_the_reason() {
        assert_eq!(EmailAddress::parse(" ").unwrap_err(), EmailError::Empty);
        assert_eq!(EmailAddress::parse("ada").unwrap_err(), EmailError::Shape);
    }
}
