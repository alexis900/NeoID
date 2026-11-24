//! Organization slug rules.

use std::fmt;

/// Slugs that would collide with infrastructure or reserved routes.
const RESERVED: &[&str] = &[
    "admin",
    "api",
    "app",
    "assets",
    "auth",
    "health",
    "login",
    "logout",
    "metrics",
    "oauth",
    "oidc",
    "openapi",
    "organizations",
    "root",
    "static",
    "support",
    "system",
    "users",
    "well-known",
    "www",
];

/// A validated, immutable organization slug.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slug(String);

/// Why a slug was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SlugError {
    /// Empty or outside the allowed length.
    #[error("slug must be between 2 and 63 characters")]
    Length,
    /// Contains a character outside `a-z0-9-`.
    #[error("slug may only contain lowercase letters, digits and hyphens")]
    Characters,
    /// Starts or ends with a hyphen, or has consecutive hyphens.
    #[error("slug must start and end with a letter or digit and cannot repeat hyphens")]
    Shape,
    /// Collides with a reserved name.
    #[error("slug is reserved")]
    Reserved,
}

impl Slug {
    /// Parses and validates a slug.
    pub fn parse(raw: &str) -> Result<Self, SlugError> {
        let value = raw.trim();
        if !(2..=63).contains(&value.len()) {
            return Err(SlugError::Length);
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(SlugError::Characters);
        }
        if value.starts_with('-') || value.ends_with('-') || value.contains("--") {
            return Err(SlugError::Shape);
        }
        if RESERVED.contains(&value) {
            return Err(SlugError::Reserved);
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrows the slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Slug {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::{Slug, SlugError};

    #[test]
    fn accepts_normal_slugs() {
        for raw in ["acme", "acme-labs", "a1", "neo-2026"] {
            assert_eq!(Slug::parse(raw).expect("valid").as_str(), raw);
        }
    }

    #[test]
    fn rejects_invalid_slugs() {
        assert_eq!(Slug::parse("a").unwrap_err(), SlugError::Length);
        assert_eq!(Slug::parse("Acme").unwrap_err(), SlugError::Characters);
        assert_eq!(Slug::parse("acme_labs").unwrap_err(), SlugError::Characters);
        assert_eq!(Slug::parse("-acme").unwrap_err(), SlugError::Shape);
        assert_eq!(Slug::parse("acme-").unwrap_err(), SlugError::Shape);
        assert_eq!(Slug::parse("acme--labs").unwrap_err(), SlugError::Shape);
        assert_eq!(Slug::parse("admin").unwrap_err(), SlugError::Reserved);
    }
}
