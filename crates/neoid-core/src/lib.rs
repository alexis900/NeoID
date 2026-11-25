//! Shared primitives: configuration, errors, time, identifiers and tenant scope.

pub mod config;

pub use config::{Config, ConfigError, Environment, is_trusted_proxy};
