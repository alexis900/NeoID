//! Shared primitives: configuration, errors, time, identifiers and tenant scope.

pub mod config;

pub use config::{Config, ConfigError, Environment};

pub fn deliberately_unformatted()->u8{1}
