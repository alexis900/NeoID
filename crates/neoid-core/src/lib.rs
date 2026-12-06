//! Shared primitives: configuration, errors, time, identifiers and tenant scope.

pub mod config;
pub mod crypto;

pub use config::{Config, ConfigError, Environment, WebauthnConfig, is_trusted_proxy};
pub use crypto::{
    CURRENT_CRYPTO_VERSION, CryptoError, MasterKeyRing, hkdf_sha256, supports_crypto_version,
};
