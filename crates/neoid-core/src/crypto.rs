//! Master key versions and previous-key resolution.
//!
//! The master key is not used directly to encrypt data: each module derives a
//! purpose-specific AES-256 key from it. This module only resolves the material
//! for a key generation and keeps the old generation available during a
//! rotation. It deliberately contains no cipher implementation so that each
//! module keeps its existing derivation, AAD and ciphertext format.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::config::Secret;

/// Version of the ciphertext format: HKDF derivation and row-bound AAD.
///
/// Version 1 is the legacy scheme kept for existing rows. Version 2 is the
/// current scheme and is written for every new ciphertext.
pub const CURRENT_CRYPTO_VERSION: i16 = 2;

/// Derives a 32-byte purpose key with HKDF-SHA-256.
pub fn hkdf_sha256(master_key: &str, info: &[u8]) -> Result<[u8; 32], CryptoError> {
    let hkdf = Hkdf::<Sha256>::new(None, master_key.as_bytes());
    let mut key = [0_u8; 32];
    hkdf.expand(info, &mut key)
        .map_err(|_| CryptoError::Encrypt)?;
    Ok(key)
}

/// Whether a stored ciphertext format version is supported.
#[must_use]
pub const fn supports_crypto_version(version: i16) -> bool {
    version >= 1 && version <= CURRENT_CRYPTO_VERSION
}

/// Failures resolving master key material.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    /// The row or configuration references a version the process does not hold.
    #[error("unsupported master key version {0}")]
    UnsupportedVersion(i16),
    /// A row still uses the previous generation but no previous key is configured.
    #[error("previous master key is not configured")]
    MissingPreviousKey,
    /// A row has not been migrated to the active generation or format yet.
    #[error("row still uses version {0}; run keys reencrypt")]
    PendingRotation(i16),
    /// Secure randomness is unavailable.
    #[error("secure randomness is unavailable")]
    Random,
    /// The nonce does not have the expected 12-byte length.
    #[error("invalid nonce length")]
    InvalidNonce,
    /// Ciphertext and nonce do not form a pair.
    #[error("ciphertext and nonce do not form a pair")]
    IncompleteCiphertext,
    /// The plaintext is not valid UTF-8.
    #[error("plaintext is not valid UTF-8")]
    Utf8,
    /// Authenticated encryption failed.
    #[error("encryption failed")]
    Encrypt,
    /// Authenticated decryption failed (wrong key or corrupt data).
    #[error("decryption failed")]
    Decrypt,
}

/// Active and previous master key material, addressed by generation.
///
/// The active version is used for writes. The previous version, when present,
/// is used only to read rows that have not been re-encrypted yet.
#[derive(Debug, Clone)]
pub struct MasterKeyRing {
    active_version: i16,
    active: Secret,
    previous: Option<(i16, Secret)>,
}

impl MasterKeyRing {
    /// Builds a ring from an active key and an optional previous key.
    ///
    /// Configuration validation guarantees `active_version >= 1` and that the
    /// previous version, when present, is `active_version - 1`.
    #[must_use]
    pub fn new(active_version: i16, active: Secret, previous: Option<(i16, Secret)>) -> Self {
        Self {
            active_version,
            active,
            previous,
        }
    }

    /// Builds a single-generation ring. Intended for tests and initial setups.
    #[must_use]
    pub fn single(active_version: i16, active: impl Into<String>) -> Self {
        Self {
            active_version,
            active: Secret::new(active),
            previous: None,
        }
    }

    /// Version used for new writes.
    #[must_use]
    pub fn active_version(&self) -> i16 {
        self.active_version
    }

    /// Version kept for reads during a rotation.
    #[must_use]
    pub fn previous_version(&self) -> Option<i16> {
        self.previous.as_ref().map(|(version, _)| *version)
    }

    /// Active master key material.
    #[must_use]
    pub fn active_key(&self) -> &str {
        self.active.expose()
    }

    /// Whether an old key is available.
    #[must_use]
    pub fn has_previous(&self) -> bool {
        self.previous.is_some()
    }

    /// Resolves the master key material for a stored generation.
    ///
    /// A missing previous key is reported separately so operators can
    /// distinguish "run the migration" from "this row is corrupt".
    pub fn key_for(&self, version: i16) -> Result<&str, CryptoError> {
        if version == self.active_version {
            return Ok(self.active.expose());
        }
        if version == self.active_version.saturating_sub(1) {
            return self
                .previous
                .as_ref()
                .map(|(_, key)| key.expose())
                .ok_or(CryptoError::MissingPreviousKey);
        }
        Err(CryptoError::UnsupportedVersion(version))
    }
}

#[cfg(test)]
mod tests {
    use super::{CryptoError, MasterKeyRing};

    #[test]
    fn resolves_active_and_previous_versions() {
        let ring = MasterKeyRing::new(2, "active-key".into(), Some((1, "previous-key".into())));
        assert_eq!(ring.active_version(), 2);
        assert_eq!(ring.previous_version(), Some(1));
        assert_eq!(ring.key_for(2).expect("active"), "active-key");
        assert_eq!(ring.key_for(1).expect("previous"), "previous-key");
        assert!(matches!(
            ring.key_for(3),
            Err(CryptoError::UnsupportedVersion(3))
        ));
    }

    #[test]
    fn reports_a_missing_previous_key() {
        let ring = MasterKeyRing::single(2, "active-key");
        assert!(matches!(
            ring.key_for(1),
            Err(CryptoError::MissingPreviousKey)
        ));
    }
}
