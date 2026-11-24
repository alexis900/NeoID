//! Single-use tokens stored as SHA-256 hashes.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// Entropy of a token, in bytes.
pub const TOKEN_BYTES: usize = 32;

/// A freshly generated token. Its plaintext only leaves the process to be
/// delivered to the user; the database stores [`hash`].
#[derive(Debug, Clone)]
pub struct PlainToken(String);

impl PlainToken {
    /// Generates 256 bits from the operating system CSPRNG.
    pub fn generate() -> Result<Self, TokenError> {
        let mut bytes = [0_u8; TOKEN_BYTES];
        getrandom::fill(&mut bytes).map_err(|_| TokenError)?;
        Ok(Self(URL_SAFE_NO_PAD.encode(bytes)))
    }

    /// Borrows the plaintext. Expose it only to the mailer.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// SHA-256 of the token exactly as delivered.
#[must_use]
pub fn hash(token: &str) -> [u8; 32] {
    let digest = Sha256::digest(token.as_bytes());
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&digest);
    bytes
}

/// The operating system could not provide randomness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("secure randomness is unavailable")]
pub struct TokenError;

#[cfg(test)]
mod tests {
    use super::{PlainToken, hash};

    #[test]
    fn tokens_are_unique_and_url_safe() {
        let first = PlainToken::generate().expect("token");
        let second = PlainToken::generate().expect("token");
        assert_ne!(first.expose(), second.expose());
        assert!(!first.expose().contains(['+', '/', '=']));
        assert_eq!(first.expose().len(), 43);
    }

    #[test]
    fn hashing_is_stable_and_token_specific() {
        assert_eq!(hash("abc"), hash("abc"));
        assert_ne!(hash("abc"), hash("abd"));
        assert_eq!(hash("abc").len(), 32);
    }
}
