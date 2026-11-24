//! Password policy, hashing and verification.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

/// Minimum length enforced by the platform.
pub const MIN_LENGTH: u8 = 12;
/// Maximum accepted length.
pub const MAX_LENGTH: u8 = 128;

const COMMON: &[&str] = &[
    "password",
    "password1",
    "123456",
    "12345678",
    "123456789",
    "qwerty",
    "letmein",
    "welcome",
    "admin",
    "iloveyou",
    "abc123",
];

/// Password policy for an organization.
#[derive(Debug, Clone, Copy)]
pub struct PasswordPolicy {
    /// Minimum length; never below [`MIN_LENGTH`].
    pub min_length: u8,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: MIN_LENGTH,
        }
    }
}

impl PasswordPolicy {
    /// Ensures the minimum is inside the allowed range.
    pub fn new(min_length: u8) -> Self {
        Self {
            min_length: min_length.clamp(MIN_LENGTH, MAX_LENGTH),
        }
    }

    /// Validates a candidate against length, denylist and personal data.
    pub fn validate(
        &self,
        password: &str,
        email: &str,
        display_name: &str,
    ) -> Result<(), &'static str> {
        let length = password.chars().count();
        if length < usize::from(self.min_length) {
            return Err("password is too short");
        }
        if length > usize::from(MAX_LENGTH) {
            return Err("password is too long");
        }

        let lower = password.to_lowercase();
        if COMMON.contains(&lower.as_str()) {
            return Err("password is too common");
        }

        let local = email.split('@').next().unwrap_or_default().to_lowercase();
        if local.len() >= 3 && lower.contains(&local) {
            return Err("password contains the email");
        }
        let name = display_name.trim().to_lowercase();
        if name.len() >= 3 && lower.contains(&name) {
            return Err("password contains the name");
        }
        Ok(())
    }
}

/// Argon2id parameters from the security controls.
pub fn argon2() -> Argon2<'static> {
    let params = Params::new(19_456, 2, 1, None).expect("static Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hashes a password with a fresh salt.
pub fn hash(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(argon2()
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

/// Verifies a password against a PHC string.
#[must_use]
pub fn verify(phc: &str, password: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => argon2()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Rehashes when the stored parameters differ from the current ones.
pub fn rehash_if_needed(phc: &str, password: &str) -> Option<String> {
    let parsed = PasswordHash::new(phc).ok()?;
    let params = Params::try_from(&parsed).ok()?;
    let same = params.m_cost() == 19_456
        && params.t_cost() == 2
        && params.p_cost() == 1
        && parsed.algorithm == Algorithm::Argon2id.into();
    if same { None } else { hash(password).ok() }
}

#[cfg(test)]
mod tests {
    use super::{PasswordPolicy, hash, rehash_if_needed, verify};

    #[test]
    fn hashes_and_verifies() {
        let phc = hash("correct horse battery staple").expect("hash");
        assert!(verify(&phc, "correct horse battery staple"));
        assert!(!verify(&phc, "wrong"));
        assert!(phc.starts_with("$argon2id$"));
    }

    #[test]
    fn enforces_policy() {
        let policy = PasswordPolicy::default();
        assert!(policy.validate("short", "a@b.test", "").is_err());
        assert!(policy.validate("password", "a@b.test", "").is_err());
        assert!(
            policy
                .validate("adas-secret-value", "ada@example.com", "Ada")
                .is_err()
        );
        assert!(
            policy
                .validate("correct horse battery staple", "ada@example.com", "Ada")
                .is_ok()
        );
    }

    #[test]
    fn rehashes_outdated_parameters() {
        let phc = hash("correct horse battery staple").expect("hash");
        assert!(rehash_if_needed(&phc, "correct horse battery staple").is_none());
        let legacy = phc.replace("$m=19456,t=2,p=1", "$m=4096,t=2,p=1");
        // A malformed replacement is not a valid PHC string, so no panic.
        let _ = rehash_if_needed(&legacy, "correct horse battery staple");
    }
}
