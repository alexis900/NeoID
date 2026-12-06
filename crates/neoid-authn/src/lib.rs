//! Authentication, password credentials, MFA and sessions.

pub mod mfa;
pub mod password;
pub mod service;
pub mod session;
pub mod throttle;
pub mod webauthn;

pub use mfa::{
    Enrollment, MfaError, MfaService, MfaStatus, reencrypt_totp_secrets,
    reencrypt_totp_secrets_for_identity, verify_totp_secrets, verify_totp_secrets_for_identity,
};
pub use password::{PasswordPolicy, hash as hash_password};
pub use service::{
    AdminMfaRequirement, AuthnError, AuthnService, Login, MfaRequirement, OperatorContext,
    admin_mfa_requirement, reset_mfa_for_operator,
};
pub use session::{
    SessionConfig, SessionContext, SessionError, SessionInfo, SessionLimits, SessionService,
    SessionToken,
};
pub use throttle::{DbThrottle, Throttle, ThrottleConfig};
pub use webauthn::{
    AuthenticationStart, RegistrationStart, VerifiedWebauthn, WebauthnError, WebauthnService,
    parse_authentication_credential, parse_registration_credential,
};
