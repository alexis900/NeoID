//! Global identities, credentials metadata and profile fields.

pub mod avatar;
pub mod email;
pub mod mailer;
pub mod service;
pub mod token;
pub mod webauthn;

pub use avatar::{AvatarError, AvatarKind, AvatarStore, MAX_AVATAR_BYTES};
pub use email::{EmailAddress, EmailError};
pub use mailer::{DiscardingMailer, Mailer, MailerError};
pub use service::{IdentityError, IdentityService, Registration};
pub use webauthn::{
    MAX_PASSKEY_NAME, PasskeySummary, StoredWebauthnCredential, WebauthnCredentialService,
    validate_passkey_name,
};
