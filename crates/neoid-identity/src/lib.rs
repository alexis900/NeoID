//! Global identities, credentials metadata and profile fields.

pub mod email;
pub mod mailer;
pub mod service;
pub mod token;

pub use email::{EmailAddress, EmailError};
pub use mailer::{DiscardingMailer, Mailer, MailerError};
pub use service::{IdentityError, IdentityService, Registration};
