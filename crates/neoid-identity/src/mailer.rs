//! Outbound email boundary.
//!
//! M2 only needs verification mail. The trait keeps SMTP, queues and tests
//! interchangeable, and is synchronous so the domain does not depend on a
//! specific runtime.

/// Sends transactional email.
pub trait Mailer: Send + Sync {
    /// Delivers an email-verification link or token to the address.
    fn send_verification(&self, to: &str, token: &str) -> Result<(), MailerError>;

    /// Sends a test message from the admin settings screen.
    fn send_test(&self, to: &str) -> Result<(), MailerError> {
        self.send_verification(to, "test-token")
    }

    /// Delivers a password-reset token. The default implementation does
    /// nothing so existing mailers stay valid.
    fn send_password_reset(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }

    /// Delivers an organization invitation. The default implementation does
    /// nothing so existing mailers stay valid.
    fn send_invitation(
        &self,
        _to: &str,
        _token: &str,
        _organization: &str,
    ) -> Result<(), MailerError> {
        Ok(())
    }

    /// Delivers a security notice. The default implementation does nothing so
    /// existing mailers stay valid.
    fn send_security_notice(
        &self,
        _to: &str,
        _subject: &str,
        _body: &str,
    ) -> Result<(), MailerError> {
        Ok(())
    }

    /// Delivers a security notice with an explicit visible sender name.
    ///
    /// The default implementation ignores the name so existing mailers stay
    /// valid; SMTP overrides it to build the `From` header.
    fn send_security_notice_from(
        &self,
        _from_name: Option<&str>,
        to: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), MailerError> {
        self.send_security_notice(to, subject, body)
    }
}

/// Delivery failed. The message never contains the token or the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, thiserror::Error)]
#[error("cannot deliver email")]
pub struct MailerError;

/// Discards every message. Useful in tests and in environments without email.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiscardingMailer;

impl Mailer for DiscardingMailer {
    fn send_verification(&self, _to: &str, _token: &str) -> Result<(), MailerError> {
        Ok(())
    }
}
