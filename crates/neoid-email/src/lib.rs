//! Outbound email: SMTP, files for development, or discard.

use std::sync::Arc;

use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::Tls;
use lettre::{Message, SmtpTransport, Transport};
use neoid_core::config::{EmailConfig, EmailMode};
use neoid_identity::mailer::{DiscardingMailer, Mailer, MailerError};

/// Builds the configured mailer.
#[must_use]
pub fn build(config: &EmailConfig, issuer: &str) -> Arc<dyn Mailer> {
    match config.mode {
        EmailMode::Discard => Arc::new(DiscardingMailer),
        EmailMode::File => Arc::new(FileMailer {
            directory: config.directory.clone(),
            issuer: issuer.to_owned(),
        }),
        EmailMode::Smtp => match SmtpMailer::new(config, issuer) {
            Ok(mailer) => Arc::new(mailer),
            Err(error) => {
                tracing::error!(%error, "cannot configure SMTP; falling back to discard");
                Arc::new(DiscardingMailer)
            }
        },
    }
}

struct SmtpMailer {
    transport: SmtpTransport,
    from: Mailbox,
    issuer: String,
}

impl SmtpMailer {
    fn new(config: &EmailConfig, issuer: &str) -> Result<Self, MailerError> {
        let from = config.from.parse::<Mailbox>().map_err(|_| MailerError)?;
        let mut builder = SmtpTransport::relay(&config.host)
            .map_err(|_| MailerError)?
            .port(config.port);
        if !config.tls {
            builder = builder.tls(Tls::None);
        }
        if !config.username.is_empty() {
            builder = builder.credentials(Credentials::new(
                config.username.clone(),
                config.password.expose().to_owned(),
            ));
        }
        Ok(Self {
            transport: builder.build(),
            from,
            issuer: issuer.to_owned(),
        })
    }

    fn send(&self, to: &str, subject: &str, body: String) -> Result<(), MailerError> {
        let recipient = to.parse::<Mailbox>().map_err(|_| MailerError)?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(recipient)
            .subject(subject)
            .header(ContentType::TEXT_PLAIN)
            .body(body)
            .map_err(|_| MailerError)?;
        self.transport.send(&message).map(|_| ()).map_err(|error| {
            tracing::error!(%error, "SMTP delivery failed");
            MailerError
        })
    }

    fn link(&self, kind: &str, token: &str) -> String {
        format!("{}/app/?{kind}={token}", self.issuer.trim_end_matches('/'))
    }
}

impl Mailer for SmtpMailer {
    fn send_verification(&self, to: &str, token: &str) -> Result<(), MailerError> {
        self.send(
            to,
            "Verifica tu correo en NeoID",
            format!(
                "Abre este enlace para verificar tu correo:\n\n{}\n\nO usa este código: {token}\n",
                self.link("verify", token)
            ),
        )
    }

    fn send_password_reset(&self, to: &str, token: &str) -> Result<(), MailerError> {
        self.send(
            to,
            "Recupera tu cuenta de NeoID",
            format!(
                "Abre este enlace para cambiar tu contraseña:\n\n{}\n\nO usa este código: {token}\n\nCaduca en 30 minutos.\n",
                self.link("reset", token)
            ),
        )
    }

    fn send_invitation(
        &self,
        to: &str,
        token: &str,
        organization: &str,
    ) -> Result<(), MailerError> {
        self.send(
            to,
            &format!("Invitación a {organization} en NeoID"),
            format!(
                "Te han invitado a {organization}.\n\nAbre este enlace para aceptar:\n\n{}\n\nO usa este código: {token}\n",
                self.link("invite", token)
            ),
        )
    }
}

struct FileMailer {
    directory: String,
    issuer: String,
}

impl FileMailer {
    fn write(&self, to: &str, subject: &str, body: &str) -> Result<(), MailerError> {
        std::fs::create_dir_all(&self.directory).map_err(|error| {
            tracing::error!(%error, "cannot create mail directory");
            MailerError
        })?;
        let name = format!("{}-{}.eml", uuid::Uuid::now_v7(), sanitize(to));
        let path = std::path::Path::new(&self.directory).join(name);
        let content = format!("To: {to}\nSubject: {subject}\n\n{body}");
        std::fs::write(&path, content).map_err(|error| {
            tracing::error!(%error, "cannot write mail file");
            MailerError
        })?;
        tracing::info!(path = %path.display(), "email written to file");
        Ok(())
    }

    fn link(&self, kind: &str, token: &str) -> String {
        format!("{}/app/?{kind}={token}", self.issuer.trim_end_matches('/'))
    }
}

impl Mailer for FileMailer {
    fn send_verification(&self, to: &str, token: &str) -> Result<(), MailerError> {
        self.write(
            to,
            "Verifica tu correo en NeoID",
            &format!(
                "Verifica tu correo:\n{}\n\nCódigo: {token}\n",
                self.link("verify", token)
            ),
        )
    }

    fn send_password_reset(&self, to: &str, token: &str) -> Result<(), MailerError> {
        self.write(
            to,
            "Recupera tu cuenta de NeoID",
            &format!(
                "Cambia tu contraseña:\n{}\n\nCódigo: {token}\n",
                self.link("reset", token)
            ),
        )
    }

    fn send_invitation(
        &self,
        to: &str,
        token: &str,
        organization: &str,
    ) -> Result<(), MailerError> {
        self.write(
            to,
            &format!("Invitación a {organization} en NeoID"),
            &format!(
                "Te han invitado a {organization}:\n{}\n\nCódigo: {token}\n",
                self.link("invite", token)
            ),
        )
    }
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character
            } else {
                '_'
            }
        })
        .collect()
}
