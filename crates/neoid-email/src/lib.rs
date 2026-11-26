//! Outbound email: SMTP, files for development, or discard.

use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::Tls;
use lettre::{Message, SmtpTransport, Transport};
use neoid_core::config::{EmailConfig, EmailMode};
use neoid_identity::mailer::{DiscardingMailer, Mailer, MailerError};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row as _};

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
        builder = builder.timeout(Some(Duration::from_secs(15)));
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
    fn send_test(&self, to: &str) -> Result<(), MailerError> {
        self.send(
            to,
            "Prueba de correo de NeoID",
            "La configuración SMTP de NeoID funciona.\n".to_owned(),
        )
    }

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
    fn send_test(&self, to: &str) -> Result<(), MailerError> {
        self.write(
            to,
            "Prueba de correo de NeoID",
            "La configuración de correo funciona.\n",
        )
    }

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

/// Editable email settings, without the password.
#[derive(Debug, Clone)]
pub struct EmailSettings {
    /// Delivery mode.
    pub mode: EmailMode,
    /// SMTP host.
    pub host: String,
    /// SMTP port.
    pub port: u16,
    /// SMTP username.
    pub username: String,
    /// Envelope sender.
    pub from: String,
    /// Whether TLS is required.
    pub tls: bool,
    /// Whether a password is stored.
    pub password_configured: bool,
}

/// Rejects settings that would fail or silently degrade at delivery time.
///
/// # Errors
///
/// Returns a stable message when the sender, host or port is invalid.
pub fn validate(settings: &EmailSettings) -> Result<(), String> {
    if settings.mode == EmailMode::Smtp {
        if settings.host.trim().is_empty() {
            return Err("smtp host is required".to_owned());
        }
        if settings.port == 0 {
            return Err("smtp port must be between 1 and 65535".to_owned());
        }
        settings
            .from
            .parse::<Mailbox>()
            .map_err(|_| "invalid sender address".to_owned())?;
    }
    Ok(())
}

impl EmailSettings {
    /// Builds a config, reusing the fallback directory.
    fn to_config(&self, password: &str, directory: &str) -> EmailConfig {
        EmailConfig {
            mode: self.mode,
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            password: neoid_core::config::Secret::new(password),
            from: self.from.clone(),
            directory: directory.to_owned(),
            tls: self.tls,
        }
    }
}

/// Email settings and encrypted password storage.
#[derive(Clone)]
pub struct EmailSettingsService {
    pool: PgPool,
    key: [u8; 32],
}

impl EmailSettingsService {
    /// Builds the service from the master key string.
    #[must_use]
    pub fn new(pool: PgPool, master_key: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(master_key.as_bytes());
        let mut key = [0_u8; 32];
        key.copy_from_slice(&hasher.finalize());
        Self { pool, key }
    }

    /// Reads the stored settings, if any.
    pub async fn get(&self) -> Result<Option<EmailSettings>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT mode, host, port, username, from_address, tls,
                    password_ciphertext IS NOT NULL AS password_configured
               FROM email_settings WHERE id",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mode: String = row.try_get("mode")?;
        Ok(Some(EmailSettings {
            mode: match mode.as_str() {
                "smtp" => EmailMode::Smtp,
                "file" => EmailMode::File,
                _ => EmailMode::Discard,
            },
            host: row.try_get("host")?,
            port: u16::try_from(row.try_get::<i32, _>("port")?).unwrap_or(587),
            username: row.try_get("username")?,
            from: row.try_get("from_address")?,
            tls: row.try_get("tls")?,
            password_configured: row.try_get("password_configured")?,
        }))
    }

    /// Stores settings. An empty password keeps the existing one.
    pub async fn update(
        &self,
        settings: &EmailSettings,
        password: Option<&str>,
        actor: uuid::Uuid,
    ) -> Result<(), sqlx::Error> {
        let (ciphertext, nonce) = match password.filter(|value| !value.is_empty()) {
            Some(value) => {
                let cipher = Aes256Gcm::new_from_slice(&self.key).expect("key length");
                let mut nonce = [0_u8; 12];
                getrandom::fill(&mut nonce).expect("nonce");
                let encrypted = cipher
                    .encrypt(Nonce::from_slice(&nonce), value.as_bytes())
                    .expect("encrypt");
                (Some(encrypted), Some(nonce.to_vec()))
            }
            None => (None, None),
        };
        sqlx::query(
            "INSERT INTO email_settings
                (id, mode, host, port, username, from_address, tls,
                 password_ciphertext, password_nonce, updated_at, updated_by)
             VALUES (true, $1, $2, $3, $4, $5, $6, $7, $8, now(), $9)
             ON CONFLICT (id) DO UPDATE SET
                mode = EXCLUDED.mode,
                host = EXCLUDED.host,
                port = EXCLUDED.port,
                username = EXCLUDED.username,
                from_address = EXCLUDED.from_address,
                tls = EXCLUDED.tls,
                password_ciphertext = COALESCE(EXCLUDED.password_ciphertext, email_settings.password_ciphertext),
                password_nonce = COALESCE(EXCLUDED.password_nonce, email_settings.password_nonce),
                updated_at = now(),
                updated_by = EXCLUDED.updated_by",
        )
        .bind(match settings.mode {
            EmailMode::Smtp => "smtp",
            EmailMode::File => "file",
            EmailMode::Discard => "discard",
        })
        .bind(&settings.host)
        .bind(i32::from(settings.port))
        .bind(&settings.username)
        .bind(&settings.from)
        .bind(settings.tls)
        .bind(ciphertext)
        .bind(nonce)
        .bind(actor)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn resolved(&self, fallback: &EmailConfig) -> EmailConfig {
        let Ok(Some(row)) = sqlx::query(
            "SELECT mode, host, port, username, from_address, tls,
                    password_ciphertext, password_nonce
               FROM email_settings WHERE id",
        )
        .fetch_optional(&self.pool)
        .await
        else {
            return fallback.clone();
        };
        let mode: String = row.try_get("mode").unwrap_or_else(|_| "discard".to_owned());
        let password = row
            .try_get::<Option<Vec<u8>>, _>("password_ciphertext")
            .ok()
            .flatten()
            .zip(
                row.try_get::<Option<Vec<u8>>, _>("password_nonce")
                    .ok()
                    .flatten(),
            )
            .and_then(|(ciphertext, nonce)| {
                let cipher = Aes256Gcm::new_from_slice(&self.key).ok()?;
                let clear = cipher
                    .decrypt(Nonce::from_slice(&nonce), ciphertext.as_ref())
                    .ok()?;
                String::from_utf8(clear).ok()
            })
            .unwrap_or_default();
        EmailSettings {
            mode: match mode.as_str() {
                "smtp" => EmailMode::Smtp,
                "file" => EmailMode::File,
                _ => EmailMode::Discard,
            },
            host: row.try_get("host").unwrap_or_default(),
            port: u16::try_from(row.try_get::<i32, _>("port").unwrap_or(587)).unwrap_or(587),
            username: row.try_get("username").unwrap_or_default(),
            from: row.try_get("from_address").unwrap_or_default(),
            tls: row.try_get("tls").unwrap_or(true),
            password_configured: !password.is_empty(),
        }
        .to_config(&password, &fallback.directory)
    }
}

/// Mailer that resolves the database configuration on every send.
pub struct DynamicMailer {
    settings: EmailSettingsService,
    fallback: EmailConfig,
    issuer: String,
}

impl DynamicMailer {
    /// Builds the dynamic mailer.
    #[must_use]
    pub fn new(
        settings: EmailSettingsService,
        fallback: EmailConfig,
        issuer: impl Into<String>,
    ) -> Self {
        Self {
            settings,
            fallback,
            issuer: issuer.into(),
        }
    }

    async fn inner(&self) -> Arc<dyn Mailer> {
        let config = self.settings.resolved(&self.fallback).await;
        build(&config, &self.issuer)
    }
}

impl Mailer for DynamicMailer {
    fn send_test(&self, to: &str) -> Result<(), MailerError> {
        let inner = block_on(self.inner());
        inner.send_test(to)
    }

    fn send_verification(&self, to: &str, token: &str) -> Result<(), MailerError> {
        let inner = block_on(self.inner());
        inner.send_verification(to, token)
    }

    fn send_password_reset(&self, to: &str, token: &str) -> Result<(), MailerError> {
        let inner = block_on(self.inner());
        inner.send_password_reset(to, token)
    }

    fn send_invitation(
        &self,
        to: &str,
        token: &str,
        organization: &str,
    ) -> Result<(), MailerError> {
        let inner = block_on(self.inner());
        inner.send_invitation(to, token, organization)
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future))
}
