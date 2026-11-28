//! Outbound email: SMTP, files for development, or discard.

pub mod oauth2;

use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::Tls;
use lettre::{Message, SmtpTransport, Transport};
use neoid_core::config::{EmailAuth, EmailConfig, EmailMode, Secret};
use neoid_identity::mailer::{DiscardingMailer, Mailer, MailerError};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row as _};

/// Builds a console link whose token stays in the fragment. Fragments are not
/// sent to the server, so proxy access logs never contain the token.
#[must_use]
pub fn action_link(issuer: &str, kind: &str, token: &str) -> String {
    format!("{}/app/#{kind}={token}", issuer.trim_end_matches('/'))
}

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
        let mut builder = if uses_implicit_tls(config.port) {
            SmtpTransport::relay(&config.host)
        } else {
            SmtpTransport::starttls_relay(&config.host)
        }
        .map_err(|_| MailerError)?
        .port(config.port);
        builder = builder.timeout(Some(Duration::from_secs(15)));
        if !config.tls {
            builder = builder.tls(Tls::None);
        }
        match config.auth {
            EmailAuth::OAuth2 => {
                if config.username.is_empty() {
                    return Err(MailerError);
                }
                builder = builder
                    .authentication(vec![Mechanism::Xoauth2])
                    .credentials(Credentials::new(
                        config.username.clone(),
                        config.password.expose().to_owned(),
                    ));
            }
            EmailAuth::Password if !config.username.is_empty() => {
                builder = builder.credentials(Credentials::new(
                    config.username.clone(),
                    config.password.expose().to_owned(),
                ));
            }
            EmailAuth::Password => {}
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
        action_link(&self.issuer, kind, token)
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

    fn send_security_notice(&self, to: &str, subject: &str, body: &str) -> Result<(), MailerError> {
        self.send(to, subject, body.to_owned())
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
        action_link(&self.issuer, kind, token)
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

    fn send_security_notice(&self, to: &str, subject: &str, body: &str) -> Result<(), MailerError> {
        self.write(to, subject, body)
    }
}

/// Ports that expect implicit TLS (SMTPS) instead of STARTTLS.
const fn uses_implicit_tls(port: u16) -> bool {
    port == 465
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

/// Editable email settings, without passwords or tokens.
#[derive(Debug, Clone)]
pub struct EmailSettings {
    /// Delivery mode.
    pub mode: EmailMode,
    /// SMTP authentication method.
    pub auth: EmailAuth,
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
    /// Whether an OAuth2 refresh token is stored.
    pub oauth2_configured: bool,
}

/// Rejects settings that would fail or silently degrade at delivery time.
///
/// # Errors
///
/// Returns a stable message when the sender, host, port or authentication
/// method is invalid.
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
        if settings.username.trim().is_empty() {
            return Err("smtp username is required".to_owned());
        }
        if settings.auth == EmailAuth::OAuth2 && !settings.oauth2_configured {
            return Err("oauth2 is not connected".to_owned());
        }
    }
    Ok(())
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

    fn encrypt(&self, value: &str) -> (Vec<u8>, Vec<u8>) {
        let cipher = Aes256Gcm::new_from_slice(&self.key).expect("key length");
        let mut nonce = [0_u8; 12];
        getrandom::fill(&mut nonce).expect("nonce");
        let encrypted = cipher
            .encrypt(Nonce::from_slice(&nonce), value.as_bytes())
            .expect("encrypt");
        (encrypted, nonce.to_vec())
    }

    fn decrypt(&self, ciphertext: Option<Vec<u8>>, nonce: Option<Vec<u8>>) -> Option<String> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).ok()?;
        let clear = cipher
            .decrypt(Nonce::from_slice(&nonce?), ciphertext?.as_ref())
            .ok()?;
        String::from_utf8(clear).ok()
    }

    /// Reads the stored settings, if any.
    pub async fn get(&self) -> Result<Option<EmailSettings>, sqlx::Error> {
        let row = sqlx::query(
            "SELECT mode, auth, host, port, username, from_address, tls,
                    password_ciphertext IS NOT NULL AS password_configured,
                    oauth2_refresh_ciphertext IS NOT NULL AS oauth2_configured
               FROM email_settings WHERE id",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mode: String = row.try_get("mode")?;
        let auth: String = row.try_get("auth")?;
        Ok(Some(EmailSettings {
            mode: parse_mode(&mode),
            auth: parse_auth(&auth),
            host: row.try_get("host")?,
            port: u16::try_from(row.try_get::<i32, _>("port")?).unwrap_or(587),
            username: row.try_get("username")?,
            from: row.try_get("from_address")?,
            tls: row.try_get("tls")?,
            password_configured: row.try_get("password_configured")?,
            oauth2_configured: row.try_get("oauth2_configured")?,
        }))
    }

    /// Stores settings.
    ///
    /// An empty password keeps the existing one; changing the authentication
    /// method removes the credentials that no longer apply.
    pub async fn update(
        &self,
        settings: &EmailSettings,
        password: Option<&str>,
        refresh: Option<&str>,
        actor: uuid::Uuid,
    ) -> Result<(), sqlx::Error> {
        let (password_ciphertext, password_nonce) = match password.filter(|value| !value.is_empty())
        {
            Some(value) => {
                let (ciphertext, nonce) = self.encrypt(value);
                (Some(ciphertext), Some(nonce))
            }
            None => (None, None),
        };
        let (refresh_ciphertext, refresh_nonce) = match refresh.filter(|value| !value.is_empty()) {
            Some(value) => {
                let (ciphertext, nonce) = self.encrypt(value);
                (Some(ciphertext), Some(nonce))
            }
            None => (None, None),
        };
        let auth = auth_name(settings.auth);
        sqlx::query(
            "INSERT INTO email_settings
                (id, mode, auth, host, port, username, from_address, tls,
                 password_ciphertext, password_nonce,
                 oauth2_refresh_ciphertext, oauth2_refresh_nonce, oauth2_connected_at,
                 updated_at, updated_by)
             VALUES (true, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                     CASE WHEN $2 = 'oauth2' THEN now() END, now(), $12)
             ON CONFLICT (id) DO UPDATE SET
                mode = EXCLUDED.mode,
                auth = EXCLUDED.auth,
                host = EXCLUDED.host,
                port = EXCLUDED.port,
                username = EXCLUDED.username,
                from_address = EXCLUDED.from_address,
                tls = EXCLUDED.tls,
                password_ciphertext = CASE
                    WHEN EXCLUDED.auth = 'password'
                        THEN COALESCE(EXCLUDED.password_ciphertext, email_settings.password_ciphertext)
                    ELSE NULL
                END,
                password_nonce = CASE
                    WHEN EXCLUDED.auth = 'password'
                        THEN COALESCE(EXCLUDED.password_nonce, email_settings.password_nonce)
                    ELSE NULL
                END,
                oauth2_refresh_ciphertext = CASE
                    WHEN EXCLUDED.auth = 'oauth2'
                        THEN COALESCE(EXCLUDED.oauth2_refresh_ciphertext, email_settings.oauth2_refresh_ciphertext)
                    ELSE NULL
                END,
                oauth2_refresh_nonce = CASE
                    WHEN EXCLUDED.auth = 'oauth2'
                        THEN COALESCE(EXCLUDED.oauth2_refresh_nonce, email_settings.oauth2_refresh_nonce)
                    ELSE NULL
                END,
                oauth2_connected_at = CASE
                    WHEN EXCLUDED.auth = 'oauth2'
                        THEN COALESCE(EXCLUDED.oauth2_connected_at, email_settings.oauth2_connected_at)
                    ELSE NULL
                END,
                updated_at = now(),
                updated_by = EXCLUDED.updated_by",
        )
        .bind(mode_name(settings.mode))
        .bind(auth)
        .bind(&settings.host)
        .bind(i32::from(settings.port))
        .bind(&settings.username)
        .bind(&settings.from)
        .bind(settings.tls)
        .bind(password_ciphertext)
        .bind(password_nonce)
        .bind(refresh_ciphertext)
        .bind(refresh_nonce)
        .bind(actor)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Stores an OAuth2 refresh token obtained with the device flow.
    pub async fn connect_oauth2(&self, refresh: &str) -> Result<(), sqlx::Error> {
        let (ciphertext, nonce) = self.encrypt(refresh);
        sqlx::query(
            "INSERT INTO email_settings
                (id, mode, auth, oauth2_refresh_ciphertext, oauth2_refresh_nonce,
                 oauth2_connected_at, updated_at)
             VALUES (true, 'smtp', 'oauth2', $1, $2, now(), now())
             ON CONFLICT (id) DO UPDATE SET
                auth = 'oauth2',
                oauth2_refresh_ciphertext = EXCLUDED.oauth2_refresh_ciphertext,
                oauth2_refresh_nonce = EXCLUDED.oauth2_refresh_nonce,
                oauth2_connected_at = now(),
                password_ciphertext = NULL,
                password_nonce = NULL,
                updated_at = now()",
        )
        .bind(ciphertext)
        .bind(nonce)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Removes the stored refresh token and falls back to a password.
    pub async fn disconnect_oauth2(&self) -> Result<(), sqlx::Error> {
        sqlx::query(
            "UPDATE email_settings SET
                auth = 'password',
                oauth2_refresh_ciphertext = NULL,
                oauth2_refresh_nonce = NULL,
                oauth2_connected_at = NULL,
                updated_at = now()",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn persist_refresh_token(&self, refresh: &str) -> Result<(), sqlx::Error> {
        let (ciphertext, nonce) = self.encrypt(refresh);
        sqlx::query(
            "UPDATE email_settings SET
                oauth2_refresh_ciphertext = $1,
                oauth2_refresh_nonce = $2,
                oauth2_connected_at = now(),
                updated_at = now()",
        )
        .bind(ciphertext)
        .bind(nonce)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn resolved(&self, fallback: &EmailConfig) -> EmailConfig {
        let Ok(Some(row)) = sqlx::query(
            "SELECT mode, auth, host, port, username, from_address, tls,
                    password_ciphertext, password_nonce,
                    oauth2_refresh_ciphertext, oauth2_refresh_nonce
               FROM email_settings WHERE id",
        )
        .fetch_optional(&self.pool)
        .await
        else {
            return fallback.clone();
        };
        let mode: String = row.try_get("mode").unwrap_or_else(|_| "discard".to_owned());
        let auth: String = row
            .try_get("auth")
            .unwrap_or_else(|_| "password".to_owned());
        let password = self
            .decrypt(
                row.try_get("password_ciphertext").ok().flatten(),
                row.try_get("password_nonce").ok().flatten(),
            )
            .unwrap_or_default();
        let refresh = self
            .decrypt(
                row.try_get("oauth2_refresh_ciphertext").ok().flatten(),
                row.try_get("oauth2_refresh_nonce").ok().flatten(),
            )
            .unwrap_or_default();
        let mut config = fallback.clone();
        config.mode = parse_mode(&mode);
        config.auth = parse_auth(&auth);
        config.host = row.try_get("host").unwrap_or_default();
        config.port = u16::try_from(row.try_get::<i32, _>("port").unwrap_or(587)).unwrap_or(587);
        config.username = row.try_get("username").unwrap_or_default();
        config.from = row.try_get("from_address").unwrap_or_default();
        config.tls = row.try_get("tls").unwrap_or(true);
        config.password = Secret::new(password);
        config.oauth2.refresh_token = Secret::new(refresh);
        config
    }
}

fn parse_mode(value: &str) -> EmailMode {
    match value {
        "smtp" => EmailMode::Smtp,
        "file" => EmailMode::File,
        _ => EmailMode::Discard,
    }
}

fn parse_auth(value: &str) -> EmailAuth {
    match value {
        "oauth2" => EmailAuth::OAuth2,
        _ => EmailAuth::Password,
    }
}

const fn mode_name(mode: EmailMode) -> &'static str {
    match mode {
        EmailMode::Smtp => "smtp",
        EmailMode::File => "file",
        EmailMode::Discard => "discard",
    }
}

const fn auth_name(auth: EmailAuth) -> &'static str {
    match auth {
        EmailAuth::Password => "password",
        EmailAuth::OAuth2 => "oauth2",
    }
}

/// Mailer that resolves the database configuration on every send.
pub struct DynamicMailer {
    settings: EmailSettingsService,
    fallback: EmailConfig,
    issuer: String,
    tokens: oauth2::TokenProvider,
}

impl DynamicMailer {
    /// Builds the dynamic mailer.
    #[must_use]
    pub fn new(
        settings: EmailSettingsService,
        fallback: EmailConfig,
        issuer: impl Into<String>,
    ) -> Self {
        let tokens = oauth2::TokenProvider::new(fallback.oauth2.clone());
        Self {
            settings,
            fallback,
            issuer: issuer.into(),
            tokens,
        }
    }

    async fn inner(&self) -> Result<Arc<dyn Mailer>, MailerError> {
        let mut config = self.settings.resolved(&self.fallback).await;
        if config.auth == EmailAuth::OAuth2 {
            let refresh = config.oauth2.refresh_token.expose().to_owned();
            let grant = tokio::task::block_in_place(|| self.tokens.access_token(&refresh))
                .map_err(|error| {
                    tracing::error!(%error, "cannot obtain an oauth2 access token");
                    MailerError
                })?;
            if let Some(rotated) = grant.refresh_token
                && let Err(error) = self.settings.persist_refresh_token(&rotated).await
            {
                tracing::error!(%error, "cannot persist the rotated refresh token");
            }
            config.password = Secret::new(grant.access_token);
        }
        Ok(build(&config, &self.issuer))
    }
}

impl Mailer for DynamicMailer {
    fn send_test(&self, to: &str) -> Result<(), MailerError> {
        let inner = block_on(self.inner())?;
        inner.send_test(to)
    }

    fn send_verification(&self, to: &str, token: &str) -> Result<(), MailerError> {
        let inner = block_on(self.inner())?;
        inner.send_verification(to, token)
    }

    fn send_password_reset(&self, to: &str, token: &str) -> Result<(), MailerError> {
        let inner = block_on(self.inner())?;
        inner.send_password_reset(to, token)
    }

    fn send_invitation(
        &self,
        to: &str,
        token: &str,
        organization: &str,
    ) -> Result<(), MailerError> {
        let inner = block_on(self.inner())?;
        inner.send_invitation(to, token, organization)
    }

    fn send_security_notice(&self, to: &str, subject: &str, body: &str) -> Result<(), MailerError> {
        let inner = block_on(self.inner())?;
        inner.send_security_notice(to, subject, body)
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future))
}

#[cfg(test)]
mod tests {
    use super::{action_link, uses_implicit_tls};

    #[test]
    fn implicit_tls_is_only_used_on_port_465() {
        assert!(uses_implicit_tls(465));
        assert!(!uses_implicit_tls(587));
        assert!(!uses_implicit_tls(25));
    }

    #[test]
    fn action_links_keep_tokens_out_of_the_query() {
        let link = action_link("https://id.example.com/", "verify", "secret");
        assert_eq!(link, "https://id.example.com/app/#verify=secret");
        assert!(!link.contains('?'));
    }
}
