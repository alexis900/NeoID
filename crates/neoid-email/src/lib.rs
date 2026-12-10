//! Outbound email: SMTP, files for development, or discard.

pub mod oauth2;

use std::sync::Arc;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::{Credentials, Mechanism};
use lettre::transport::smtp::client::Tls;
use lettre::{Message, SmtpTransport, Transport};
use neoid_core::config::{EmailAuth, EmailConfig, EmailMode, Secret};
use neoid_core::crypto::{
    CURRENT_CRYPTO_VERSION, CryptoError, MasterKeyRing, hkdf_sha256, supports_crypto_version,
};
use neoid_identity::mailer::{DiscardingMailer, Mailer, MailerError};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row as _};
use zeroize::Zeroizing;

/// Email settings failures.
#[derive(Debug, thiserror::Error)]
pub enum EmailSettingsError {
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// The stored credential cannot be decrypted with the configured keys.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
}

type EmailResult<T> = std::result::Result<T, EmailSettingsError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CredentialPurpose {
    Password,
    OAuth2,
}

impl CredentialPurpose {
    const fn info(self) -> &'static [u8] {
        match self {
            Self::Password => b"neoid/email/password/v2",
            Self::OAuth2 => b"neoid/email/oauth2/v2",
        }
    }

    const fn aad(self, crypto_version: i16) -> &'static [u8] {
        if crypto_version < 2 {
            // Legacy v1 encrypted email credentials without AAD.
            return b"";
        }
        match self {
            Self::Password => b"neoid.email.password.v2",
            Self::OAuth2 => b"neoid.email.oauth2.v2",
        }
    }
}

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
        let from = from_mailbox(config)?;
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
        self.send_from(None, to, subject, body)
    }

    fn send_from(
        &self,
        from_name: Option<&str>,
        to: &str,
        subject: &str,
        body: String,
    ) -> Result<(), MailerError> {
        let recipient = to.parse::<Mailbox>().map_err(|_| MailerError)?;
        let from = match from_name
            .map(sanitize_from_name)
            .filter(|name| !name.is_empty())
        {
            Some(name) => Mailbox::new(Some(name), self.from.email.clone()),
            None => self.from.clone(),
        };
        let message = Message::builder()
            .from(from)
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

    fn send_security_notice_from(
        &self,
        from_name: Option<&str>,
        to: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), MailerError> {
        self.send_from(from_name, to, subject, body.to_owned())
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

/// Builds the sender mailbox, applying the configured visible name.
fn from_mailbox(config: &EmailConfig) -> Result<Mailbox, MailerError> {
    let mut from = config.from.parse::<Mailbox>().map_err(|_| MailerError)?;
    let name = sanitize_from_name(&config.from_name);
    if !name.is_empty() {
        from.name = Some(name);
    }
    Ok(from)
}

/// Strips control and invisible format characters, trims and bounds the
/// visible sender name.
#[must_use]
pub fn sanitize_from_name(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control() && !is_invisible_format(*character))
        .take(64)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Format characters that can reorder or hide text in a mail client.
const fn is_invisible_format(character: char) -> bool {
    matches!(
        character,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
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
    /// Visible sender name shown by mail clients.
    pub from_name: String,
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
        if settings
            .from_name
            .chars()
            .any(|character| character.is_control() || is_invisible_format(character))
        {
            return Err("invalid sender name".to_owned());
        }
        if settings.from_name.chars().count() > 64 {
            return Err("sender name is too long".to_owned());
        }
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
    ring: MasterKeyRing,
}

impl EmailSettingsService {
    /// Builds the service from the instance key ring.
    #[must_use]
    pub fn new(pool: PgPool, ring: MasterKeyRing) -> Self {
        Self { pool, ring }
    }

    fn encrypt(
        &self,
        value: &str,
        purpose: CredentialPurpose,
    ) -> EmailResult<(Vec<u8>, Vec<u8>, i16, i16)> {
        let key_version = self.ring.active_version();
        let crypto_version = CURRENT_CRYPTO_VERSION;
        let key = Zeroizing::new(derive_key(self.ring.active_key(), crypto_version, purpose)?);
        let (ciphertext, nonce) =
            encrypt_value(&key, value.as_bytes(), purpose.aad(crypto_version))?;
        Ok((ciphertext, nonce, key_version, crypto_version))
    }

    fn decrypt(
        &self,
        ciphertext: Option<Vec<u8>>,
        nonce: Option<Vec<u8>>,
        key_version: i16,
        crypto_version: i16,
        purpose: CredentialPurpose,
    ) -> EmailResult<Option<String>> {
        match (ciphertext, nonce) {
            (None, None) => Ok(None),
            (Some(ciphertext), Some(nonce)) => {
                if !supports_crypto_version(crypto_version) {
                    return Err(CryptoError::UnsupportedVersion(crypto_version).into());
                }
                let key = Zeroizing::new(derive_key(
                    self.ring.key_for(key_version)?,
                    crypto_version,
                    purpose,
                )?);
                let clear = decrypt_value(&key, &ciphertext, &nonce, purpose.aad(crypto_version))?;
                String::from_utf8(clear)
                    .map(Some)
                    .map_err(|_| CryptoError::Utf8.into())
            }
            _ => Err(CryptoError::IncompleteCiphertext.into()),
        }
    }

    /// Reads the stored settings, if any.
    pub async fn get(&self) -> EmailResult<Option<EmailSettings>> {
        let row = sqlx::query(
            "SELECT mode, auth, host, port, username, from_address, from_name, tls,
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
            from_name: row.try_get("from_name")?,
            tls: row.try_get("tls")?,
            password_configured: row.try_get("password_configured")?,
            oauth2_configured: row.try_get("oauth2_configured")?,
        }))
    }

    /// Stores settings.
    ///
    /// An empty password keeps the existing one; changing the authentication
    /// method removes the credentials that no longer apply.
    #[allow(clippy::too_many_lines)]
    pub async fn update(
        &self,
        settings: &EmailSettings,
        password: Option<&str>,
        refresh: Option<&str>,
        actor: uuid::Uuid,
    ) -> EmailResult<()> {
        let (password_ciphertext, password_nonce, password_key_version, password_crypto_version) =
            match password.filter(|value| !value.is_empty()) {
                Some(value) => {
                    let (ciphertext, nonce, key_version, crypto_version) =
                        self.encrypt(value, CredentialPurpose::Password)?;
                    (Some(ciphertext), Some(nonce), key_version, crypto_version)
                }
                None => (
                    None,
                    None,
                    self.ring.active_version(),
                    CURRENT_CRYPTO_VERSION,
                ),
            };
        let (
            refresh_ciphertext,
            refresh_nonce,
            oauth2_refresh_key_version,
            oauth2_refresh_crypto_version,
        ) = match refresh.filter(|value| !value.is_empty()) {
            Some(value) => {
                let (ciphertext, nonce, key_version, crypto_version) =
                    self.encrypt(value, CredentialPurpose::OAuth2)?;
                (Some(ciphertext), Some(nonce), key_version, crypto_version)
            }
            None => (
                None,
                None,
                self.ring.active_version(),
                CURRENT_CRYPTO_VERSION,
            ),
        };
        let auth = auth_name(settings.auth);
        sqlx::query(
            "INSERT INTO email_settings
                (id, mode, auth, host, port, username, from_address, tls,
                 password_ciphertext, password_nonce, password_key_version,
                 password_crypto_version,
                 oauth2_refresh_ciphertext, oauth2_refresh_nonce, oauth2_refresh_key_version,
                 oauth2_refresh_crypto_version,
                 oauth2_connected_at, updated_at, updated_by, from_name)
             VALUES (true, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
                     $12, $13, $14, $15,
                     CASE WHEN $2 = 'oauth2' THEN now() END, now(), $16, $17)
             ON CONFLICT (id) DO UPDATE SET
                mode = EXCLUDED.mode,
                auth = EXCLUDED.auth,
                host = EXCLUDED.host,
                port = EXCLUDED.port,
                username = EXCLUDED.username,
                from_address = EXCLUDED.from_address,
                from_name = EXCLUDED.from_name,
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
                password_key_version = CASE
                    WHEN EXCLUDED.auth = 'password' AND EXCLUDED.password_ciphertext IS NOT NULL
                        THEN EXCLUDED.password_key_version
                    ELSE email_settings.password_key_version
                END,
                password_crypto_version = CASE
                    WHEN EXCLUDED.auth = 'password' AND EXCLUDED.password_ciphertext IS NOT NULL
                        THEN EXCLUDED.password_crypto_version
                    ELSE email_settings.password_crypto_version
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
                oauth2_refresh_key_version = CASE
                    WHEN EXCLUDED.auth = 'oauth2' AND EXCLUDED.oauth2_refresh_ciphertext IS NOT NULL
                        THEN EXCLUDED.oauth2_refresh_key_version
                    ELSE email_settings.oauth2_refresh_key_version
                END,
                oauth2_refresh_crypto_version = CASE
                    WHEN EXCLUDED.auth = 'oauth2' AND EXCLUDED.oauth2_refresh_ciphertext IS NOT NULL
                        THEN EXCLUDED.oauth2_refresh_crypto_version
                    ELSE email_settings.oauth2_refresh_crypto_version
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
        .bind(password_key_version)
        .bind(password_crypto_version)
        .bind(refresh_ciphertext)
        .bind(refresh_nonce)
        .bind(oauth2_refresh_key_version)
        .bind(oauth2_refresh_crypto_version)
        .bind(actor)
        .bind(&settings.from_name)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Stores an OAuth2 refresh token obtained with the device flow.
    pub async fn connect_oauth2(&self, refresh: &str) -> EmailResult<()> {
        let (ciphertext, nonce, key_version, crypto_version) =
            self.encrypt(refresh, CredentialPurpose::OAuth2)?;
        sqlx::query(
            "INSERT INTO email_settings
                (id, mode, auth, oauth2_refresh_ciphertext, oauth2_refresh_nonce,
                 oauth2_refresh_key_version, oauth2_refresh_crypto_version,
                 oauth2_connected_at, updated_at)
             VALUES (true, 'smtp', 'oauth2', $1, $2, $3, $4, now(), now())
             ON CONFLICT (id) DO UPDATE SET
                auth = 'oauth2',
                oauth2_refresh_ciphertext = EXCLUDED.oauth2_refresh_ciphertext,
                oauth2_refresh_nonce = EXCLUDED.oauth2_refresh_nonce,
                oauth2_refresh_key_version = EXCLUDED.oauth2_refresh_key_version,
                oauth2_refresh_crypto_version = EXCLUDED.oauth2_refresh_crypto_version,
                oauth2_connected_at = now(),
                password_ciphertext = NULL,
                password_nonce = NULL,
                updated_at = now()",
        )
        .bind(ciphertext)
        .bind(nonce)
        .bind(key_version)
        .bind(crypto_version)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Removes the stored refresh token and falls back to a password.
    pub async fn disconnect_oauth2(&self) -> EmailResult<()> {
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

    async fn persist_refresh_token(&self, refresh: &str) -> EmailResult<()> {
        let (ciphertext, nonce, key_version, crypto_version) =
            self.encrypt(refresh, CredentialPurpose::OAuth2)?;
        sqlx::query(
            "UPDATE email_settings SET
                oauth2_refresh_ciphertext = $1,
                oauth2_refresh_nonce = $2,
                oauth2_refresh_key_version = $3,
                oauth2_refresh_crypto_version = $4,
                oauth2_connected_at = now(),
                updated_at = now()",
        )
        .bind(ciphertext)
        .bind(nonce)
        .bind(key_version)
        .bind(crypto_version)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn resolved(&self, fallback: &EmailConfig) -> EmailResult<EmailConfig> {
        let row = sqlx::query(
            "SELECT mode, auth, host, port, username, from_address, from_name, tls,
                    password_ciphertext, password_nonce, password_key_version,
                    password_crypto_version,
                    oauth2_refresh_ciphertext, oauth2_refresh_nonce,
                    oauth2_refresh_key_version, oauth2_refresh_crypto_version
               FROM email_settings WHERE id",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(fallback.clone());
        };
        let mode: String = row.try_get("mode")?;
        let auth: String = row.try_get("auth")?;
        let password = self.decrypt(
            row.try_get("password_ciphertext")?,
            row.try_get("password_nonce")?,
            row.try_get("password_key_version")?,
            row.try_get("password_crypto_version")?,
            CredentialPurpose::Password,
        )?;
        let refresh = self.decrypt(
            row.try_get("oauth2_refresh_ciphertext")?,
            row.try_get("oauth2_refresh_nonce")?,
            row.try_get("oauth2_refresh_key_version")?,
            row.try_get("oauth2_refresh_crypto_version")?,
            CredentialPurpose::OAuth2,
        )?;
        let mut config = fallback.clone();
        config.mode = parse_mode(&mode);
        config.auth = parse_auth(&auth);
        config.host = row.try_get("host")?;
        config.port = u16::try_from(row.try_get::<i32, _>("port")?).unwrap_or(587);
        config.username = row.try_get("username")?;
        config.from = row.try_get("from_address")?;
        config.from_name = row.try_get("from_name")?;
        config.tls = row.try_get("tls")?;
        config.password = Secret::new(password.unwrap_or_default());
        config.oauth2.refresh_token = Secret::new(refresh.unwrap_or_default());
        Ok(config)
    }
}

fn derive_key(
    master_key: &str,
    crypto_version: i16,
    purpose: CredentialPurpose,
) -> Result<[u8; 32], CryptoError> {
    if !supports_crypto_version(crypto_version) {
        return Err(CryptoError::UnsupportedVersion(crypto_version));
    }
    if crypto_version >= 2 {
        return hkdf_sha256(master_key, purpose.info());
    }
    let mut hasher = Sha256::new();
    hasher.update(master_key.as_bytes());
    Ok(hasher.finalize().into())
}

fn encrypt_value(key: &[u8; 32], value: &[u8], aad: &[u8]) -> EmailResult<(Vec<u8>, Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Encrypt)?;
    let mut nonce = [0_u8; 12];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: value, aad })
        .map_err(|_| CryptoError::Encrypt)?;
    Ok((ciphertext, nonce.to_vec()))
}

fn decrypt_value(
    key: &[u8; 32],
    ciphertext: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> EmailResult<Vec<u8>> {
    let nonce: &[u8; 12] = nonce.try_into().map_err(|_| CryptoError::InvalidNonce)?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::Decrypt)?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Decrypt)
        .map_err(EmailSettingsError::from)
}

/// Re-encrypts the stored SMTP password and OAuth2 refresh token with the
/// active master key. The singleton row is updated atomically.
#[allow(clippy::too_many_lines)]
pub async fn reencrypt_credentials(
    pool: &PgPool,
    ring: &MasterKeyRing,
    target_version: i16,
) -> EmailResult<u64> {
    let mut transaction = pool.begin().await?;
    let row = sqlx::query(
        "SELECT password_ciphertext, password_nonce, password_key_version,
                password_crypto_version,
                oauth2_refresh_ciphertext, oauth2_refresh_nonce, oauth2_refresh_key_version,
                oauth2_refresh_crypto_version
           FROM email_settings WHERE id
           FOR UPDATE",
    )
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(row) = row else {
        transaction.commit().await?;
        return Ok(0);
    };
    let target_crypto_version = CURRENT_CRYPTO_VERSION;
    let target_password_key = Zeroizing::new(derive_key(
        ring.key_for(target_version)?,
        target_crypto_version,
        CredentialPurpose::Password,
    )?);
    let target_oauth2_key = Zeroizing::new(derive_key(
        ring.key_for(target_version)?,
        target_crypto_version,
        CredentialPurpose::OAuth2,
    )?);
    let mut count = 0_u64;

    let password_ciphertext: Option<Vec<u8>> = row.try_get("password_ciphertext")?;
    let password_nonce: Option<Vec<u8>> = row.try_get("password_nonce")?;
    let password_key_version: i16 = row.try_get("password_key_version")?;
    let password_crypto_version: i16 = row.try_get("password_crypto_version")?;
    let (password_ciphertext, password_nonce, password_key_version, password_crypto_version) =
        if let Some(ciphertext) = password_ciphertext {
            let nonce = password_nonce.ok_or(CryptoError::IncompleteCiphertext)?;
            if password_key_version == target_version
                && password_crypto_version == target_crypto_version
            {
                (
                    Some(ciphertext),
                    Some(nonce),
                    password_key_version,
                    password_crypto_version,
                )
            } else {
                if !supports_crypto_version(password_crypto_version) {
                    return Err(CryptoError::UnsupportedVersion(password_crypto_version).into());
                }
                let old_key = Zeroizing::new(derive_key(
                    ring.key_for(password_key_version)?,
                    password_crypto_version,
                    CredentialPurpose::Password,
                )?);
                let value = decrypt_value(
                    &old_key,
                    &ciphertext,
                    &nonce,
                    CredentialPurpose::Password.aad(password_crypto_version),
                )?;
                let (ciphertext, nonce) = encrypt_value(
                    &target_password_key,
                    &value,
                    CredentialPurpose::Password.aad(target_crypto_version),
                )?;
                count += 1;
                (
                    Some(ciphertext),
                    Some(nonce),
                    target_version,
                    target_crypto_version,
                )
            }
        } else {
            (None, None, target_version, target_crypto_version)
        };

    let refresh_ciphertext: Option<Vec<u8>> = row.try_get("oauth2_refresh_ciphertext")?;
    let refresh_nonce: Option<Vec<u8>> = row.try_get("oauth2_refresh_nonce")?;
    let refresh_key_version: i16 = row.try_get("oauth2_refresh_key_version")?;
    let refresh_crypto_version: i16 = row.try_get("oauth2_refresh_crypto_version")?;
    let (
        refresh_ciphertext,
        refresh_nonce,
        oauth2_refresh_key_version,
        oauth2_refresh_crypto_version,
    ) = if let Some(ciphertext) = refresh_ciphertext {
        let nonce = refresh_nonce.ok_or(CryptoError::IncompleteCiphertext)?;
        if refresh_key_version == target_version && refresh_crypto_version == target_crypto_version
        {
            (
                Some(ciphertext),
                Some(nonce),
                refresh_key_version,
                refresh_crypto_version,
            )
        } else {
            if !supports_crypto_version(refresh_crypto_version) {
                return Err(CryptoError::UnsupportedVersion(refresh_crypto_version).into());
            }
            let old_key = Zeroizing::new(derive_key(
                ring.key_for(refresh_key_version)?,
                refresh_crypto_version,
                CredentialPurpose::OAuth2,
            )?);
            let value = decrypt_value(
                &old_key,
                &ciphertext,
                &nonce,
                CredentialPurpose::OAuth2.aad(refresh_crypto_version),
            )?;
            let (ciphertext, nonce) = encrypt_value(
                &target_oauth2_key,
                &value,
                CredentialPurpose::OAuth2.aad(target_crypto_version),
            )?;
            count += 1;
            (
                Some(ciphertext),
                Some(nonce),
                target_version,
                target_crypto_version,
            )
        }
    } else {
        (None, None, target_version, target_crypto_version)
    };

    sqlx::query(
        "UPDATE email_settings SET
            password_ciphertext = $1, password_nonce = $2, password_key_version = $3,
            password_crypto_version = $4,
            oauth2_refresh_ciphertext = $5, oauth2_refresh_nonce = $6,
            oauth2_refresh_key_version = $7, oauth2_refresh_crypto_version = $8,
            updated_at = now()
          WHERE id",
    )
    .bind(password_ciphertext)
    .bind(password_nonce)
    .bind(password_key_version)
    .bind(password_crypto_version)
    .bind(refresh_ciphertext)
    .bind(refresh_nonce)
    .bind(oauth2_refresh_key_version)
    .bind(oauth2_refresh_crypto_version)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(count)
}

/// Checks that every stored credential decrypts and uses the active generation.
pub async fn verify_credentials(pool: &PgPool, ring: &MasterKeyRing) -> EmailResult<u64> {
    let row = sqlx::query(
        "SELECT password_ciphertext, password_nonce, password_key_version,
                password_crypto_version,
                oauth2_refresh_ciphertext, oauth2_refresh_nonce, oauth2_refresh_key_version,
                oauth2_refresh_crypto_version
           FROM email_settings WHERE id",
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(0);
    };
    let mut count = 0_u64;
    for (ciphertext, nonce, key_version, crypto_version, purpose) in [
        (
            row.try_get::<Option<Vec<u8>>, _>("password_ciphertext")?,
            row.try_get::<Option<Vec<u8>>, _>("password_nonce")?,
            row.try_get::<i16, _>("password_key_version")?,
            row.try_get::<i16, _>("password_crypto_version")?,
            CredentialPurpose::Password,
        ),
        (
            row.try_get::<Option<Vec<u8>>, _>("oauth2_refresh_ciphertext")?,
            row.try_get::<Option<Vec<u8>>, _>("oauth2_refresh_nonce")?,
            row.try_get::<i16, _>("oauth2_refresh_key_version")?,
            row.try_get::<i16, _>("oauth2_refresh_crypto_version")?,
            CredentialPurpose::OAuth2,
        ),
    ] {
        match (ciphertext, nonce) {
            (None, None) => {}
            (Some(ciphertext), Some(nonce)) => {
                if key_version != ring.active_version() {
                    return Err(CryptoError::PendingRotation(key_version).into());
                }
                if crypto_version != CURRENT_CRYPTO_VERSION {
                    return Err(CryptoError::PendingRotation(crypto_version).into());
                }
                let key = Zeroizing::new(derive_key(
                    ring.key_for(key_version)?,
                    crypto_version,
                    purpose,
                )?);
                decrypt_value(&key, &ciphertext, &nonce, purpose.aad(crypto_version))?;
                count += 1;
            }
            _ => return Err(CryptoError::IncompleteCiphertext.into()),
        }
    }
    Ok(count)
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
        let mut config = self
            .settings
            .resolved(&self.fallback)
            .await
            .map_err(|error| {
                tracing::error!(%error, "cannot resolve the stored email credentials");
                MailerError
            })?;
        if config.auth == EmailAuth::OAuth2 {
            let refresh = config.oauth2.refresh_token.expose().to_owned();
            if refresh.is_empty() {
                tracing::error!(
                    "oauth2 refresh token is missing or cannot be decrypted; reconnect the mailbox"
                );
                return Err(MailerError);
            }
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

    fn send_security_notice_from(
        &self,
        from_name: Option<&str>,
        to: &str,
        subject: &str,
        body: &str,
    ) -> Result<(), MailerError> {
        let inner = block_on(self.inner())?;
        inner.send_security_notice_from(from_name, to, subject, body)
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future))
}

#[cfg(test)]
mod tests {
    use super::{
        CURRENT_CRYPTO_VERSION, CredentialPurpose, EmailSettingsError, action_link, decrypt_value,
        derive_key, encrypt_value, reencrypt_credentials, uses_implicit_tls, verify_credentials,
    };
    use neoid_core::MasterKeyRing;
    use neoid_core::crypto::CryptoError;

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

    #[test]
    fn credentials_round_trip_and_reject_invalid_nonces() {
        let purpose = CredentialPurpose::Password;
        let key = derive_key("master-key", CURRENT_CRYPTO_VERSION, purpose).expect("derive");
        let aad = purpose.aad(CURRENT_CRYPTO_VERSION);
        let (ciphertext, nonce) = encrypt_value(&key, b"secret", aad).expect("encrypt");
        assert_eq!(
            decrypt_value(&key, &ciphertext, &nonce, aad).expect("decrypt"),
            b"secret"
        );
        assert!(
            decrypt_value(
                &key,
                &ciphertext,
                &nonce,
                CredentialPurpose::OAuth2.aad(CURRENT_CRYPTO_VERSION)
            )
            .is_err()
        );
        assert!(matches!(
            decrypt_value(&key, &ciphertext, &[0_u8; 11], aad),
            Err(EmailSettingsError::Crypto(CryptoError::InvalidNonce))
        ));
        let other = derive_key("other", CURRENT_CRYPTO_VERSION, purpose).expect("derive other");
        assert!(decrypt_value(&other, &ciphertext, &nonce, aad).is_err());
    }

    #[test]
    fn legacy_v1_credentials_still_decrypt() {
        let purpose = CredentialPurpose::Password;
        let key = derive_key("master-key", 1, purpose).expect("legacy derive");
        let (ciphertext, nonce) = encrypt_value(&key, b"secret", purpose.aad(1)).expect("encrypt");
        assert_eq!(
            decrypt_value(&key, &ciphertext, &nonce, purpose.aad(1)).expect("decrypt"),
            b"secret"
        );
        assert!(
            decrypt_value(
                &key,
                &ciphertext,
                &nonce,
                purpose.aad(CURRENT_CRYPTO_VERSION)
            )
            .is_err(),
            "legacy email ciphertext must not authenticate with the v2 AAD"
        );
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn reencrypt_upgrades_legacy_rows_to_the_current_format() {
        let url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point to a migrated PostgreSQL database");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&url)
            .await
            .expect("connect");
        sqlx::query("DELETE FROM email_settings")
            .execute(&pool)
            .await
            .expect("reset");
        let purpose = CredentialPurpose::Password;
        let key = derive_key("legacy-email-key", 1, purpose).expect("legacy key");
        let (ciphertext, nonce) =
            encrypt_value(&key, b"legacy-password", purpose.aad(1)).expect("encrypt");
        sqlx::query(
            "INSERT INTO email_settings
                (id, mode, auth, host, port, username, from_address, tls,
                 password_ciphertext, password_nonce,
                 password_key_version, password_crypto_version)
             VALUES (true, 'smtp', 'password', 'smtp.example.com', 587,
                     'user', 'from@example.com', true, $1, $2, 1, 1)",
        )
        .bind(ciphertext)
        .bind(nonce)
        .execute(&pool)
        .await
        .expect("settings");

        let ring = MasterKeyRing::single(1, "legacy-email-key");
        assert_eq!(
            reencrypt_credentials(&pool, &ring, 1)
                .await
                .expect("upgrade"),
            1
        );
        let (key_version, crypto_version): (i16, i16) = sqlx::query_as(
            "SELECT password_key_version, password_crypto_version
               FROM email_settings WHERE id",
        )
        .fetch_one(&pool)
        .await
        .expect("row");
        assert_eq!(key_version, 1);
        assert_eq!(crypto_version, CURRENT_CRYPTO_VERSION);
        assert_eq!(verify_credentials(&pool, &ring).await.expect("verify"), 1);
        sqlx::query("DELETE FROM email_settings")
            .execute(&pool)
            .await
            .expect("cleanup");
    }
}

#[cfg(test)]
mod sender_name_tests {
    use super::*;

    fn config(from: &str, from_name: &str) -> EmailConfig {
        EmailConfig {
            from: from.to_owned(),
            from_name: from_name.to_owned(),
            ..EmailConfig::default()
        }
    }

    #[test]
    fn sender_name_strips_control_characters_and_bounds_length() {
        assert_eq!(sanitize_from_name("  Neo\r\nID  "), "NeoID");
        let long = "a".repeat(100);
        assert_eq!(sanitize_from_name(&long).chars().count(), 64);
        assert!(sanitize_from_name(" \t\r\n ").is_empty());
    }

    #[test]
    fn from_mailbox_applies_the_configured_name() {
        let mailbox = from_mailbox(&config("no-reply@example.com", "NeoID")).expect("mailbox");
        assert_eq!(mailbox.name.as_deref(), Some("NeoID"));
        assert_eq!(mailbox.email.to_string(), "no-reply@example.com");

        let bare = from_mailbox(&config("no-reply@example.com", "")).expect("mailbox");
        assert!(bare.name.is_none());
    }

    #[test]
    fn sender_name_strips_invisible_format_characters() {
        assert_eq!(sanitize_from_name("Neo\u{202E}ID"), "NeoID");
        assert_eq!(sanitize_from_name("Neo\u{200B}ID"), "NeoID");
        assert_eq!(sanitize_from_name("Neo\u{00AD}ID"), "NeoID");
    }

    #[test]
    fn adversarial_names_cannot_inject_headers() {
        let mailbox = from_mailbox(&config(
            "no-reply@example.com",
            "NeoID\r\nBcc: victim@example.com",
        ))
        .expect("mailbox");
        let rendered = mailbox.to_string();
        assert!(!rendered.contains('\n'));
        assert!(!rendered.contains('\r'));
        assert!(rendered.contains("no-reply@example.com"));

        let quoted =
            from_mailbox(&config("no-reply@example.com", "Neo\"ID, Inc.")).expect("mailbox");
        let rendered = quoted.to_string();
        assert!(!rendered.contains('\n'));
        assert!(rendered.contains("no-reply@example.com"));
    }
}
