//! Instance-wide settings, including branding.

use sqlx::{PgPool, Row as _};
use uuid::Uuid;

/// Public branding read by the login screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branding {
    /// Product name shown in the console.
    pub product_name: String,
    /// Optional logo URL: an absolute `https://` address or a same-origin path.
    pub logo_url: Option<String>,
}

/// Why a setting was rejected.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// Product name is empty or too long.
    #[error("product name must be between 1 and 40 characters")]
    ProductName,
    /// Logo URL has an unsupported scheme or length.
    #[error("logo must be an https:// URL or a path starting with /")]
    Logo,
    /// PostgreSQL failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// The stored row is missing.
    #[error("settings are not initialized")]
    Missing,
}

impl Branding {
    /// Validates and normalizes values before storing them.
    pub fn validate(mut self) -> Result<Self, SettingsError> {
        self.product_name = self.product_name.trim().to_owned();
        if self.product_name.is_empty() || self.product_name.chars().count() > 40 {
            return Err(SettingsError::ProductName);
        }
        if let Some(logo) = self.logo_url.take() {
            let logo = logo.trim().to_owned();
            if logo.is_empty() {
                self.logo_url = None;
            } else if logo.len() > 500
                || logo.chars().any(char::is_control)
                || logo.starts_with("//")
                || logo.contains('\\')
                || !(logo.starts_with("https://") || logo.starts_with('/'))
            {
                return Err(SettingsError::Logo);
            } else {
                self.logo_url = Some(logo);
            }
        }
        Ok(self)
    }
}

/// Settings persistence.
#[derive(Clone)]
pub struct SettingsService {
    pool: PgPool,
}

impl SettingsService {
    /// Builds the service.
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Reads the current branding.
    pub async fn branding(&self) -> Result<Branding, SettingsError> {
        let row = sqlx::query("SELECT product_name, logo_url FROM system_settings WHERE id")
            .fetch_optional(&self.pool)
            .await?
            .ok_or(SettingsError::Missing)?;
        let logo: Option<String> = row.try_get("logo_url")?;
        Ok(Branding {
            product_name: row.try_get("product_name")?,
            logo_url: logo,
        })
    }

    /// Replaces the branding, recording who changed it.
    pub async fn update_branding(
        &self,
        branding: Branding,
        updated_by: Uuid,
    ) -> Result<Branding, SettingsError> {
        let branding = branding.validate()?;
        sqlx::query(
            "UPDATE system_settings
                SET product_name = $1, logo_url = $2, updated_at = now(), updated_by = $3
              WHERE id",
        )
        .bind(&branding.product_name)
        .bind(&branding.logo_url)
        .bind(updated_by)
        .execute(&self.pool)
        .await?;
        Ok(branding)
    }
}

#[cfg(test)]
mod tests {
    use super::{Branding, SettingsError};

    fn branding(name: &str, logo: Option<&str>) -> Branding {
        Branding {
            product_name: name.to_owned(),
            logo_url: logo.map(str::to_owned),
        }
    }

    #[test]
    fn validates_name_and_logo() {
        assert!(branding("NeoID", None).validate().is_ok());
        assert!(
            branding("NeoID", Some("https://cdn.example.com/logo.svg"))
                .validate()
                .is_ok()
        );
        assert!(
            branding("NeoID", Some("/branding/logo.svg"))
                .validate()
                .is_ok()
        );
        assert!(matches!(
            branding("  ", None).validate(),
            Err(SettingsError::ProductName)
        ));
        assert!(matches!(
            branding("NeoID", Some("javascript:alert(1)")).validate(),
            Err(SettingsError::Logo)
        ));
        assert!(matches!(
            branding("NeoID", Some("http://insecure.example.com/logo.svg")).validate(),
            Err(SettingsError::Logo)
        ));
        assert!(matches!(
            branding("NeoID", Some("//evil.example.com/logo.svg")).validate(),
            Err(SettingsError::Logo)
        ));
        assert!(matches!(
            branding("NeoID", Some("/\\evil.example.com")).validate(),
            Err(SettingsError::Logo)
        ));
    }

    #[test]
    fn trims_and_clears_empty_values() {
        let validated = branding("  NeoID  ", Some("   "))
            .validate()
            .expect("valid");
        assert_eq!(validated.product_name, "NeoID");
        assert_eq!(validated.logo_url, None);
    }
}
