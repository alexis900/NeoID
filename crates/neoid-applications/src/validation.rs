//! Row mapping and payload validation.

use sqlx::Row as _;
use url::Url;

use crate::model::{
    AccessPolicy, Application, ApplicationError, ClientType, OAuthClient, TokenEndpointAuthMethod,
};

pub(super) fn application_from_row(
    row: &sqlx::postgres::PgRow,
) -> Result<Application, ApplicationError> {
    let policy: String = row.try_get("access_policy")?;
    Ok(Application {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        status: row.try_get("status")?,
        access_policy: AccessPolicy::parse(&policy)
            .ok_or(ApplicationError::Validation("invalid access policy"))?,
    })
}

pub(super) fn client_from_row(
    row: &sqlx::postgres::PgRow,
) -> Result<OAuthClient, ApplicationError> {
    let client_type: String = row.try_get("client_type")?;
    let method: String = row.try_get("token_endpoint_auth_method")?;
    Ok(OAuthClient {
        id: row.try_get("id")?,
        application_id: row.try_get("application_id")?,
        client_id: row.try_get("client_id")?,
        client_type: ClientType::parse(&client_type)
            .ok_or(ApplicationError::Validation("invalid client type"))?,
        token_endpoint_auth_method: TokenEndpointAuthMethod::parse(&method)
            .ok_or(ApplicationError::Validation("invalid auth method"))?,
        require_pkce: row.try_get("require_pkce")?,
        access_token_ttl: row.try_get("access_token_ttl")?,
        refresh_token_ttl: row.try_get("refresh_token_ttl")?,
        redirect_uris: Vec::new(),
        post_logout_uris: Vec::new(),
        allowed_scopes: Vec::new(),
    })
}

pub(super) fn unique_error(error: sqlx::Error) -> ApplicationError {
    if let sqlx::Error::Database(database) = &error
        && database.is_unique_violation()
    {
        return ApplicationError::Conflict;
    }
    ApplicationError::Database(error)
}

pub(super) const RESERVED_SLUGS: &[&str] = &[
    "platform",
    "org",
    "neoid",
    "openid",
    "profile",
    "email",
    "offline_access",
];

pub(super) fn reserved_slug(value: &str) -> bool {
    RESERVED_SLUGS.contains(&value)
}

pub(super) fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase())
        && value
            .chars()
            .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
}

pub(super) fn valid_permission(value: &str) -> bool {
    value.split('.').all(|segment| {
        !segment.is_empty()
            && segment
                .chars()
                .next()
                .is_some_and(|first| first.is_ascii_lowercase())
            && segment
                .chars()
                .all(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
    })
}

pub(super) fn valid_client_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '.' | '_' | '-')
        })
        && value
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
}

pub(super) fn validate_redirect_uri(value: &str) -> Result<(), ApplicationError> {
    if value.contains('*') || value.len() > 2048 {
        return Err(ApplicationError::Validation("invalid redirect uri"));
    }
    let parsed =
        Url::parse(value).map_err(|_| ApplicationError::Validation("invalid redirect uri"))?;
    if parsed.fragment().is_some() {
        return Err(ApplicationError::Validation(
            "redirect uri cannot contain a fragment",
        ));
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(parsed.host_str()) => Ok(()),
        _ => Err(ApplicationError::Validation(
            "redirect uri must use https or loopback http",
        )),
    }
}

pub(super) fn is_loopback(host: Option<&str>) -> bool {
    matches!(host, Some("localhost" | "127.0.0.1" | "[::1]" | "::1"))
}

#[cfg(test)]
mod tests {
    use super::{valid_client_id, valid_permission, valid_slug, validate_redirect_uri};

    #[test]
    fn validates_slugs_permissions_and_clients() {
        assert!(valid_slug("neodns"));
        assert!(!valid_slug("neo-dns"));
        assert!(valid_permission("neodns.zone.read"));
        assert!(!valid_permission("neodns..read"));
        assert!(valid_client_id("neodns"));
        assert!(!valid_client_id("NeoDNS"));
    }

    #[test]
    fn validates_redirect_uris() {
        assert!(validate_redirect_uri("https://dns.example.com/callback").is_ok());
        assert!(validate_redirect_uri("http://localhost:3000/callback").is_ok());
        assert!(validate_redirect_uri("http://evil.example.com/callback").is_err());
        assert!(validate_redirect_uri("https://dns.example.com/callback#fragment").is_err());
        assert!(validate_redirect_uri("https://*.example.com/callback").is_err());
    }
}
