//! Scope parsing, redirects, PKCE challenges and time helpers.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};
use url::Url;

use super::ServerError;

const STANDARD_SCOPES: &[&str] = &[
    "openid",
    "profile",
    "email",
    "offline_access",
    "neoid.roles",
    "neoid.permissions",
];

pub(super) fn parse_scopes(scope: &str) -> Vec<String> {
    let mut scopes: Vec<String> = scope.split_ascii_whitespace().map(str::to_owned).collect();
    scopes.sort();
    scopes.dedup();
    scopes
}

pub(super) fn is_standard(scope: &str) -> bool {
    STANDARD_SCOPES.contains(&scope)
}

pub(super) fn build_redirect(uri: &str, params: &[(&str, &str)]) -> Result<String, ServerError> {
    let mut target = Url::parse(uri).map_err(|_| ServerError::RedirectUri)?;
    {
        let mut query = target.query_pairs_mut();
        for (key, value) in params {
            query.append_pair(key, value);
        }
    }
    Ok(target.into())
}

pub(super) fn code_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub(super) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
        })
}
