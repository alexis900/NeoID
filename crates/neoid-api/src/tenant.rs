//! Tenant scope extraction from the request path and the authenticated identity.

use std::collections::BTreeMap;

use axum::extract::{FromRequestParts, Path};
use axum::http::request::Parts;
use uuid::Uuid;

use crate::error::ApiError;
use crate::request_id::REQUEST_ID_HEADER;
use crate::state::AppState;

/// Identity established by the authentication layer.
///
/// M3 fills this extension from the session. Until then it is only present in
/// tests, so tenant routes fail closed with 401 instead of trusting a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurrentIdentity(pub Uuid);

impl FromRequestParts<AppState> for CurrentIdentity {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(identity) = parts.extensions.get::<Self>().copied() {
            return Ok(identity);
        }
        let token = crate::auth::session_token(&parts.headers).ok_or(ApiError::Unauthorized)?;
        let session = state
            .auth()
            .session(&token)
            .await
            .map_err(|_| ApiError::Unauthorized)?;
        Ok(Self(session.identity_id))
    }
}

impl FromRequestParts<AppState> for neoid_organizations::TenantScope {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let identity = if let Some(identity) = parts.extensions.get::<CurrentIdentity>().copied() {
            identity
        } else {
            let token = crate::auth::session_token(&parts.headers).ok_or(ApiError::Unauthorized)?;
            let session = state
                .auth()
                .session(&token)
                .await
                .map_err(|_| ApiError::Unauthorized)?;
            CurrentIdentity(session.identity_id)
        };

        let Path(parameters) = Path::<BTreeMap<String, String>>::from_request_parts(parts, state)
            .await
            .map_err(|_| ApiError::NotFound)?;
        let raw_organization_id = parameters
            .get("organization_id")
            .ok_or(ApiError::NotFound)?;
        let organization_id =
            Uuid::parse_str(raw_organization_id).map_err(|_| ApiError::NotFound)?;

        let request_id = parts
            .headers
            .get(REQUEST_ID_HEADER)
            .and_then(|value| value.to_str().ok());

        state
            .memberships()
            .resolve_tenant(identity.0, organization_id, request_id)
            .await
            .map_err(|error| match error {
                neoid_organizations::MembershipError::NotAMember => ApiError::NotFound,
                other => ApiError::Internal(anyhow::Error::new(other)),
            })
    }
}
