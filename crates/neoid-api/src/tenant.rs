//! Tenant scope extraction from the request path and the authenticated identity.

use std::collections::BTreeMap;

use axum::extract::{FromRequestParts, Path};
use axum::http::request::Parts;
use neoid_authn::SessionContext;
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
        let session = CurrentSession::from_request_parts(parts, state).await?;
        Ok(Self(session.identity_id))
    }
}

/// Full session context for handlers that need `amr`, `aal` or step-up.
#[derive(Debug, Clone)]
pub struct CurrentSession(pub SessionContext);

impl std::ops::Deref for CurrentSession {
    type Target = SessionContext;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl FromRequestParts<AppState> for CurrentSession {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = crate::auth::session_token(&parts.headers, state.cookie_secure())
            .ok_or(ApiError::Unauthorized)?;
        let session = state
            .auth()
            .session(&token)
            .await
            .map_err(|_| ApiError::Unauthorized)?;
        if session.mfa_enrollment_required && !enrollment_path(parts.uri.path()) {
            return Err(ApiError::Forbidden);
        }
        Ok(Self(session))
    }
}

fn enrollment_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/auth/session"
            | "/v1/auth/logout"
            | "/v1/auth/mfa"
            | "/v1/auth/mfa/enroll"
            | "/v1/auth/mfa/enroll/confirm"
    )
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
            let token = crate::auth::session_token(&parts.headers, state.cookie_secure())
                .ok_or(ApiError::Unauthorized)?;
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
