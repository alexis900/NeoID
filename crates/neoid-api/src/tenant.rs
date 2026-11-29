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
        Ok(Self(session_from_parts(parts, state).await?))
    }
}

async fn session_from_parts(
    parts: &mut Parts,
    state: &AppState,
) -> Result<SessionContext, ApiError> {
    let token = crate::auth::session_token(&parts.headers, state.cookie_secure())
        .ok_or(ApiError::Unauthorized)?;
    let session = state
        .auth()
        .session(&token)
        .await
        .map_err(|_| ApiError::Unauthorized)?;
    ensure_enrollment(parts.uri.path(), &session)?;
    Ok(session)
}

/// Single decision point for the MFA enrollment restriction.
///
/// A password-only session created because an organization requires MFA may
/// only finish enrollment, read its own session and log out. Every extractor
/// and middleware that resolves a session must call this function.
pub(crate) fn ensure_enrollment(path: &str, session: &SessionContext) -> Result<(), ApiError> {
    if session.mfa_enrollment_required && !enrollment_path(path) {
        return Err(ApiError::Forbidden);
    }
    Ok(())
}

/// Rejects a restricted enrollment session. Used by handlers that read the
/// session token directly instead of going through `CurrentSession`.
pub(crate) fn ensure_enrollment_complete(session: &SessionContext) -> Result<(), ApiError> {
    if session.mfa_enrollment_required {
        return Err(ApiError::Forbidden);
    }
    Ok(())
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
            let session = session_from_parts(parts, state).await?;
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

#[cfg(test)]
mod tests {
    use super::{ensure_enrollment, ensure_enrollment_complete};
    use neoid_authn::SessionContext;

    fn session(required: bool) -> SessionContext {
        SessionContext {
            session_id: uuid::Uuid::now_v7(),
            identity_id: uuid::Uuid::now_v7(),
            organization_id: None,
            amr: vec!["pwd".to_owned()],
            aal: 1,
            step_up_fresh: false,
            mfa_enrollment_required: required,
        }
    }

    #[test]
    fn restricted_sessions_only_reach_enrollment_endpoints() {
        let restricted = session(true);
        for path in [
            "/v1/auth/session",
            "/v1/auth/logout",
            "/v1/auth/mfa",
            "/v1/auth/mfa/enroll",
            "/v1/auth/mfa/enroll/confirm",
        ] {
            assert!(ensure_enrollment(path, &restricted).is_ok(), "{path}");
        }
        for path in [
            "/v1/organizations/00000000-0000-0000-0000-000000000000/members",
            "/v1/organizations/00000000-0000-0000-0000-000000000000/applications",
            "/v1/organizations/00000000-0000-0000-0000-000000000000/roles",
            "/v1/organizations/00000000-0000-0000-0000-000000000000/audit",
            "/v1/admin/audit",
            "/v1/auth/organization",
            "/v1/auth/step-up",
            "/oauth2/authorize",
            "/v1/auth/mfa/enroll/",
        ] {
            assert!(ensure_enrollment(path, &restricted).is_err(), "{path}");
        }
        assert!(ensure_enrollment_complete(&restricted).is_err());
    }

    #[test]
    fn normal_sessions_are_not_restricted() {
        let normal = session(false);
        assert!(ensure_enrollment("/v1/organizations/x/members", &normal).is_ok());
        assert!(ensure_enrollment_complete(&normal).is_ok());
    }
}
