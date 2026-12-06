//! Tenant scope extraction from the request path and the authenticated identity.

use std::collections::BTreeMap;

use axum::extract::{FromRequestParts, Path};
use axum::http::request::Parts;
use neoid_authn::{AdminMfaRequirement, MfaRequirement, SessionContext};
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
        // Always resolve the session: an extension injected by a test or a
        // future middleware must not bypass the enrollment gate.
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
    let mut session = state
        .auth()
        .session(&token)
        .await
        .map_err(crate::auth::auth_error)?;
    let _ = enforce_admin_mfa(state, &mut session).await?;
    ensure_enrollment(parts.uri.path(), &session)?;
    Ok(session)
}

/// Platform administrators must authenticate with a second factor.
///
/// A session without a factor is restricted to MFA enrollment and logout. A
/// session with a factor but `aal < 2` is restricted to step-up, session
/// inspection and logout. The restriction is evaluated on every request so an
/// administrator session created before this policy cannot bypass it.
pub(crate) async fn enforce_admin_mfa(
    state: &AppState,
    session: &mut SessionContext,
) -> Result<AdminMfaRequirement, ApiError> {
    if !state.admin_mfa_required() {
        return Ok(AdminMfaRequirement::None);
    }
    let requirement =
        neoid_authn::admin_mfa_requirement(state.pool(), session.identity_id, session.aal)
            .await
            .map_err(crate::auth::auth_error)?;
    match requirement {
        AdminMfaRequirement::None => {}
        AdminMfaRequirement::Enrollment => {
            session.mfa_enrollment_required = true;
            session.mfa_verification_required = false;
        }
        AdminMfaRequirement::Verification => {
            // The factor exists now; a stale enrollment flag must not hide the
            // step-up path.
            session.mfa_enrollment_required = false;
            session.mfa_verification_required = true;
        }
    }
    Ok(requirement)
}

/// Single decision point for the MFA restrictions.
///
/// A session may be in one of two restricted states:
///
/// - `mfa_enrollment_required`: created (or moved) into a tenant that demands
///   a second factor the identity does not have yet. Only enrollment, session
///   inspection and logout are allowed.
/// - `mfa_verification_required`: the active tenant demands a second factor the
///   identity has, but this session has not presented it. Only step-up, session
///   inspection, tenant switching and logout are allowed.
///
/// Every extractor and middleware that resolves a session must call this
/// function.
pub(crate) fn ensure_enrollment(path: &str, session: &SessionContext) -> Result<(), ApiError> {
    if session.mfa_enrollment_required && !enrollment_path(path) {
        return Err(ApiError::Forbidden);
    }
    if session.mfa_verification_required && !verification_path(path) {
        return Err(ApiError::StepUpRequired);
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

/// Enforces the MFA policy of the organization a request is operating on.
///
/// Tenant routes select the organization from the path, not from the session,
/// so the session's active-organization policy is not enough. This function is
/// called by `TenantScope` and the permission middleware, which makes every
/// tenant operation re-evaluate the destination policy even when the session
/// was created before the membership or the policy existed.
pub(crate) async fn enforce_tenant_mfa(
    state: &AppState,
    session: &SessionContext,
    organization_id: Uuid,
) -> Result<(), ApiError> {
    match state
        .auth()
        .tenant_mfa_requirement(session.identity_id, session.aal, organization_id)
        .await
        .map_err(crate::auth::auth_error)?
    {
        MfaRequirement::None => Ok(()),
        MfaRequirement::Enrollment => {
            if let Err(error) = state
                .audit()
                .record_denied(
                    Some(session.identity_id),
                    Some(organization_id),
                    "auth.mfa.failed",
                    Some("tenant"),
                    None,
                )
                .await
            {
                tracing::error!(%error, "cannot audit tenant MFA denial");
            }
            Err(ApiError::Forbidden)
        }
        MfaRequirement::Verification => {
            if let Err(error) = state
                .audit()
                .record_denied(
                    Some(session.identity_id),
                    Some(organization_id),
                    "auth.mfa.failed",
                    Some("tenant"),
                    None,
                )
                .await
            {
                tracing::error!(%error, "cannot audit tenant MFA denial");
            }
            Err(ApiError::StepUpRequired)
        }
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
    ) || path == "/v1/auth/sessions"
        || path.starts_with("/v1/auth/webauthn/")
        || path.starts_with("/v1/auth/sessions/")
}

/// Paths that a session with a pending step-up may still use. Tenant switching
/// is included so the user can leave the tenant without verifying, and it never
/// grants access to the tenant itself.
fn verification_path(path: &str) -> bool {
    enrollment_path(path) || matches!(path, "/v1/auth/step-up" | "/v1/auth/organization")
}

impl FromRequestParts<AppState> for neoid_organizations::TenantScope {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let session = session_from_parts(parts, state).await?;
        let identity = CurrentIdentity(session.identity_id);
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

        let scope = state
            .memberships()
            .resolve_tenant(identity.0, organization_id, request_id)
            .await
            .map_err(|error| match error {
                neoid_organizations::MembershipError::NotAMember => ApiError::NotFound,
                other => ApiError::Internal(anyhow::Error::new(other)),
            })?;
        enforce_tenant_mfa(state, &session, organization_id).await?;
        Ok(scope)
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
            auth_time: 0,
            step_up_fresh: false,
            mfa_enrollment_required: required,
            mfa_verification_required: false,
        }
    }

    fn verifying_session() -> SessionContext {
        SessionContext {
            mfa_verification_required: true,
            ..session(false)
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

    #[test]
    fn pending_verification_only_reaches_step_up_and_session_endpoints() {
        let pending = verifying_session();
        for path in [
            "/v1/auth/session",
            "/v1/auth/logout",
            "/v1/auth/mfa",
            "/v1/auth/step-up",
            "/v1/auth/organization",
        ] {
            assert!(ensure_enrollment(path, &pending).is_ok(), "{path}");
        }
        for path in [
            "/v1/organizations/00000000-0000-0000-0000-000000000000/members",
            "/v1/organizations/00000000-0000-0000-0000-000000000000/applications",
            "/v1/admin/audit",
            "/oauth2/authorize",
        ] {
            assert!(
                matches!(
                    ensure_enrollment(path, &pending),
                    Err(crate::error::ApiError::StepUpRequired)
                ),
                "{path}"
            );
        }
        assert!(ensure_enrollment_complete(&pending).is_ok());
    }
}
