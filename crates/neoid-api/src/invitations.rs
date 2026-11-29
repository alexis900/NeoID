//! Public invitation lookup and authenticated acceptance.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use neoid_organizations::MembershipError;
use serde::Serialize;

use crate::error::{ApiError, ApiResult};
use crate::request_id::REQUEST_ID_HEADER;
use crate::state::AppState;
use crate::tenant::CurrentIdentity;

/// Public invitation details.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct InvitationView {
    /// Organization name.
    pub organization_name: String,
    /// Invited email.
    pub email: String,
}

fn token(parameters: &BTreeMap<String, String>) -> Result<&String, ApiError> {
    parameters.get("token").ok_or(ApiError::NotFound)
}

/// Returns an invitation if the token is valid.
#[utoipa::path(get, path = "/v1/invitations/{token}", tag = "invitations",
    responses((status = 200, body = InvitationView), (status = 404)))]
pub async fn invitation(
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
) -> ApiResult<Json<InvitationView>> {
    let token = token(&parameters)?;
    let info = state
        .memberships()
        .invitation_info(token)
        .await
        .map_err(invitation_error)?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(InvitationView {
        organization_name: info.organization_name,
        email: info.email,
    }))
}

/// Accepts an invitation for the current identity.
#[utoipa::path(post, path = "/v1/invitations/{token}/accept", tag = "invitations",
    responses((status = 204), (status = 401), (status = 404), (status = 422)))]
pub async fn accept_invitation(
    identity: CurrentIdentity,
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(parameters): Path<BTreeMap<String, String>>,
) -> ApiResult<StatusCode> {
    let token = token(&parameters)?;
    let accepted = state
        .memberships()
        .accept(token, identity.0)
        .await
        .map_err(invitation_error)?;
    let audit = neoid_audit::AuditService::new(state.pool().clone());
    let request_id = headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    if let Err(error) = audit
        .record_allowed(
            Some(identity.0),
            Some(accepted.organization_id),
            "org.invitation.accepted",
            Some("invitation"),
            request_id,
        )
        .await
    {
        tracing::error!(%error, "cannot record invitation acceptance");
    }
    Ok(StatusCode::NO_CONTENT)
}

fn invitation_error(error: MembershipError) -> ApiError {
    match error {
        MembershipError::InvalidInvitation | MembershipError::InvitationNotFound => {
            ApiError::NotFound
        }
        MembershipError::EmailMismatch => {
            ApiError::Validation("this invitation belongs to another email".to_owned())
        }
        MembershipError::RateLimited => ApiError::TooMany(3600),
        MembershipError::AlreadyMember => ApiError::Conflict("already a member".to_owned()),
        MembershipError::InactiveMembership => {
            ApiError::Conflict("the membership needs an explicit readmission".to_owned())
        }
        other => ApiError::Internal(anyhow::Error::new(other)),
    }
}
