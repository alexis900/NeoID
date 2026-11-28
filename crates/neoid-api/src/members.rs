//! Organization members and invitations.

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use neoid_identity::EmailAddress;
use neoid_organizations::{MembershipError, TenantScope};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::tenant::CurrentIdentity;

/// Member row returned by the API.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct MemberResponse {
    /// Membership identifier.
    pub membership_id: Uuid,
    /// Identity identifier.
    pub identity_id: Uuid,
    /// Display name.
    pub display_name: String,
    /// Primary email.
    pub email: String,
    /// Membership status.
    pub status: &'static str,
}

/// Invitation row returned by the API.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct InvitationResponse {
    /// Invitation identifier.
    pub id: Uuid,
    /// Invited email.
    pub email: String,
}

/// Payload to invite a member.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct InviteRequest {
    /// Email address to invite.
    pub email: String,
}

/// Lists the members of the scoped organization.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/members", tag = "organizations",
    responses((status = 200, body = Vec<MemberResponse>), (status = 401), (status = 404)))]
pub async fn list_members(
    scope: TenantScope,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<MemberResponse>>> {
    let members = state
        .memberships()
        .list_members(&scope)
        .await
        .map_err(membership_error)?;
    Ok(Json(
        members
            .into_iter()
            .map(|member| MemberResponse {
                membership_id: member.id,
                identity_id: member.identity_id,
                display_name: member.display_name,
                email: member.email,
                status: member.status.as_str(),
            })
            .collect(),
    ))
}

/// Lists live invitations of the scoped organization.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/invitations", tag = "organizations",
    responses((status = 200, body = Vec<InvitationResponse>), (status = 401), (status = 404)))]
pub async fn list_invitations(
    scope: TenantScope,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<InvitationResponse>>> {
    let invitations = state
        .memberships()
        .list_pending_invitations(&scope)
        .await
        .map_err(membership_error)?;
    Ok(Json(
        invitations
            .into_iter()
            .map(|invitation| InvitationResponse {
                id: invitation.id,
                email: invitation.email,
            })
            .collect(),
    ))
}

/// Invites an email to the scoped organization.
#[utoipa::path(post, path = "/v1/organizations/{organization_id}/invitations", tag = "organizations",
    request_body = InviteRequest, responses((status = 204), (status = 401), (status = 404), (status = 409), (status = 422)))]
pub async fn invite_member(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Json(request): Json<InviteRequest>,
) -> ApiResult<StatusCode> {
    let email = EmailAddress::parse(&request.email)
        .map_err(|_| ApiError::Validation("invalid email address".to_owned()))?;
    state
        .memberships()
        .invite(scope.organization_id(), &email, Some(identity.0))
        .await
        .map_err(membership_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Revokes a live invitation of the scoped organization.
#[utoipa::path(delete, path = "/v1/organizations/{organization_id}/invitations/{invitation_id}", tag = "organizations",
    responses((status = 204), (status = 401), (status = 404)))]
pub async fn revoke_invitation(
    scope: TenantScope,
    State(state): State<AppState>,
    axum::extract::Path(parameters): axum::extract::Path<
        std::collections::BTreeMap<String, String>,
    >,
) -> ApiResult<StatusCode> {
    let invitation_id = parameters
        .get("invitation_id")
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(ApiError::NotFound)?;
    state
        .memberships()
        .revoke(scope.organization_id(), invitation_id)
        .await
        .map_err(membership_error)?;
    Ok(StatusCode::NO_CONTENT)
}

fn membership_error(error: MembershipError) -> ApiError {
    match error {
        MembershipError::OrganizationNotFound
        | MembershipError::NotAMember
        | MembershipError::InvitationNotFound => ApiError::NotFound,
        MembershipError::AlreadyInvited | MembershipError::AlreadyMember => {
            ApiError::Conflict("already exists".to_owned())
        }
        MembershipError::InvalidInvitation | MembershipError::EmailMismatch => {
            ApiError::Validation("invalid invitation".to_owned())
        }
        other => ApiError::Internal(anyhow::Error::new(other)),
    }
}
