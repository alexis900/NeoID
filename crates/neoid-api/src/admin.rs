//! Platform administration endpoints.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use neoid_admin::{AdminError, AdminUser, UserStatus};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::request_id::REQUEST_ID_HEADER;
use crate::state::AppState;
use crate::tenant::{CurrentIdentity, CurrentSession};

/// New user payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateUserRequest {
    /// Email address.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Locale tag.
    pub locale: String,
    /// Initial password.
    pub password: String,
    /// Grant platform administrator.
    pub is_admin: bool,
}

/// Administrator flag payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AdminFlagRequest {
    /// Whether the identity is a platform administrator.
    pub is_admin: bool,
}

/// Created user.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CreatedUser {
    /// Identity id.
    pub id: Uuid,
}

/// Search query for the user list.
#[derive(Debug, Deserialize)]
pub struct UserQuery {
    /// Name or email fragment.
    #[serde(default)]
    pub search: String,
}

/// User list response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct UsersResponse {
    /// Matching users.
    pub users: Vec<AdminUser>,
}

/// Status update payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct StatusRequest {
    /// `active`, `suspended` or `deactivated`.
    pub status: String,
}

/// Profile update payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ProfileRequest {
    /// Display name.
    pub display_name: String,
    /// Locale tag.
    pub locale: String,
}

/// Membership move payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct MoveRequest {
    /// Current organization.
    pub from_organization_id: Uuid,
    /// Destination organization.
    pub to_organization_id: Uuid,
}

/// Organization option for move dialogs.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct OrganizationOption {
    /// Identifier.
    pub id: Uuid,
    /// Display name.
    pub name: String,
}

pub(crate) async fn require_admin(
    state: &AppState,
    identity: CurrentIdentity,
) -> Result<(), ApiError> {
    if state.is_admin(identity.0).await {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

pub(crate) async fn require_admin_step_up(
    state: &AppState,
    session: &CurrentSession,
) -> Result<(), ApiError> {
    require_admin(state, CurrentIdentity(session.identity_id)).await?;
    state
        .auth()
        .require_step_up(session)
        .await
        .map_err(crate::auth::auth_error)?;
    Ok(())
}

fn request_id(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
}

async fn protect_last_owner(state: &AppState, user_id: Uuid) -> ApiResult<()> {
    match state.authz().is_last_owner(user_id).await {
        Ok(true) => Err(ApiError::Conflict(
            "the organization must keep an active owner".to_owned(),
        )),
        Ok(false) => Ok(()),
        Err(error) => Err(crate::authz::authz_error(error)),
    }
}

fn parse_user_id(parameters: &BTreeMap<String, String>) -> Result<Uuid, ApiError> {
    parameters
        .get("user_id")
        .and_then(|value| Uuid::parse_str(value).ok())
        .ok_or(ApiError::NotFound)
}

fn admin_error(error: AdminError) -> ApiError {
    match error {
        AdminError::NotFound | AdminError::SourceMissing | AdminError::TargetMissing => {
            ApiError::NotFound
        }
        AdminError::InvalidStatus => ApiError::Validation("invalid status".to_owned()),
        AdminError::InvalidProfile => ApiError::Validation("invalid profile".to_owned()),
        AdminError::AlreadyMember => ApiError::Conflict("already a member".to_owned()),
        AdminError::EmailTaken => ApiError::Conflict("email is already registered".to_owned()),
        AdminError::WeakPassword => {
            ApiError::Validation("password does not satisfy the policy".to_owned())
        }
        AdminError::SelfModification => {
            ApiError::Conflict("cannot modify your own administrator account".to_owned())
        }
        other @ AdminError::Database(_) => ApiError::Internal(anyhow::Error::new(other)),
    }
}

/// Creates a user.
#[utoipa::path(post, path = "/v1/admin/users", tag = "admin", request_body = CreateUserRequest,
    responses((status = 201, body = CreatedUser), (status = 401), (status = 403), (status = 409), (status = 422)))]
pub async fn create_user(
    session: CurrentSession,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(request): Json<CreateUserRequest>,
) -> ApiResult<(StatusCode, Json<CreatedUser>)> {
    require_admin_step_up(&state, &session).await?;
    let email = neoid_identity::EmailAddress::parse(&request.email)
        .map_err(|_| ApiError::Validation("invalid email".to_owned()))?;
    let id = state
        .admin()
        .create_user(
            session.identity_id,
            &email,
            &request.display_name,
            &request.locale,
            &request.password,
            request.is_admin,
            request_id(&headers),
        )
        .await
        .map_err(admin_error)?;
    Ok((StatusCode::CREATED, Json(CreatedUser { id })))
}

/// Grants or revokes platform administrator.
#[utoipa::path(put, path = "/v1/admin/users/{user_id}/admin", tag = "admin", request_body = AdminFlagRequest,
    responses((status = 204), (status = 401), (status = 403), (status = 404), (status = 409)))]
pub async fn set_admin(
    session: CurrentSession,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(parameters): Path<BTreeMap<String, String>>,
    Json(request): Json<AdminFlagRequest>,
) -> ApiResult<StatusCode> {
    require_admin_step_up(&state, &session).await?;
    let user_id = parse_user_id(&parameters)?;
    state
        .admin()
        .set_admin(
            session.identity_id,
            user_id,
            request.is_admin,
            request_id(&headers),
        )
        .await
        .map_err(admin_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Disables a user's MFA and revokes every session of that user.
#[utoipa::path(delete, path = "/v1/admin/users/{user_id}/mfa", tag = "admin",
    responses((status = 204), (status = 401), (status = 403)))]
pub async fn reset_mfa(
    session: CurrentSession,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(parameters): Path<BTreeMap<String, String>>,
) -> ApiResult<StatusCode> {
    require_admin_step_up(&state, &session).await?;
    let user_id = parse_user_id(&parameters)?;
    state
        .auth()
        .reset_mfa(user_id)
        .await
        .map_err(crate::auth::auth_error)?;
    if let Err(error) = state
        .audit()
        .record_allowed_with_metadata(
            Some(session.identity_id),
            None,
            "admin.user.mfa.reset",
            Some("totp"),
            request_id(&headers),
            &serde_json::json!({ "user_id": user_id }),
        )
        .await
    {
        tracing::error!(%error, "cannot audit the MFA reset");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Lists users for administrators.
#[utoipa::path(get, path = "/v1/admin/users", tag = "admin", responses((status = 200, body = UsersResponse), (status = 401), (status = 403)))]
pub async fn list_users(
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Query(query): Query<UserQuery>,
) -> ApiResult<Json<UsersResponse>> {
    require_admin(&state, identity).await?;
    let users = state
        .admin()
        .list_users(&query.search)
        .await
        .map_err(admin_error)?;
    Ok(Json(UsersResponse { users }))
}

/// Lists every organization.
#[utoipa::path(get, path = "/v1/admin/organizations", tag = "admin", responses((status = 200, body = Vec<OrganizationOption>), (status = 401), (status = 403)))]
pub async fn list_organizations(
    identity: CurrentIdentity,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<OrganizationOption>>> {
    require_admin(&state, identity).await?;
    let organizations = state.admin().organizations().await.map_err(admin_error)?;
    Ok(Json(
        organizations
            .into_iter()
            .map(|(id, name)| OrganizationOption { id, name })
            .collect(),
    ))
}

/// Enables, suspends or deactivates a user.
#[utoipa::path(patch, path = "/v1/admin/users/{user_id}", tag = "admin", request_body = StatusRequest,
    responses((status = 204), (status = 401), (status = 403), (status = 404), (status = 422)))]
pub async fn set_status(
    session: CurrentSession,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(parameters): Path<BTreeMap<String, String>>,
    Json(request): Json<StatusRequest>,
) -> ApiResult<StatusCode> {
    require_admin_step_up(&state, &session).await?;
    let user_id = parse_user_id(&parameters)?;
    let status = UserStatus::parse(&request.status)
        .ok_or(AdminError::InvalidStatus)
        .map_err(admin_error)?;
    if status != UserStatus::Active {
        protect_last_owner(&state, user_id).await?;
    }
    state
        .admin()
        .set_status(session.identity_id, user_id, status, request_id(&headers))
        .await
        .map_err(admin_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Updates a user profile.
#[utoipa::path(put, path = "/v1/admin/users/{user_id}", tag = "admin", request_body = ProfileRequest,
    responses((status = 204), (status = 401), (status = 403), (status = 404), (status = 422)))]
pub async fn update_profile(
    session: CurrentSession,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(parameters): Path<BTreeMap<String, String>>,
    Json(request): Json<ProfileRequest>,
) -> ApiResult<StatusCode> {
    require_admin_step_up(&state, &session).await?;
    let user_id = parse_user_id(&parameters)?;
    state
        .admin()
        .update_profile(
            session.identity_id,
            user_id,
            &request.display_name,
            &request.locale,
            request_id(&headers),
        )
        .await
        .map_err(admin_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a user from the platform.
#[utoipa::path(delete, path = "/v1/admin/users/{user_id}", tag = "admin", responses((status = 204), (status = 401), (status = 403), (status = 404)))]
pub async fn remove_user(
    session: CurrentSession,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(parameters): Path<BTreeMap<String, String>>,
) -> ApiResult<StatusCode> {
    require_admin_step_up(&state, &session).await?;
    let user_id = parse_user_id(&parameters)?;
    protect_last_owner(&state, user_id).await?;
    state
        .admin()
        .remove(session.identity_id, user_id, request_id(&headers))
        .await
        .map_err(admin_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Moves a membership between organizations.
#[utoipa::path(post, path = "/v1/admin/users/{user_id}/move", tag = "admin", request_body = MoveRequest,
    responses((status = 204), (status = 401), (status = 403), (status = 404), (status = 409)))]
pub async fn move_user(
    session: CurrentSession,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Path(parameters): Path<BTreeMap<String, String>>,
    Json(request): Json<MoveRequest>,
) -> ApiResult<StatusCode> {
    require_admin_step_up(&state, &session).await?;
    let user_id = parse_user_id(&parameters)?;
    protect_last_owner(&state, user_id).await?;
    state
        .admin()
        .move_membership(
            session.identity_id,
            user_id,
            request.from_organization_id,
            request.to_organization_id,
            request_id(&headers),
        )
        .await
        .map_err(admin_error)?;
    Ok(StatusCode::NO_CONTENT)
}
