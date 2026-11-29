//! Roles, groups and the authorization middleware.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use neoid_authz::{AuthzError, Group, Role};
use neoid_organizations::TenantScope;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::session_token;
use crate::error::{ApiError, ApiResult};
use crate::request_id::REQUEST_ID_HEADER;
use crate::state::AppState;
use crate::tenant::CurrentIdentity;

/// Role returned by the API.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RoleResponse {
    /// Identifier.
    pub id: Uuid,
    /// Stable key.
    pub key: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Whether it is a built-in role.
    pub is_system: bool,
    /// Granted permissions.
    pub permissions: Vec<String>,
}

impl From<Role> for RoleResponse {
    fn from(role: Role) -> Self {
        Self {
            id: role.id,
            key: role.key,
            name: role.name,
            description: role.description,
            is_system: role.is_system,
            permissions: role.permissions,
        }
    }
}

/// Group returned by the API.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupResponse {
    /// Identifier.
    pub id: Uuid,
    /// Public slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Number of members.
    pub member_count: i64,
}

impl From<Group> for GroupResponse {
    fn from(group: Group) -> Self {
        Self {
            id: group.id,
            slug: group.slug,
            name: group.name,
            description: group.description,
            member_count: group.member_count,
        }
    }
}

/// Group member returned by the API.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupMemberResponse {
    /// Membership identifier.
    pub membership_id: Uuid,
    /// Identity identifier.
    pub identity_id: Uuid,
    /// Display name.
    pub display_name: String,
    /// Primary email.
    pub email: String,
}

/// Role creation payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateRoleRequest {
    /// Stable key.
    pub key: String,
    /// Display name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Permission keys.
    pub permissions: Vec<String>,
}

/// Role update payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateRoleRequest {
    /// Display name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// Permission keys.
    pub permissions: Vec<String>,
}

/// Group creation payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateGroupRequest {
    /// Public slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
}

/// Group update payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateGroupRequest {
    /// Display name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
}

/// Converts authorization failures into problem responses.
pub(crate) fn authz_error(error: AuthzError) -> ApiError {
    match error {
        AuthzError::NotFound => ApiError::NotFound,
        AuthzError::Forbidden | AuthzError::Amplification => ApiError::Forbidden,
        AuthzError::LastOwner => {
            ApiError::Conflict("the organization must keep an active owner".to_owned())
        }
        AuthzError::Validation(reason) => ApiError::Validation(reason.to_owned()),
        AuthzError::Conflict(reason) => ApiError::Conflict(reason.to_owned()),
        other @ AuthzError::Database(_) => ApiError::Internal(anyhow::Error::new(other)),
    }
}

fn parameter<'a>(parameters: &'a BTreeMap<String, String>, key: &str) -> ApiResult<&'a str> {
    parameters
        .get(key)
        .map(String::as_str)
        .ok_or(ApiError::NotFound)
}

fn uuid_parameter(parameters: &BTreeMap<String, String>, key: &str) -> ApiResult<Uuid> {
    Uuid::parse_str(parameter(parameters, key)?).map_err(|_| ApiError::NotFound)
}

fn request_id(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
}

/// Middleware that requires a permission inside the organization of the path.
pub(crate) async fn authorize(
    State((state, permission)): State<(AppState, &'static str)>,
    request: Request,
    next: Next,
) -> Response {
    let organization_id = request
        .uri()
        .path()
        .split('/')
        .nth(3)
        .and_then(|value| Uuid::parse_str(value).ok());
    let Some(organization_id) = organization_id else {
        return ApiError::NotFound.into_response();
    };
    let Some(token) = session_token(request.headers(), state.cookie_secure()) else {
        return ApiError::Unauthorized.into_response();
    };
    let Ok(mut session) = state.auth().session(&token).await else {
        return ApiError::Unauthorized.into_response();
    };
    if let Err(error) = crate::tenant::enforce_admin_mfa(&state, &mut session).await {
        return error.into_response();
    }
    if let Err(error) = crate::tenant::ensure_enrollment(request.uri().path(), &session) {
        return error.into_response();
    }
    let request_id = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok());
    match state
        .authz()
        .require(session.identity_id, organization_id, permission, request_id)
        .await
    {
        Ok(()) => {
            // Membership and permission are checked first so the MFA gate does
            // not become an oracle for tenant existence or policy.
            if let Err(error) =
                crate::tenant::enforce_tenant_mfa(&state, &session, organization_id).await
            {
                return error.into_response();
            }
            let mutating = matches!(
                request.method(),
                &Method::POST | &Method::PUT | &Method::PATCH | &Method::DELETE
            );
            if mutating && let Err(error) = state.auth().require_step_up(&session).await {
                return crate::auth::auth_error(error).into_response();
            }
            next.run(request).await
        }
        Err(error) => authz_error(error).into_response(),
    }
}

/// Lists the roles of the organization.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/roles", tag = "authorization",
    responses((status = 200, body = Vec<RoleResponse>), (status = 401), (status = 403), (status = 404)))]
pub async fn list_roles(
    scope: TenantScope,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<RoleResponse>>> {
    let roles = state
        .authz()
        .list_roles(scope.organization_id())
        .await
        .map_err(authz_error)?;
    Ok(Json(roles.into_iter().map(RoleResponse::from).collect()))
}

/// Returns one role.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/roles/{role_id}", tag = "authorization",
    responses((status = 200, body = RoleResponse), (status = 401), (status = 403), (status = 404)))]
pub async fn get_role(
    scope: TenantScope,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
) -> ApiResult<Json<RoleResponse>> {
    let role_id = uuid_parameter(&parameters, "role_id")?;
    let role = state
        .authz()
        .role(scope.organization_id(), role_id)
        .await
        .map_err(authz_error)?;
    Ok(Json(role.into()))
}

/// Creates a custom role.
#[utoipa::path(post, path = "/v1/organizations/{organization_id}/roles", tag = "authorization",
    request_body = CreateRoleRequest,
    responses((status = 201, body = RoleResponse), (status = 401), (status = 403), (status = 409), (status = 422)))]
pub async fn create_role(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(request): Json<CreateRoleRequest>,
) -> ApiResult<(StatusCode, Json<RoleResponse>)> {
    let role = state
        .authz()
        .create_role(
            scope.organization_id(),
            identity.0,
            &request.key,
            &request.name,
            &request.description,
            &request.permissions,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok((StatusCode::CREATED, Json(role.into())))
}

/// Updates a custom role.
#[utoipa::path(put, path = "/v1/organizations/{organization_id}/roles/{role_id}", tag = "authorization",
    request_body = UpdateRoleRequest,
    responses((status = 200, body = RoleResponse), (status = 401), (status = 403), (status = 404), (status = 422)))]
pub async fn update_role(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<UpdateRoleRequest>,
) -> ApiResult<Json<RoleResponse>> {
    let role_id = uuid_parameter(&parameters, "role_id")?;
    let role = state
        .authz()
        .update_role(
            scope.organization_id(),
            identity.0,
            role_id,
            &request.name,
            &request.description,
            &request.permissions,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(Json(role.into()))
}

/// Deletes a custom role.
#[utoipa::path(delete, path = "/v1/organizations/{organization_id}/roles/{role_id}", tag = "authorization",
    responses((status = 204), (status = 401), (status = 403), (status = 404)))]
pub async fn delete_role(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> ApiResult<StatusCode> {
    let role_id = uuid_parameter(&parameters, "role_id")?;
    state
        .authz()
        .delete_role(
            scope.organization_id(),
            identity.0,
            role_id,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lists the roles directly assigned to a membership.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/members/{membership_id}/roles", tag = "authorization",
    responses((status = 200, body = Vec<RoleResponse>), (status = 401), (status = 403), (status = 404)))]
pub async fn membership_roles(
    scope: TenantScope,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
) -> ApiResult<Json<Vec<RoleResponse>>> {
    let membership_id = uuid_parameter(&parameters, "membership_id")?;
    let roles = state
        .authz()
        .membership_roles(scope.organization_id(), membership_id)
        .await
        .map_err(authz_error)?;
    Ok(Json(roles.into_iter().map(RoleResponse::from).collect()))
}

/// Assigns a role to a membership.
#[utoipa::path(put, path = "/v1/organizations/{organization_id}/members/{membership_id}/roles/{role_id}", tag = "authorization",
    responses((status = 204), (status = 401), (status = 403), (status = 404)))]
pub async fn assign_role(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> ApiResult<StatusCode> {
    let membership_id = uuid_parameter(&parameters, "membership_id")?;
    let role_id = uuid_parameter(&parameters, "role_id")?;
    state
        .authz()
        .assign_role(
            scope.organization_id(),
            identity.0,
            membership_id,
            role_id,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a role from a membership.
#[utoipa::path(delete, path = "/v1/organizations/{organization_id}/members/{membership_id}/roles/{role_id}", tag = "authorization",
    responses((status = 204), (status = 401), (status = 403), (status = 404), (status = 409)))]
pub async fn unassign_role(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> ApiResult<StatusCode> {
    let membership_id = uuid_parameter(&parameters, "membership_id")?;
    let role_id = uuid_parameter(&parameters, "role_id")?;
    state
        .authz()
        .unassign_role(
            scope.organization_id(),
            identity.0,
            membership_id,
            role_id,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lists the groups of the organization.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/groups", tag = "authorization",
    responses((status = 200, body = Vec<GroupResponse>), (status = 401), (status = 403), (status = 404)))]
pub async fn list_groups(
    scope: TenantScope,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<GroupResponse>>> {
    let groups = state
        .authz()
        .list_groups(scope.organization_id())
        .await
        .map_err(authz_error)?;
    Ok(Json(groups.into_iter().map(GroupResponse::from).collect()))
}

/// Returns one group.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/groups/{group_id}", tag = "authorization",
    responses((status = 200, body = GroupResponse), (status = 401), (status = 403), (status = 404)))]
pub async fn get_group(
    scope: TenantScope,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
) -> ApiResult<Json<GroupResponse>> {
    let group_id = uuid_parameter(&parameters, "group_id")?;
    let group = state
        .authz()
        .group(scope.organization_id(), group_id)
        .await
        .map_err(authz_error)?;
    Ok(Json(group.into()))
}

/// Creates a group.
#[utoipa::path(post, path = "/v1/organizations/{organization_id}/groups", tag = "authorization",
    request_body = CreateGroupRequest,
    responses((status = 201, body = GroupResponse), (status = 401), (status = 403), (status = 409), (status = 422)))]
pub async fn create_group(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(request): Json<CreateGroupRequest>,
) -> ApiResult<(StatusCode, Json<GroupResponse>)> {
    let group = state
        .authz()
        .create_group(
            scope.organization_id(),
            identity.0,
            &request.slug,
            &request.name,
            &request.description,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok((StatusCode::CREATED, Json(group.into())))
}

/// Updates a group.
#[utoipa::path(put, path = "/v1/organizations/{organization_id}/groups/{group_id}", tag = "authorization",
    request_body = UpdateGroupRequest,
    responses((status = 200, body = GroupResponse), (status = 401), (status = 403), (status = 404), (status = 422)))]
pub async fn update_group(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
    Json(request): Json<UpdateGroupRequest>,
) -> ApiResult<Json<GroupResponse>> {
    let group_id = uuid_parameter(&parameters, "group_id")?;
    let group = state
        .authz()
        .update_group(
            scope.organization_id(),
            identity.0,
            group_id,
            &request.name,
            &request.description,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(Json(group.into()))
}

/// Deletes a group.
#[utoipa::path(delete, path = "/v1/organizations/{organization_id}/groups/{group_id}", tag = "authorization",
    responses((status = 204), (status = 401), (status = 403), (status = 404)))]
pub async fn delete_group(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> ApiResult<StatusCode> {
    let group_id = uuid_parameter(&parameters, "group_id")?;
    state
        .authz()
        .delete_group(
            scope.organization_id(),
            identity.0,
            group_id,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lists the members of a group.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/groups/{group_id}/members", tag = "authorization",
    responses((status = 200, body = Vec<GroupMemberResponse>), (status = 401), (status = 403), (status = 404)))]
pub async fn group_members(
    scope: TenantScope,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
) -> ApiResult<Json<Vec<GroupMemberResponse>>> {
    let group_id = uuid_parameter(&parameters, "group_id")?;
    let members = state
        .authz()
        .group_members(scope.organization_id(), group_id)
        .await
        .map_err(authz_error)?;
    Ok(Json(
        members
            .into_iter()
            .map(|member| GroupMemberResponse {
                membership_id: member.membership_id,
                identity_id: member.identity_id,
                display_name: member.display_name,
                email: member.email,
            })
            .collect(),
    ))
}

/// Adds a membership to a group.
#[utoipa::path(put, path = "/v1/organizations/{organization_id}/groups/{group_id}/members/{membership_id}", tag = "authorization",
    responses((status = 204), (status = 401), (status = 403), (status = 404)))]
pub async fn add_group_member(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> ApiResult<StatusCode> {
    let group_id = uuid_parameter(&parameters, "group_id")?;
    let membership_id = uuid_parameter(&parameters, "membership_id")?;
    state
        .authz()
        .add_group_member(
            scope.organization_id(),
            identity.0,
            group_id,
            membership_id,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a membership from a group.
#[utoipa::path(delete, path = "/v1/organizations/{organization_id}/groups/{group_id}/members/{membership_id}", tag = "authorization",
    responses((status = 204), (status = 401), (status = 403), (status = 404)))]
pub async fn remove_group_member(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> ApiResult<StatusCode> {
    let group_id = uuid_parameter(&parameters, "group_id")?;
    let membership_id = uuid_parameter(&parameters, "membership_id")?;
    state
        .authz()
        .remove_group_member(
            scope.organization_id(),
            identity.0,
            group_id,
            membership_id,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lists the roles granted through a group.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/groups/{group_id}/roles", tag = "authorization",
    responses((status = 200, body = Vec<RoleResponse>), (status = 401), (status = 403), (status = 404)))]
pub async fn group_roles(
    scope: TenantScope,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
) -> ApiResult<Json<Vec<RoleResponse>>> {
    let group_id = uuid_parameter(&parameters, "group_id")?;
    let roles = state
        .authz()
        .group_roles(scope.organization_id(), group_id)
        .await
        .map_err(authz_error)?;
    Ok(Json(roles.into_iter().map(RoleResponse::from).collect()))
}

/// Assigns a role to a group.
#[utoipa::path(put, path = "/v1/organizations/{organization_id}/groups/{group_id}/roles/{role_id}", tag = "authorization",
    responses((status = 204), (status = 401), (status = 403), (status = 404)))]
pub async fn assign_group_role(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> ApiResult<StatusCode> {
    let group_id = uuid_parameter(&parameters, "group_id")?;
    let role_id = uuid_parameter(&parameters, "role_id")?;
    state
        .authz()
        .assign_group_role(
            scope.organization_id(),
            identity.0,
            group_id,
            role_id,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a role from a group.
#[utoipa::path(delete, path = "/v1/organizations/{organization_id}/groups/{group_id}/roles/{role_id}", tag = "authorization",
    responses((status = 204), (status = 401), (status = 403), (status = 404)))]
pub async fn unassign_group_role(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Path(parameters): Path<BTreeMap<String, String>>,
    headers: axum::http::HeaderMap,
) -> ApiResult<StatusCode> {
    let group_id = uuid_parameter(&parameters, "group_id")?;
    let role_id = uuid_parameter(&parameters, "role_id")?;
    state
        .authz()
        .unassign_group_role(
            scope.organization_id(),
            identity.0,
            group_id,
            role_id,
            request_id(&headers),
        )
        .await
        .map_err(authz_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Returns the caller's effective permissions in the organization.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/me/permissions", tag = "authorization",
    responses((status = 200, body = Vec<String>), (status = 401), (status = 404)))]
pub async fn my_permissions(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<String>>> {
    let permissions = state
        .authz()
        .effective_permissions(identity.0, scope.organization_id())
        .await
        .map_err(authz_error)?;
    Ok(Json(permissions.into_iter().collect()))
}

/// Returns the permission catalog.
#[utoipa::path(get, path = "/v1/permissions", tag = "authorization",
    responses((status = 200, body = Vec<PermissionResponse>), (status = 401)))]
pub async fn permissions(_identity: CurrentIdentity) -> Json<Vec<PermissionResponse>> {
    Json(
        neoid_authz::PERMISSIONS
            .iter()
            .map(|permission| PermissionResponse {
                key: permission.key,
                description: permission.description,
                category: permission.category,
            })
            .collect(),
    )
}

/// Catalog entry returned by the API.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PermissionResponse {
    /// Stable key.
    pub key: &'static str,
    /// Description.
    pub description: &'static str,
    /// Category.
    pub category: &'static str,
}
