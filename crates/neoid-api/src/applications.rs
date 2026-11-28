//! Application and OAuth client administration.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use neoid_applications::{
    AccessPolicy, ApplicationError, ClientType, NewApplication, NewClient, OAuthClient,
};
use neoid_organizations::TenantScope;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::request_id::REQUEST_ID_HEADER;
use crate::state::AppState;
use crate::tenant::CurrentIdentity;

/// Application response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ApplicationResponse {
    /// Identifier.
    pub id: Uuid,
    /// Immutable slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Active or disabled.
    pub status: String,
    /// Access policy.
    pub access_policy: String,
    /// Declared permissions.
    pub permissions: Vec<String>,
}

/// New application request.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct NewApplicationRequest {
    /// Immutable slug.
    pub slug: String,
    /// Display name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// `open`, `members`, `groups` or `roles`.
    pub access_policy: String,
    /// Application permissions.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Allowed groups for `groups`.
    #[serde(default)]
    pub allowed_groups: Vec<Uuid>,
    /// Allowed roles for `roles`.
    #[serde(default)]
    pub allowed_roles: Vec<Uuid>,
}

/// Update application request.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateApplicationRequest {
    /// Display name.
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
    /// `open`, `members`, `groups` or `roles`.
    pub access_policy: String,
    /// Allowed groups for `groups`.
    #[serde(default)]
    pub allowed_groups: Vec<Uuid>,
    /// Allowed roles for `roles`.
    #[serde(default)]
    pub allowed_roles: Vec<Uuid>,
}

/// Client response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ClientResponse {
    /// Internal id.
    pub id: Uuid,
    /// Public client identifier.
    pub client_id: String,
    /// `public` or `confidential`.
    pub client_type: String,
    /// Exact redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Exact post-logout URIs.
    pub post_logout_uris: Vec<String>,
    /// Allowed scopes.
    pub allowed_scopes: Vec<String>,
    /// Whether PKCE is required.
    pub require_pkce: bool,
    /// Secret, only on creation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

/// New client request.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct NewClientRequest {
    /// Public client identifier.
    pub client_id: String,
    /// `public` or `confidential`.
    pub client_type: String,
    /// Exact redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Exact post-logout URIs.
    #[serde(default)]
    pub post_logout_uris: Vec<String>,
    /// Allowed scopes.
    pub allowed_scopes: Vec<String>,
    /// Whether PKCE is required.
    #[serde(default = "default_pkce")]
    pub require_pkce: bool,
}

const fn default_pkce() -> bool {
    true
}

/// Lists applications.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/applications", tag = "applications",
    responses((status = 200, body = Vec<ApplicationResponse>), (status = 401), (status = 404)))]
pub async fn list(
    scope: TenantScope,
    State(state): State<AppState>,
) -> ApiResult<Json<Vec<ApplicationResponse>>> {
    let applications = state
        .applications()
        .list(scope.organization_id())
        .await
        .map_err(application_error)?;
    let mut response = Vec::with_capacity(applications.len());
    for application in applications {
        let permissions = state
            .applications()
            .permissions(application.id)
            .await
            .map_err(application_error)?;
        response.push(application_response(&application, permissions));
    }
    Ok(Json(response))
}

/// Creates an application.
#[utoipa::path(post, path = "/v1/organizations/{organization_id}/applications", tag = "applications",
    request_body = NewApplicationRequest, responses((status = 201, body = ApplicationResponse), (status = 401), (status = 404), (status = 409), (status = 422)))]
pub async fn create(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<NewApplicationRequest>,
) -> ApiResult<(StatusCode, Json<ApplicationResponse>)> {
    let access_policy = AccessPolicy::parse(&request.access_policy)
        .ok_or_else(|| ApiError::Validation("invalid access policy".to_owned()))?;
    let application = state
        .applications()
        .create(
            scope.organization_id(),
            identity.0,
            NewApplication {
                slug: request.slug,
                name: request.name,
                description: request.description,
                access_policy,
                permissions: request.permissions,
                allowed_groups: request.allowed_groups,
                allowed_roles: request.allowed_roles,
            },
            request_id(&headers),
        )
        .await
        .map_err(application_error)?;
    let permissions = state
        .applications()
        .permissions(application.id)
        .await
        .map_err(application_error)?;
    Ok((
        StatusCode::CREATED,
        Json(application_response(&application, permissions)),
    ))
}

/// Returns one application.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/applications/{application_id}", tag = "applications",
    responses((status = 200, body = ApplicationResponse), (status = 401), (status = 404)))]
pub async fn get(
    scope: TenantScope,
    State(state): State<AppState>,
    Path((_organization_id, application_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<ApplicationResponse>> {
    let application = state
        .applications()
        .application(scope.organization_id(), application_id)
        .await
        .map_err(application_error)?;
    let permissions = state
        .applications()
        .permissions(application.id)
        .await
        .map_err(application_error)?;
    Ok(Json(application_response(&application, permissions)))
}

/// Updates an application.
#[utoipa::path(put, path = "/v1/organizations/{organization_id}/applications/{application_id}", tag = "applications",
    request_body = UpdateApplicationRequest, responses((status = 200, body = ApplicationResponse), (status = 401), (status = 404), (status = 422)))]
pub async fn update(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((_organization_id, application_id)): Path<(Uuid, Uuid)>,
    Json(request): Json<UpdateApplicationRequest>,
) -> ApiResult<Json<ApplicationResponse>> {
    let access_policy = AccessPolicy::parse(&request.access_policy)
        .ok_or_else(|| ApiError::Validation("invalid access policy".to_owned()))?;
    let application = state
        .applications()
        .update(
            scope.organization_id(),
            identity.0,
            application_id,
            &request.name,
            &request.description,
            access_policy,
            &request.allowed_groups,
            &request.allowed_roles,
            request_id(&headers),
        )
        .await
        .map_err(application_error)?;
    let permissions = state
        .applications()
        .permissions(application.id)
        .await
        .map_err(application_error)?;
    Ok(Json(application_response(&application, permissions)))
}

/// Lists clients of an application.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/applications/{application_id}/clients", tag = "applications",
    responses((status = 200, body = Vec<ClientResponse>), (status = 401), (status = 404)))]
pub async fn list_clients(
    scope: TenantScope,
    State(state): State<AppState>,
    Path((_organization_id, application_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Vec<ClientResponse>>> {
    state
        .applications()
        .application(scope.organization_id(), application_id)
        .await
        .map_err(application_error)?;
    let clients = state
        .applications()
        .list_clients(application_id)
        .await
        .map_err(application_error)?;
    Ok(Json(
        clients
            .into_iter()
            .map(|client| client_response(&client, None))
            .collect(),
    ))
}

/// Creates a client for an application.
#[utoipa::path(post, path = "/v1/organizations/{organization_id}/applications/{application_id}/clients", tag = "applications",
    request_body = NewClientRequest, responses((status = 201, body = ClientResponse), (status = 401), (status = 404), (status = 409), (status = 422)))]
pub async fn create_client(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((_organization_id, application_id)): Path<(Uuid, Uuid)>,
    Json(request): Json<NewClientRequest>,
) -> ApiResult<(StatusCode, Json<ClientResponse>)> {
    let client_type = ClientType::parse(&request.client_type)
        .ok_or_else(|| ApiError::Validation("invalid client type".to_owned()))?;
    let created = state
        .applications()
        .create_client(
            scope.organization_id(),
            identity.0,
            NewClient {
                application_id,
                client_id: request.client_id,
                client_type,
                redirect_uris: request.redirect_uris,
                post_logout_uris: request.post_logout_uris,
                allowed_scopes: request.allowed_scopes,
                require_pkce: request.require_pkce,
            },
            request_id(&headers),
        )
        .await
        .map_err(application_error)?;
    Ok((
        StatusCode::CREATED,
        Json(client_response(&created.client, created.secret)),
    ))
}

fn application_response(
    application: &neoid_applications::Application,
    permissions: Vec<String>,
) -> ApplicationResponse {
    ApplicationResponse {
        id: application.id,
        slug: application.slug.clone(),
        name: application.name.clone(),
        description: application.description.clone(),
        status: application.status.clone(),
        access_policy: application.access_policy.as_str().to_owned(),
        permissions,
    }
}

fn client_response(client: &OAuthClient, secret: Option<String>) -> ClientResponse {
    ClientResponse {
        id: client.id,
        client_id: client.client_id.clone(),
        client_type: client.client_type.as_str().to_owned(),
        redirect_uris: client.redirect_uris.clone(),
        post_logout_uris: client.post_logout_uris.clone(),
        allowed_scopes: client.allowed_scopes.clone(),
        require_pkce: client.require_pkce,
        secret,
    }
}

fn request_id(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
}

fn application_error(error: ApplicationError) -> ApiError {
    match error {
        ApplicationError::NotFound => ApiError::NotFound,
        ApplicationError::Validation(message) => ApiError::Validation(message.to_owned()),
        ApplicationError::Conflict => ApiError::Conflict("already exists".to_owned()),
        ApplicationError::Random => ApiError::Internal(anyhow::anyhow!("randomness failed")),
        ApplicationError::Database(error) => ApiError::Internal(anyhow::Error::new(error)),
    }
}
