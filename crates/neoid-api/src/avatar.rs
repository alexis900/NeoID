//! Profile image upload, removal and public retrieval.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use neoid_identity::avatar::{AvatarError, AvatarStore};

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::tenant::CurrentIdentity;

/// Result of a successful avatar upload.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AvatarResponse {
    /// Public URL that serves the image.
    pub url: String,
    /// Media type of the stored image.
    pub content_type: String,
}

/// Uploads the profile image of the current identity.
///
/// The request body is the raw image, limited to PNG, JPEG and WebP up to the
/// configured size. The previous image and its URL stop working.
#[utoipa::path(put, path = "/v1/auth/avatar", tag = "auth",
    description = "Raw image body. Content-Type must be image/png, image/jpeg or image/webp.",
    responses((status = 200, body = AvatarResponse), (status = 401), (status = 413), (status = 415)))]
pub async fn upload(
    identity: CurrentIdentity,
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<AvatarResponse>> {
    let store = avatar_store(&state)?;
    let declared = media_type(&headers).ok_or(ApiError::UnsupportedMediaType)?;
    let kind = store.validate(declared, &body).map_err(avatar_error)?;
    let token = AvatarStore::new_token().map_err(avatar_error)?;
    store.save(&token, &body).await.map_err(avatar_error)?;
    let previous = match state
        .identities()
        .set_avatar(identity.0, &token, kind.content_type(), body.len())
        .await
    {
        Ok(previous) => previous,
        Err(error) => {
            let _ = store.delete(&token).await;
            return Err(identity_error(error));
        }
    };
    if let Some(previous) = previous
        && let Err(error) = store.delete(&previous).await
    {
        tracing::warn!(%error, "cannot delete the previous avatar file");
    }
    if let Err(error) = state
        .audit()
        .record_allowed(
            Some(identity.0),
            None,
            "identity.avatar.updated",
            Some("identity"),
            None,
        )
        .await
    {
        tracing::warn!(%error, "cannot audit avatar update");
    }
    Ok(Json(AvatarResponse {
        url: state.avatar_url(&token),
        content_type: kind.content_type().to_owned(),
    }))
}

/// Removes the profile image of the current identity.
#[utoipa::path(delete, path = "/v1/auth/avatar", tag = "auth",
    responses((status = 204), (status = 401)))]
pub async fn remove(
    identity: CurrentIdentity,
    State(state): State<AppState>,
) -> ApiResult<StatusCode> {
    let previous = state
        .identities()
        .clear_avatar(identity.0)
        .await
        .map_err(identity_error)?;
    if let Some(token) = previous
        && let Some(store) = state.avatar_store()
        && let Err(error) = store.delete(&token).await
    {
        tracing::warn!(%error, "cannot delete the avatar file");
    }
    if let Err(error) = state
        .audit()
        .record_allowed(
            Some(identity.0),
            None,
            "identity.avatar.removed",
            Some("identity"),
            None,
        )
        .await
    {
        tracing::warn!(%error, "cannot audit avatar removal");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Serves an avatar by its unguessable token.
///
/// The response is cacheable and may be embedded from other origins, so any
/// application that receives the URL in the `picture` claim can show it.
#[utoipa::path(get, path = "/avatars/{token}", tag = "auth",
    params(("token" = String, Path, description = "Current avatar token")),
    responses((status = 200, description = "Image bytes", content_type = "image/png"), (status = 404)))]
pub async fn image(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    let store = avatar_store(&state)?;
    if !neoid_identity::avatar::is_valid_token(&token)
        || !state
            .identities()
            .avatar_token_exists(&token)
            .await
            .map_err(identity_error)?
    {
        return Err(ApiError::NotFound);
    }
    let bytes = store.load(&token).await.map_err(|error| match error {
        AvatarError::NotFound | AvatarError::InvalidToken => ApiError::NotFound,
        other => avatar_error(other),
    })?;
    let content_type =
        AvatarStore::detect(&bytes).map_or("application/octet-stream", |kind| kind.content_type());
    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    headers.insert(
        header::ETAG,
        HeaderValue::from_str(&format!("\"{token}\"")).map_err(|_| ApiError::NotFound)?,
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("inline"),
    );
    Ok(response)
}

fn media_type(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::CONTENT_TYPE)?
        .to_str()
        .ok()
        .map(|value| value.split(';').next().unwrap_or(value).trim())
        .filter(|value| !value.is_empty())
}

fn avatar_store(state: &AppState) -> Result<&AvatarStore, ApiError> {
    state
        .avatar_store()
        .ok_or_else(|| ApiError::Internal(anyhow::anyhow!("avatar storage is not configured")))
}

fn avatar_error(error: AvatarError) -> ApiError {
    match error {
        AvatarError::TooLarge => ApiError::PayloadTooLarge,
        AvatarError::UnsupportedType | AvatarError::InvalidToken => ApiError::UnsupportedMediaType,
        AvatarError::NotFound => ApiError::NotFound,
        AvatarError::Io(error) => {
            ApiError::Internal(anyhow::Error::new(error).context("avatar storage failed"))
        }
    }
}

fn identity_error(error: neoid_identity::IdentityError) -> ApiError {
    match error {
        neoid_identity::IdentityError::Profile(reason) => ApiError::Validation(reason.to_owned()),
        other => ApiError::Internal(anyhow::Error::new(other)),
    }
}
