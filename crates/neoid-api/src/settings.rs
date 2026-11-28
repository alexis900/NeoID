//! Branding and instance settings.

use axum::Json;
use axum::extract::State;
use neoid_settings::{Branding, SettingsError};
use serde::{Deserialize, Serialize};

use crate::admin::require_admin_step_up;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::tenant::{CurrentIdentity, CurrentSession};

/// Public branding response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct BrandingResponse {
    /// Product name.
    pub product_name: String,
    /// Optional logo.
    pub logo_url: Option<String>,
}

/// Admin update payload.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct BrandingUpdate {
    /// Product name.
    pub product_name: String,
    /// Optional logo URL.
    pub logo_url: Option<String>,
}

/// Public branding for the login screen.
#[utoipa::path(get, path = "/v1/branding", tag = "settings", responses((status = 200, body = BrandingResponse)))]
pub async fn branding(State(state): State<AppState>) -> ApiResult<Json<BrandingResponse>> {
    let branding = state.settings().branding().await.map_err(settings_error)?;
    Ok(Json(BrandingResponse {
        product_name: branding.product_name,
        logo_url: branding.logo_url,
    }))
}

/// Reads settings as an administrator.
#[utoipa::path(get, path = "/v1/admin/settings", tag = "settings", responses((status = 200, body = BrandingResponse), (status = 401), (status = 403)))]
pub async fn read_settings(
    identity: CurrentIdentity,
    State(state): State<AppState>,
) -> ApiResult<Json<BrandingResponse>> {
    require_admin(&state, identity).await?;
    branding(State(state)).await
}

/// Updates settings as an administrator.
#[utoipa::path(put, path = "/v1/admin/settings", tag = "settings", request_body = BrandingUpdate,
    responses((status = 200, body = BrandingResponse), (status = 401), (status = 403), (status = 422)))]
pub async fn update_settings(
    session: CurrentSession,
    State(state): State<AppState>,
    Json(request): Json<BrandingUpdate>,
) -> ApiResult<Json<BrandingResponse>> {
    require_admin_step_up(&state, &session).await?;
    let branding = state
        .settings()
        .update_branding(
            Branding {
                product_name: request.product_name,
                logo_url: request.logo_url,
            },
            session.identity_id,
        )
        .await
        .map_err(settings_error)?;
    Ok(Json(BrandingResponse {
        product_name: branding.product_name,
        logo_url: branding.logo_url,
    }))
}

async fn require_admin(state: &AppState, identity: CurrentIdentity) -> Result<(), ApiError> {
    if state.is_admin(identity.0).await {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

fn settings_error(error: SettingsError) -> ApiError {
    match error {
        SettingsError::ProductName | SettingsError::Logo => ApiError::Validation(error.to_string()),
        other => ApiError::Internal(anyhow::Error::new(other)),
    }
}
