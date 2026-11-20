//! HTTP routes and middleware wiring.

use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::request_id::{PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::error::ApiError;
use crate::request_id::{MakeRequestIdV7, REQUEST_ID_HEADER};
use crate::state::AppState;

const READINESS_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Builds the application router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/readyz", get(ready))
        .route("/metrics", get(metrics))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(state.clone(), track_metrics))
        .layer(PropagateRequestIdLayer::new(REQUEST_ID_HEADER))
        .layer(SetRequestIdLayer::new(REQUEST_ID_HEADER, MakeRequestIdV7))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(CatchPanicLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health() -> (StatusCode, &'static str) {
    (StatusCode::OK, "ok")
}

async fn ready(State(state): State<AppState>) -> Response {
    let probe = async {
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(state.pool())
            .await?;
        let failed = sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM _sqlx_migrations WHERE success = false",
        )
        .fetch_one(state.pool())
        .await?;
        if failed > 0 {
            return Err(sqlx::Error::Protocol(
                "there are failed migrations".to_owned(),
            ));
        }
        Ok::<(), sqlx::Error>(())
    };

    match tokio::time::timeout(READINESS_TIMEOUT, probe).await {
        Ok(Ok(())) => (StatusCode::OK, "ready").into_response(),
        Ok(Err(error)) => {
            state.metrics().record_readiness_failure();
            tracing::warn!(error = %error, "readiness probe failed");
            ApiError::Internal(anyhow::Error::new(error)).into_response()
        }
        Err(_) => {
            state.metrics().record_readiness_failure();
            tracing::warn!("readiness probe timed out");
            ApiError::Internal(anyhow::anyhow!("database probe timed out")).into_response()
        }
    }
}

async fn metrics(State(state): State<AppState>) -> Response {
    if !state.metrics_enabled() {
        return ApiError::NotFound.into_response();
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics().render(),
    )
        .into_response()
}

async fn not_found() -> ApiError {
    ApiError::NotFound
}

async fn track_metrics(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    state.metrics().record_request(response.status());
    response
}
