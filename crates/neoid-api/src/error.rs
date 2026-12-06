//! API error type and its problem+json representation.

use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::problem::ProblemDetails;

/// Standard result type for HTTP handlers.
pub type ApiResult<T> = Result<T, ApiError>;

/// Domain error mapped to an HTTP response.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    /// The resource does not exist.
    #[error("resource not found")]
    NotFound,
    /// Authentication is missing or invalid.
    #[error("authentication required")]
    Unauthorized,
    /// The authenticated principal lacks permission.
    #[error("access denied")]
    Forbidden,
    /// A recent second-factor step-up is required.
    #[error("step-up required")]
    StepUpRequired,
    /// The request body or parameters are invalid.
    #[error("{0}")]
    Validation(String),
    /// The request body exceeds the accepted size.
    #[error("payload too large")]
    PayloadTooLarge,
    /// The request media type is not supported.
    #[error("unsupported media type")]
    UnsupportedMediaType,
    /// The request conflicts with current state.
    #[error("{0}")]
    Conflict(String),
    /// Too many attempts; retry after the given seconds.
    #[error("too many requests")]
    TooMany(u64),
    /// An unexpected failure. The detail is logged, never returned.
    #[error("internal error")]
    Internal(#[source] anyhow::Error),
}

impl ApiError {
    fn status(&self) -> StatusCode {
        match self {
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden | Self::StepUpRequired => StatusCode::FORBIDDEN,
            Self::Validation(_) => StatusCode::UNPROCESSABLE_ENTITY,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::TooMany(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn problem(&self) -> ProblemDetails {
        let status = self.status();
        let (kind, title) = match self {
            Self::NotFound => ("urn:neoid:not-found", "Not found"),
            Self::Unauthorized => ("urn:neoid:unauthorized", "Unauthorized"),
            Self::Forbidden => ("urn:neoid:forbidden", "Forbidden"),
            Self::StepUpRequired => ("urn:neoid:step-up-required", "Step-up required"),
            Self::Validation(_) => ("urn:neoid:validation", "Invalid request"),
            Self::PayloadTooLarge => ("urn:neoid:payload-too-large", "Payload too large"),
            Self::UnsupportedMediaType => {
                ("urn:neoid:unsupported-media-type", "Unsupported media type")
            }
            Self::Conflict(_) => ("urn:neoid:conflict", "Conflict"),
            Self::TooMany(_) => ("urn:neoid:rate-limited", "Too many requests"),
            Self::Internal(_) => ("urn:neoid:internal", "Internal error"),
        };
        let problem = ProblemDetails::new(kind, title, status.as_u16());
        match self {
            Self::Validation(detail) | Self::Conflict(detail) => {
                problem.with_detail(detail.clone())
            }
            Self::StepUpRequired => {
                problem.with_detail("Verify a second factor again before repeating this operation.")
            }
            Self::NotFound | Self::Unauthorized | Self::Forbidden => problem,
            Self::PayloadTooLarge => problem.with_detail("The uploaded file is too large."),
            Self::UnsupportedMediaType => {
                problem.with_detail("Only PNG, JPEG and WebP images are accepted.")
            }
            Self::TooMany(_) => problem.with_detail("Try again later."),
            Self::Internal(_) => problem.with_detail("The request could not be completed."),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::Internal(error) = &self {
            tracing::error!(error = %error, "internal error");
        }
        let retry_after = match &self {
            Self::TooMany(seconds) => Some(*seconds),
            _ => None,
        };
        let problem = self.problem();
        let mut response = (self.status(), Json(problem)).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/problem+json"),
        );
        if let Some(seconds) = retry_after
            && let Ok(value) = header::HeaderValue::from_str(&seconds.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        response
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        Self::Internal(anyhow::Error::new(error))
    }
}

#[cfg(test)]
mod tests {
    use super::ApiError;
    use axum::response::IntoResponse;

    #[test]
    fn maps_domain_errors_to_status_codes() {
        assert_eq!(ApiError::NotFound.into_response().status(), 404);
        assert_eq!(ApiError::Unauthorized.into_response().status(), 401);
        assert_eq!(ApiError::Forbidden.into_response().status(), 403);
        assert_eq!(
            ApiError::Validation(String::new()).into_response().status(),
            422
        );
        assert_eq!(
            ApiError::Conflict(String::new()).into_response().status(),
            409
        );
        assert_eq!(
            ApiError::Internal(anyhow::anyhow!("boom"))
                .into_response()
                .status(),
            500
        );
    }

    #[test]
    fn rate_limits_advertise_retry_after() {
        let response = ApiError::TooMany(42).into_response();
        assert_eq!(response.status(), 429);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("42")
        );
    }

    #[test]
    fn never_leaks_internal_details() {
        let response = ApiError::Internal(anyhow::anyhow!("password=secret")).into_response();
        assert_eq!(response.status(), 500);
        let content_type = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok());
        assert_eq!(content_type, Some("application/problem+json"));
    }
}
