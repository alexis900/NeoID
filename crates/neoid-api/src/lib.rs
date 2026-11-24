//! HTTP API surface: routing, extractors, problem responses and `OpenAPI`.

pub mod auth;
pub mod error;
pub mod members;
pub mod metrics;
pub mod openapi;
pub mod problem;
pub mod request_id;
pub mod routes;
pub mod state;
pub mod tenant;

pub use error::{ApiError, ApiResult};
pub use problem::ProblemDetails;
pub use routes::router;
pub use state::AppState;
pub use tenant::CurrentIdentity;
