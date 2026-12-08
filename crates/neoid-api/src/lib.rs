//! HTTP API surface: routing, extractors, problem responses and `OpenAPI`.

pub mod admin;
pub mod applications;
pub mod audit;
pub mod auth;
pub mod authz;
pub mod avatar;
pub mod email_admin;
pub mod email_gateway;
pub mod email_verify;
pub mod error;
pub mod invitations;
pub mod members;
pub mod metrics;
pub mod mfa;
pub mod oidc;
pub mod openapi;
pub mod problem;
pub mod request_id;
pub mod routes;
pub mod settings;
pub mod state;
pub mod tenant;
pub mod webauthn;

pub use error::{ApiError, ApiResult};
pub use problem::ProblemDetails;
pub use routes::router;
pub use state::AppState;
pub use tenant::CurrentIdentity;
