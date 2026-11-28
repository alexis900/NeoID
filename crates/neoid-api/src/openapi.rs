//! OpenAPI document generated from the handlers.
//!
//! `cargo run -p neoid-server -- openapi` prints the document; CI compares it
//! with the committed copy so the contract cannot drift silently.

use utoipa::OpenApi;

/// The NeoID HTTP contract.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "NeoID API",
        description = "Identity and access for the Neo ecosystem. Every error is RFC 9457 application/problem+json.",
        version = env!("CARGO_PKG_VERSION"),
        license(name = "Proprietary")
    ),
    paths(
        crate::routes::health,
        crate::routes::ready,
        crate::routes::metrics,
        crate::auth::login,
        crate::auth::logout,
        crate::auth::current,
        crate::auth::update_preferences,
        crate::auth::change_password,
        crate::auth::request_reset,
        crate::auth::confirm_reset,
        crate::auth::switch_organization,
        crate::auth::revoke_all,
        crate::auth::list_organizations,
        crate::auth::list_sessions,
        crate::auth::revoke_session,
        crate::mfa::status,
        crate::mfa::enroll,
        crate::mfa::confirm,
        crate::mfa::verify,
        crate::mfa::step_up,
        crate::mfa::disable,
        crate::members::list_members,
        crate::members::list_invitations,
        crate::members::invite_member,
        crate::members::revoke_invitation,
        crate::invitations::invitation,
        crate::invitations::accept_invitation,
        crate::settings::branding,
        crate::settings::read_settings,
        crate::settings::update_settings,
        crate::email_admin::read_email,
        crate::email_admin::update_email,
        crate::email_admin::test_email,
        crate::email_admin::disconnect_oauth,
        crate::email_verify::verify,
        crate::email_verify::resend,
        crate::admin::list_users,
        crate::admin::create_user,
        crate::admin::set_admin,
        crate::admin::list_organizations,
        crate::admin::set_status,
        crate::admin::update_profile,
        crate::admin::remove_user,
        crate::admin::move_user
    ),
    components(schemas(
        crate::problem::ProblemDetails,
        crate::auth::LoginRequest,
        crate::auth::SessionResponse,
        crate::auth::ResetRequest,
        crate::auth::ResetConfirm,
        crate::auth::SwitchRequest,
        crate::auth::PreferencesRequest,
        crate::auth::ChangePasswordRequest,
        crate::auth::OrganizationResponse,
        crate::auth::SessionSummary,
        crate::auth::LoginResponse,
        crate::mfa::MfaStatusResponse,
        crate::mfa::EnrollmentResponse,
        crate::mfa::ConfirmEnrollmentRequest,
        crate::mfa::RecoveryCodesResponse,
        crate::mfa::VerifyMfaRequest,
        crate::mfa::StepUpRequest,
        crate::mfa::DisableMfaRequest,
        crate::members::MemberResponse,
        crate::members::InvitationResponse,
        crate::members::InviteRequest,
        crate::invitations::InvitationView,
        crate::settings::BrandingResponse,
        crate::settings::BrandingUpdate,
        crate::email_admin::EmailSettingsResponse,
        crate::email_admin::EmailSettingsRequest,
        crate::email_verify::VerifyEmailRequest,
        crate::email_verify::ResendVerificationRequest,
        crate::admin::UsersResponse,
        crate::admin::CreateUserRequest,
        crate::admin::CreatedUser,
        crate::admin::AdminFlagRequest,
        crate::admin::StatusRequest,
        crate::admin::ProfileRequest,
        crate::admin::MoveRequest,
        crate::admin::OrganizationOption
    )),
    tags(
        (name = "operations", description = "Liveness, readiness and metrics")
    )
)]
pub struct ApiDoc;

/// Serializes the OpenAPI document as pretty JSON.
pub fn json() -> Result<String, serde_json::Error> {
    ApiDoc::openapi().to_pretty_json()
}

#[cfg(test)]
mod tests {
    use super::json;

    #[test]
    fn document_exposes_the_operational_endpoints() {
        let document = json().expect("serialize");
        assert!(document.contains("\"/healthz\""));
        assert!(document.contains("\"/readyz\""));
        assert!(document.contains("\"/metrics\""));
        assert!(document.contains("ProblemDetails"));
    }
}
