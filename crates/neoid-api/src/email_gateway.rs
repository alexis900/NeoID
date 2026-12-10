//! Internal email gateway.
//!
//! Other Neo services send transactional email through NeoID so SMTP and
//! OAuth2 credentials live in one place. Requests authenticate with a shared
//! service token and can only use server-side templates; the endpoint never
//! relays arbitrary subjects or bodies.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
};
use serde::Deserialize;
use std::net::SocketAddr;
use subtle::ConstantTimeEq as _;

use neoid_core::config::Secret;
use neoid_identity::EmailAddress;

use crate::{ApiResult, error::ApiError, state::AppState};

/// Longest value accepted for a template variable.
const MAX_VARIABLE_LENGTH: usize = 200;

/// Request body for the internal email gateway.
#[derive(Debug, Deserialize)]
pub struct GatewayEmailRequest {
    /// Recipient address.
    pub to: String,
    /// Server-side template identifier.
    pub template: String,
    /// Optional ISO language used to pick the template text.
    #[serde(default)]
    pub locale: Option<String>,
    /// Template variables. Only the ones the template needs are used.
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
}

/// Sends a templated email on behalf of another service.
pub async fn send_email(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<GatewayEmailRequest>,
) -> ApiResult<StatusCode> {
    // Limit before authenticating so a peer cannot brute force or flood the
    // endpoint; the per-service quota below only applies after a valid token.
    let ip = crate::auth::client_ip(peer.ip(), &headers, state.trusted_proxies());
    if !take_quota(&format!("ip:{ip}"), 30) {
        return Err(ApiError::TooMany(60));
    }
    let service = match authorize(state.mail_gateway_tokens(), &headers) {
        Ok(service) => service,
        Err(error) => {
            tracing::warn!(%ip, "email gateway authentication failed");
            return Err(error);
        }
    };
    if !take_quota(service, state.mail_gateway_rate_limit()) {
        return Err(ApiError::TooMany(60));
    }

    let recipient = EmailAddress::parse(&request.to)
        .map_err(|_| ApiError::Validation("invalid recipient".into()))?;
    let (subject, body) = render_email(&request)?;

    let from_name = state.mail_gateway_sender(service).map(str::to_owned);
    let audit_from_name = from_name.clone();
    let mailer = std::sync::Arc::clone(state.mailer());
    let to = recipient.original().to_owned();
    tokio::task::spawn_blocking(move || {
        mailer.send_security_notice_from(from_name.as_deref(), &to, &subject, &body)
    })
    .await
    .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?
    .map_err(|error| ApiError::Internal(anyhow::Error::new(error)))?;

    if let Err(error) = state
        .audit()
        .record_allowed_with_metadata(
            None,
            None,
            "email.gateway.sent",
            Some(&request.template),
            None,
            &serde_json::json!({ "service": service, "from_name": audit_from_name }),
        )
        .await
    {
        tracing::error!(%error, "cannot record the email gateway audit event");
    }

    tracing::info!(template = %request.template, %service, "email gateway delivered a message");
    Ok(StatusCode::NO_CONTENT)
}

fn authorize<'a>(tokens: &'a [(String, Secret)], headers: &HeaderMap) -> ApiResult<&'a str> {
    if tokens.is_empty() {
        // Unconfigured gateways are indistinguishable from a missing route.
        return Err(ApiError::NotFound);
    }
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Err(ApiError::Unauthorized);
    };
    let Ok(value) = value.to_str() else {
        return Err(ApiError::Unauthorized);
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return Err(ApiError::Unauthorized);
    };
    for (service, expected) in tokens {
        let matches: bool = token.as_bytes().ct_eq(expected.expose().as_bytes()).into();
        if matches {
            return Ok(service);
        }
    }
    Err(ApiError::Unauthorized)
}

struct Window {
    started: Instant,
    count: u16,
}

static RATE_LIMIT: OnceLock<Mutex<HashMap<String, Window>>> = OnceLock::new();

/// Fixed one-minute window per service. The gateway runs on a single process,
/// so an in-memory limiter is enough for this deployment.
fn take_quota(service: &str, limit: u16) -> bool {
    if limit == 0 {
        return true;
    }
    let mut windows = RATE_LIMIT
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    let window = windows.entry(service.to_owned()).or_insert(Window {
        started: now,
        count: 0,
    });
    if now.duration_since(window.started) >= Duration::from_secs(60) {
        window.started = now;
        window.count = 0;
    }
    if window.count >= limit {
        return false;
    }
    window.count += 1;
    true
}

fn render_email(request: &GatewayEmailRequest) -> ApiResult<(String, String)> {
    match request.template.as_str() {
        "workspace_invitation" => {
            let workspace = variable(request, "workspace")?;
            let inviter = variable(request, "inviter")?;
            let code = variable(request, "code")?;
            let expires = variable(request, "expires")?;
            if request
                .locale
                .as_deref()
                .is_some_and(|l| l.starts_with("en"))
            {
                Ok((
                    format!("Invitation to {workspace} in NeoList"),
                    format!(
                        "{inviter} invited you to the space \"{workspace}\" in NeoList.\n\n\
                         Open NeoList and go to Spaces > Join with this code:\n\n\
                         {code}\n\n\
                         It expires on {expires}.\n\n\
                         If you were not expecting this invitation, ignore this message.\n"
                    ),
                ))
            } else {
                Ok((
                    format!("Invitación a {workspace} en NeoList"),
                    format!(
                        "{inviter} te ha invitado al espacio «{workspace}» en NeoList.\n\n\
                         Abre NeoList y entra en Espacios → Unirse con este código:\n\n\
                         {code}\n\n\
                         Caduca el {expires}.\n\n\
                         Si no esperabas esta invitación, puedes ignorar este mensaje.\n"
                    ),
                ))
            }
        }
        _ => Err(ApiError::Validation("unknown template".into())),
    }
}

/// Reads a required template variable, strips control characters and bounds
/// its length so a caller cannot inject newlines or unbounded text.
fn variable(request: &GatewayEmailRequest, name: &str) -> ApiResult<String> {
    let raw = request
        .variables
        .get(name)
        .ok_or_else(|| ApiError::Validation(format!("missing variable: {name}")))?;
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_VARIABLE_LENGTH)
        .collect();
    let cleaned = cleaned.trim().to_owned();
    if cleaned.is_empty() {
        return Err(ApiError::Validation(format!("empty variable: {name}")));
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(entries: &[(&str, &str)]) -> Vec<(String, Secret)> {
        entries
            .iter()
            .map(|(service, token)| ((*service).to_owned(), Secret::new(*token)))
            .collect()
    }

    fn bearer(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, value.parse().expect("header"));
        headers
    }

    #[test]
    fn gateway_is_hidden_without_configured_tokens() {
        assert!(matches!(
            authorize(&tokens(&[]), &bearer("Bearer anything")),
            Err(ApiError::NotFound)
        ));
    }

    #[test]
    fn rejects_missing_or_invalid_service_tokens() {
        let tokens = tokens(&[("neolist", "token-one"), ("neodns", "token-two")]);
        assert!(matches!(
            authorize(&tokens, &HeaderMap::new()),
            Err(ApiError::Unauthorized)
        ));
        assert!(matches!(
            authorize(&tokens, &bearer("Basic token-one")),
            Err(ApiError::Unauthorized)
        ));
        assert!(matches!(
            authorize(&tokens, &bearer("Bearer token-wrong")),
            Err(ApiError::Unauthorized)
        ));
        assert!(matches!(
            authorize(&tokens, &bearer("Bearer token-one ")),
            Err(ApiError::Unauthorized)
        ));
        assert_eq!(
            authorize(&tokens, &bearer("Bearer token-one")).expect("service"),
            "neolist"
        );
        assert_eq!(
            authorize(&tokens, &bearer("Bearer token-two")).expect("service"),
            "neodns"
        );
    }

    fn request(template: &str, vars: &[(&str, &str)]) -> GatewayEmailRequest {
        GatewayEmailRequest {
            to: "ada@example.com".into(),
            template: template.into(),
            locale: None,
            variables: vars
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn renders_the_spanish_invitation() {
        let email = render_email(&request(
            "workspace_invitation",
            &[
                ("workspace", "Home"),
                ("inviter", "Alex"),
                ("code", "nlt_inv_123"),
                ("expires", "2026-12-11"),
            ],
        ))
        .expect("render");
        assert_eq!(email.0, "Invitación a Home en NeoList");
        assert!(email.1.contains("nlt_inv_123"));
        assert!(email.1.contains("2026-12-11"));
    }

    #[test]
    fn renders_the_english_invitation() {
        let mut req = request(
            "workspace_invitation",
            &[
                ("workspace", "Home"),
                ("inviter", "Alex"),
                ("code", "nlt_inv_123"),
                ("expires", "2026-12-11"),
            ],
        );
        req.locale = Some("en".into());
        let email = render_email(&req).expect("render");
        assert_eq!(email.0, "Invitation to Home in NeoList");
    }

    #[test]
    fn rejects_unknown_templates_and_missing_variables() {
        assert!(render_email(&request("password_reset", &[])).is_err());
        assert!(render_email(&request("workspace_invitation", &[])).is_err());
    }

    #[test]
    fn limits_each_service_separately() {
        let service = format!("test-{}", uuid::Uuid::now_v7());
        assert!(take_quota(&service, 2));
        assert!(take_quota(&service, 2));
        assert!(!take_quota(&service, 2));
    }

    #[test]
    fn strips_control_characters_from_variables() {
        let mut req = request(
            "workspace_invitation",
            &[
                ("workspace", "Home\nBcc: evil@example.com"),
                ("inviter", "Alex"),
                ("code", "nlt_inv_123"),
                ("expires", "2026-12-11"),
            ],
        );
        req.variables
            .insert("workspace".into(), "Home\nBcc: evil@example.com".into());
        let email = render_email(&req).expect("render");
        assert!(!email.1.contains("\nBcc:"));
        assert!(email.1.contains("HomeBcc: evil@example.com"));
    }
}
