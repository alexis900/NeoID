//! Audit query and export endpoints.

use std::str::FromStr as _;

use axum::Json;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use neoid_audit::{AuditError, AuditEvent, AuditFilter, Outcome};
use neoid_organizations::TenantScope;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;
use crate::tenant::CurrentIdentity;

const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 200;
const MAX_EXPORT: i64 = 10_000;

/// Audit query parameters.
#[derive(Debug, Default, Deserialize)]
pub struct AuditQuery {
    /// Exact action.
    #[serde(default)]
    pub action: Option<String>,
    /// Exact resource.
    #[serde(default)]
    pub resource: Option<String>,
    /// `allowed` or `denied`.
    #[serde(default)]
    pub outcome: Option<String>,
    /// Actor identity.
    #[serde(default)]
    pub actor: Option<Uuid>,
    /// Organization, platform endpoint only.
    #[serde(default)]
    pub organization: Option<Uuid>,
    /// Inclusive RFC 3339 lower bound.
    #[serde(default)]
    pub from: Option<String>,
    /// Inclusive RFC 3339 upper bound.
    #[serde(default)]
    pub to: Option<String>,
    /// Cursor: return events with id lower than this.
    #[serde(default)]
    pub before: Option<i64>,
    /// Page size.
    #[serde(default)]
    pub limit: Option<i64>,
    /// Export format: `jsonl` or `csv`.
    #[serde(default)]
    pub format: Option<String>,
}

/// Audit event returned by the API.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuditEventResponse {
    /// Event id.
    pub id: i64,
    /// Canonical UTC timestamp.
    pub occurred_at: String,
    /// Actor identity.
    pub actor_identity_id: Option<Uuid>,
    /// Organization.
    pub organization_id: Option<Uuid>,
    /// Action.
    pub action: String,
    /// Resource.
    pub resource: Option<String>,
    /// `allowed` or `denied`.
    pub outcome: String,
    /// Request id.
    pub request_id: Option<String>,
    /// Event metadata.
    #[schema(value_type = Object)]
    pub metadata: serde_json::Value,
}

impl From<AuditEvent> for AuditEventResponse {
    fn from(event: AuditEvent) -> Self {
        Self {
            id: event.id,
            occurred_at: event.occurred_at,
            actor_identity_id: event.actor_identity_id,
            organization_id: event.organization_id,
            action: event.action,
            resource: event.resource,
            outcome: event.outcome.as_str().to_owned(),
            request_id: event.request_id,
            metadata: event.metadata,
        }
    }
}

/// Paginated audit response.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuditEventsResponse {
    /// Events in descending id order.
    pub events: Vec<AuditEventResponse>,
    /// Cursor for the next page, if any.
    pub next_cursor: Option<i64>,
}

/// Lists the audit of the scoped organization.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/audit", tag = "audit",
    responses((status = 200, body = AuditEventsResponse), (status = 401), (status = 403), (status = 404)))]
pub async fn list(
    scope: TenantScope,
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> ApiResult<Json<AuditEventsResponse>> {
    let filter = query.filter(Some(scope.organization_id()), DEFAULT_LIMIT, MAX_LIMIT)?;
    Ok(Json(list_page(&state, filter).await?))
}

/// Lists audit as a platform administrator.
#[utoipa::path(get, path = "/v1/admin/audit", tag = "audit",
    responses((status = 200, body = AuditEventsResponse), (status = 401), (status = 403)))]
pub async fn platform_list(
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> ApiResult<Json<AuditEventsResponse>> {
    require_platform_audit(&state, identity).await?;
    let filter = query.filter(query.organization, DEFAULT_LIMIT, MAX_LIMIT)?;
    Ok(Json(list_page(&state, filter).await?))
}

/// Exports the audit of the scoped organization.
#[utoipa::path(get, path = "/v1/organizations/{organization_id}/audit/export", tag = "audit",
    responses((status = 200), (status = 401), (status = 403), (status = 404)))]
pub async fn export(
    scope: TenantScope,
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> ApiResult<Response> {
    let filter = query.filter(Some(scope.organization_id()), MAX_EXPORT, MAX_EXPORT)?;
    export_response(
        &state,
        filter,
        Some(scope.organization_id()),
        identity.0,
        query.format.as_deref().unwrap_or("jsonl"),
    )
    .await
}

/// Exports audit as a platform administrator.
#[utoipa::path(get, path = "/v1/admin/audit/export", tag = "audit",
    responses((status = 200), (status = 401), (status = 403)))]
pub async fn platform_export(
    identity: CurrentIdentity,
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> ApiResult<Response> {
    require_platform_audit(&state, identity).await?;
    let filter = query.filter(query.organization, MAX_EXPORT, MAX_EXPORT)?;
    export_response(
        &state,
        filter,
        query.organization,
        identity.0,
        query.format.as_deref().unwrap_or("jsonl"),
    )
    .await
}

impl AuditQuery {
    fn filter(
        &self,
        organization_id: Option<Uuid>,
        default_limit: i64,
        max_limit: i64,
    ) -> ApiResult<AuditFilter> {
        if self.organization.is_some() && organization_id != self.organization {
            return Err(ApiError::Validation(
                "organization filter does not match the tenant scope".to_owned(),
            ));
        }
        let outcome = match self.outcome.as_deref() {
            None => None,
            Some("allowed") => Some(Outcome::Allowed),
            Some("denied") => Some(Outcome::Denied),
            Some(_) => {
                return Err(ApiError::Validation(
                    "outcome must be allowed or denied".to_owned(),
                ));
            }
        };
        let limit = self.limit.unwrap_or(default_limit);
        if !(1..=max_limit).contains(&limit) {
            return Err(ApiError::Validation(format!(
                "limit must be between 1 and {max_limit}"
            )));
        }
        if self.before.is_some_and(|value| value < 1) {
            return Err(ApiError::Validation(
                "before must be a positive event id".to_owned(),
            ));
        }
        let from = normalize_timestamp(self.from.as_deref(), "from")?;
        let to = normalize_timestamp(self.to.as_deref(), "to")?;
        if let (Some(from), Some(to)) = (&from, &to)
            && from > to
        {
            return Err(ApiError::Validation(
                "from must be earlier than or equal to to".to_owned(),
            ));
        }
        Ok(AuditFilter {
            organization_id,
            actor_identity_id: self.actor,
            action: self.action.clone(),
            resource: self.resource.clone(),
            outcome,
            from,
            to,
            before: self.before,
            limit,
        })
    }
}

fn normalize_timestamp(value: Option<&str>, field: &str) -> ApiResult<Option<String>> {
    let Some(value) = value else {
        return Ok(None);
    };
    jiff::Timestamp::from_str(value)
        .map(|timestamp| Some(timestamp.to_string()))
        .map_err(|_| ApiError::Validation(format!("{field} must be an RFC 3339 timestamp")))
}

async fn list_page(state: &AppState, mut filter: AuditFilter) -> ApiResult<AuditEventsResponse> {
    let limit = filter.limit;
    filter.limit = limit + 1;
    let mut events = state.audit().list(&filter).await.map_err(audit_error)?;
    let next_cursor = if i64::try_from(events.len()).unwrap_or(i64::MAX) > limit {
        events.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        events.last().map(|event| event.id)
    } else {
        None
    };
    Ok(AuditEventsResponse {
        events: events.into_iter().map(AuditEventResponse::from).collect(),
        next_cursor,
    })
}

async fn export_response(
    state: &AppState,
    filter: AuditFilter,
    organization_id: Option<Uuid>,
    actor: Uuid,
    format: &str,
) -> ApiResult<Response> {
    let events = state
        .audit()
        .list(&filter)
        .await
        .map_err(audit_error)?
        .into_iter()
        .map(AuditEventResponse::from)
        .collect::<Vec<_>>();
    let (content_type, filename, body) = match format {
        "jsonl" => (
            "application/x-ndjson",
            "audit.jsonl",
            events
                .iter()
                .map(serde_json::to_string)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| ApiError::Internal(anyhow::anyhow!("cannot serialize audit")))?
                .join("\n"),
        ),
        "csv" => ("text/csv; charset=utf-8", "audit.csv", csv(&events)),
        _ => {
            return Err(ApiError::Validation(
                "format must be jsonl or csv".to_owned(),
            ));
        }
    };
    if let Err(error) = state
        .audit()
        .record_allowed(
            Some(actor),
            organization_id,
            "audit.exported",
            Some(format),
            None,
        )
        .await
    {
        tracing::error!(%error, "cannot audit audit export");
    }
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (
                header::CONTENT_DISPOSITION,
                &format!("attachment; filename=\"{filename}\""),
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from(if body.is_empty() {
            String::new()
        } else {
            format!("{body}\n")
        }),
    )
        .into_response())
}

fn csv(events: &[AuditEventResponse]) -> String {
    let mut output = String::from(
        "id,occurred_at,actor_identity_id,organization_id,action,resource,outcome,request_id,metadata\n",
    );
    for event in events {
        let metadata = serde_json::to_string(&event.metadata).unwrap_or_else(|_| "{}".to_owned());
        let fields = [
            event.id.to_string(),
            event.occurred_at.clone(),
            event
                .actor_identity_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            event
                .organization_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            event.action.clone(),
            event.resource.clone().unwrap_or_default(),
            event.outcome.clone(),
            event.request_id.clone().unwrap_or_default(),
            metadata,
        ];
        output.push_str(
            &fields
                .iter()
                .map(|field| csv_field(field))
                .collect::<Vec<_>>()
                .join(","),
        );
        output.push('\n');
    }
    output
}

fn csv_field(value: &str) -> String {
    let dangerous = value
        .chars()
        .next()
        .is_some_and(|first| matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r'));
    let value = if dangerous {
        format!("'{value}")
    } else {
        value.to_owned()
    };
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value
    }
}

async fn require_platform_audit(state: &AppState, identity: CurrentIdentity) -> ApiResult<()> {
    if state.is_admin(identity.0).await {
        return Ok(());
    }
    if state
        .authz()
        .has_platform_permission(identity.0, "platform.audit.read")
        .await
        .map_err(crate::authz::authz_error)?
    {
        return Ok(());
    }
    Err(ApiError::Forbidden)
}

fn audit_error(error: AuditError) -> ApiError {
    match error {
        AuditError::Database(error) => ApiError::Internal(anyhow::Error::new(error)),
        other => ApiError::Internal(anyhow::Error::new(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::csv_field;

    #[test]
    fn csv_formulas_are_neutralized() {
        assert_eq!(csv_field("=1+1"), "'=1+1");
        assert_eq!(csv_field("+cmd"), "'+cmd");
        assert_eq!(csv_field("-1"), "'-1");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
    }
}
