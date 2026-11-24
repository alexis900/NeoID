//! RFC 9457 problem details.

use serde::Serialize;

/// Machine-readable error payload returned by every failing API request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ProblemDetails {
    /// Stable URI identifying the problem type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Short, human-readable summary.
    pub title: String,
    /// HTTP status code.
    pub status: u16,
    /// Explanation of this occurrence.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Request path or URI where the problem happened.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

impl ProblemDetails {
    /// Builds a problem without a detail.
    #[must_use]
    pub fn new(kind: impl Into<String>, title: impl Into<String>, status: u16) -> Self {
        Self {
            kind: kind.into(),
            title: title.into(),
            status,
            detail: None,
            instance: None,
        }
    }

    /// Adds a human-readable detail.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Adds the request path.
    #[must_use]
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::ProblemDetails;

    #[test]
    fn serializes_only_present_fields() {
        let problem = ProblemDetails::new("urn:neoid:not-found", "Not found", 404);
        let json = serde_json::to_value(&problem).expect("serialize");
        assert_eq!(json["type"], "urn:neoid:not-found");
        assert_eq!(json["status"], 404);
        assert!(json.get("detail").is_none());
    }

    #[test]
    fn includes_detail_when_present() {
        let problem = ProblemDetails::new("urn:neoid:validation", "Invalid request", 422)
            .with_detail("name is required");
        let json = serde_json::to_value(&problem).expect("serialize");
        assert_eq!(json["detail"], "name is required");
    }
}
