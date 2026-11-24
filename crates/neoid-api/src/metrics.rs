//! Minimal in-process metrics rendered in Prometheus text format.
//!
//! The surface is intentionally small: request counting, readiness failures
//! and build information. Authentication and OIDC counters arrive with their
//! milestones.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::http::StatusCode;

/// Counters exposed at `/metrics`.
#[derive(Debug, Default)]
pub struct Metrics {
    requests: AtomicU64,
    server_errors: AtomicU64,
    readiness_failures: AtomicU64,
}

impl Metrics {
    /// Records a finished request by status code.
    pub fn record_request(&self, status: StatusCode) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        if status.is_server_error() {
            self.server_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a failed readiness probe.
    pub fn record_readiness_failure(&self) {
        self.readiness_failures.fetch_add(1, Ordering::Relaxed);
    }

    /// Renders the Prometheus exposition format.
    #[must_use]
    pub fn render(&self) -> String {
        let mut output = String::new();
        output.push_str("# HELP neoid_http_requests_total HTTP requests processed.\n");
        output.push_str("# TYPE neoid_http_requests_total counter\n");
        let _ = writeln!(
            output,
            "neoid_http_requests_total {}",
            self.requests.load(Ordering::Relaxed)
        );
        output.push_str("# HELP neoid_http_server_errors_total Responses with a 5xx status.\n");
        output.push_str("# TYPE neoid_http_server_errors_total counter\n");
        let _ = writeln!(
            output,
            "neoid_http_server_errors_total {}",
            self.server_errors.load(Ordering::Relaxed)
        );
        output.push_str("# HELP neoid_readiness_failures_total Failed readiness probes.\n");
        output.push_str("# TYPE neoid_readiness_failures_total counter\n");
        let _ = writeln!(
            output,
            "neoid_readiness_failures_total {}",
            self.readiness_failures.load(Ordering::Relaxed)
        );
        output.push_str("# HELP neoid_build_info Build information.\n");
        output.push_str("# TYPE neoid_build_info gauge\n");
        let _ = writeln!(
            output,
            "neoid_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        );
        output
    }
}

#[cfg(test)]
mod tests {
    use super::Metrics;
    use axum::http::StatusCode;

    #[test]
    fn counts_requests_and_server_errors() {
        let metrics = Metrics::default();
        metrics.record_request(StatusCode::OK);
        metrics.record_request(StatusCode::INTERNAL_SERVER_ERROR);
        metrics.record_readiness_failure();
        let rendered = metrics.render();
        assert!(rendered.contains("neoid_http_requests_total 2"));
        assert!(rendered.contains("neoid_http_server_errors_total 1"));
        assert!(rendered.contains("neoid_readiness_failures_total 1"));
        assert!(rendered.contains(&format!(
            "neoid_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        )));
    }
}
