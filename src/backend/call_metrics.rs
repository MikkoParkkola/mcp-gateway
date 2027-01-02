// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What one backend's calls add to `/metrics`. Only the series every good
//! call moves are kept; a failure registers its series again.

use std::time::Duration;

use telemetry_metrics::{Counter, Histogram};

use super::Backend;
use crate::kept_metric::Kept;

/// The kept handles of one backend.
#[derive(Default)]
pub(super) struct CallMetrics {
    requests_ok: Kept<Counter>,
    request_seconds: Kept<Histogram>,
    invocations_ok: Kept<Counter>,
    invocation_seconds: Kept<Histogram>,
}

impl Backend {
    /// Count one dispatch outcome under its `status` label.
    pub(super) fn count_outcome(&self, status: &'static str) {
        let register = || {
            telemetry_metrics::counter!(
                "mcp_backend_requests_total",
                "backend" => self.metric_label.clone(),
                "status" => status
            )
        };
        if status == "ok" {
            let kept = &self.call_metrics.requests_ok;
            kept.update(register, |counter| counter.increment(1));
        } else {
            register().increment(1);
        }
    }

    /// Record how long one dispatch took, whatever its outcome.
    pub(super) fn record_dispatch_latency(&self, latency: Duration) {
        self.call_metrics.request_seconds.update(
            || {
                telemetry_metrics::histogram!(
                    "mcp_backend_request_duration_seconds",
                    "backend" => self.metric_label.clone()
                )
            },
            |histogram| histogram.record(latency.as_secs_f64()),
        );
    }
}

/// Count one tool invocation on `server` and how long it took. `backend` is
/// the one it was judged on; a call without one (a capability) registers its
/// series each time.
pub(crate) fn record_invocation(
    backend: Option<&Backend>,
    server: &str,
    succeeded: bool,
    latency: Duration,
) {
    let counter = || {
        telemetry_metrics::counter!(
            "mcp_tool_invocations_total",
            "server" => server.to_owned(),
            "status" => if succeeded { "ok" } else { "error" }
        )
    };
    let histogram = || {
        telemetry_metrics::histogram!(
            "mcp_tool_invocation_duration_seconds",
            "server" => server.to_owned()
        )
    };
    // The cells are this backend's own series: another spelling has its own.
    let kept = backend
        .filter(|backend| backend.name == server)
        .map(|backend| &backend.call_metrics);
    match kept {
        Some(kept) if succeeded => kept
            .invocations_ok
            .update(counter, |counter| counter.increment(1)),
        _ => counter().increment(1),
    }
    let seconds = latency.as_secs_f64();
    match kept {
        Some(kept) => kept
            .invocation_seconds
            .update(histogram, |histogram| histogram.record(seconds)),
        None => histogram().record(seconds),
    }
}
