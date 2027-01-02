// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The kept metric handles over the whole HTTP path: a call served before the
//! recorder exists must not leave a dead handle behind.

use std::sync::Arc;

use tower::ServiceExt;

use super::per_call_timing::{bench_state, http_call};
use crate::gateway::router::{AppState, create_router};
use crate::metrics::{install, render, series_value};

const TEST: &str = "gateway::server::signing_allocation_tests::kept_metric_tests::\
calls_after_the_recorder_is_installed_are_all_counted";

async fn call(state: &Arc<AppState>, body: String) -> String {
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .expect("request");
    let response = create_router(Arc::clone(state))
        .oneshot(request)
        .await
        .expect("router");
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body");
    String::from_utf8_lossy(&bytes).into_owned()
}

/// What `/metrics` shows for the five series a good call moves, in one order.
fn shown() -> [f64; 5] {
    let text = render();
    let request = ["method=\"tools/call\"", "status=\"ok\""];
    [
        series_value(&text, "mcp_jsonrpc_requests_total", &request),
        series_value(
            &text,
            "mcp_backend_requests_total",
            &["backend=\"bench\"", "status=\"ok\""],
        ),
        series_value(
            &text,
            "mcp_backend_request_duration_seconds_count",
            &["backend=\"bench\""],
        ),
        series_value(
            &text,
            "mcp_tool_invocations_total",
            &["server=\"bench\"", "status=\"ok\""],
        ),
        series_value(
            &text,
            "mcp_tool_invocation_duration_seconds_count",
            &["server=\"bench\""],
        ),
    ]
}

/// Mutant: keep the handle whether or not the recorder is installed. The
/// first call then pins five dead handles and every later count stays zero.
#[test]
fn calls_after_the_recorder_is_installed_are_all_counted() {
    // Alone in its process: the recorder is process-wide and must be absent
    // when the first call runs.
    if crate::test_home::isolate(TEST, &[], &[]).is_some() {
        return;
    }
    super::signing_nonce_allocations_support::runtime().block_on(async {
        let (state, _store) = bench_state().await;
        let body = || http_call("http_invoke_tiny", 16);
        let early = call(&state, body()).await;
        assert!(early.contains("\"result\""), "{early}");

        install();
        assert_eq!(shown(), [0.0; 5], "nothing counted before the recorder");
        for calls in [1.0, 2.0, 3.0] {
            let answer = call(&state, body()).await;
            assert!(answer.contains("\"result\""), "{answer}");
            assert_eq!(shown(), [calls; 5], "every call after it is counted");
        }

        // A name the caller chose gets its own series and moves no kept one.
        let unknown = http_call("http_invoke_tiny", 16).replace("\"bench\"", "\"nowhere\"");
        let _ = call(&state, unknown).await;
        let [_, backend, backend_seconds, invoked, invoked_seconds] = shown();
        assert_eq!(
            [backend, backend_seconds, invoked, invoked_seconds],
            [3.0; 4],
            "another server's call is not this one's"
        );
    });
}
