// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A call made again while the gateway answers that its audit log is stalled.
//!
//! The gateway bounds each audit append in real time. On a loaded Windows
//! runner one append overran that bound, and until its next probe healed the
//! log the gateway answered every call with its audit-unavailable refusal
//! (`-32005`, HTTP 503). That answer was right, but these rows are not about
//! the audit log. So a row makes its call again while the answer is exactly
//! that refusal, for at most [`STALL_BOUND`]. Any other answer comes back at
//! once and is judged by the row.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

/// The shared hang bound: how long a stalled log may take to heal.
pub const STALL_BOUND: Duration = Duration::from_secs(30);

/// The refusal's message, taken from the product so the test restates nothing.
fn stall_message() -> String {
    mcp_gateway::Error::AuditUnavailable.to_string()
}

/// Whether `answer` is exactly the audit-unavailable refusal: code, message
/// and HTTP status.
pub fn is_audit_stall(answer: &Value) -> bool {
    answer.pointer("/error/code") == Some(&json!(-32005))
        && answer.pointer("/error/message").and_then(Value::as_str)
            == Some(stall_message().as_str())
        && answer.pointer("/error/data/gateway_http_status") == Some(&json!(503))
}

/// The first answer of `call` that is not the audit-unavailable refusal, or
/// the last one when the log stays stalled for [`STALL_BOUND`].
pub async fn past_audit_stall<F, Fut>(mut call: F) -> Value
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Value>,
{
    let bound = Instant::now() + STALL_BOUND;
    loop {
        let answer = call().await;
        if !is_audit_stall(&answer) || Instant::now() >= bound {
            return answer;
        }
        // timing: a pause between tries, never a window; the bound above is the hang guard.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The refusal as the gateway frames it.
fn stall() -> Value {
    json!({"error": {"code": -32005, "data": {"gateway_http_status": 503},
        "message": stall_message()}})
}

#[test]
fn only_the_exact_refusal_is_made_again() {
    assert!(is_audit_stall(&stall()));
    let mut other = stall();
    other["error"]["code"] = json!(-32000);
    assert!(!is_audit_stall(&other), "another code is judged by the row");
    let mut other = stall();
    other["error"]["message"] = json!("audit log unavailable");
    assert!(
        !is_audit_stall(&other),
        "another message is judged by the row"
    );
    let mut other = stall();
    other["error"]["data"]["gateway_http_status"] = json!(500);
    assert!(
        !is_audit_stall(&other),
        "another status is judged by the row"
    );
}

/// The forced condition: three refusals, as a log that heals after a stall,
/// then the answer the row judges.
#[tokio::test]
async fn a_stall_that_heals_returns_the_next_answer() {
    let mut answers = vec![
        json!({"error": {"code": -32000}}),
        stall(),
        stall(),
        stall(),
    ];
    let mut calls = 0;
    let answer = past_audit_stall(|| {
        calls += 1;
        let next = answers.pop().expect("an answer per call");
        async move { next }
    })
    .await;
    assert_eq!(answer, json!({"error": {"code": -32000}}));
    assert_eq!(calls, 4, "three refusals, then the answer");
}
