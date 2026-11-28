// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An early answer (a refusal before the tail, or the client's cancel) writes
//! the call's held records before it leaves, and under fail-closed a failed
//! write withholds it.

use std::sync::Arc;

use crate::gateway::meta_mcp::invoke::audit_owner;
use crate::protocol::RequestId;
use crate::security::audit::AuditFailurePolicy;

/// A held record whose write fails, under `policy`: what the early answer
/// for request 7 becomes (`None`: it leaves as it was).
async fn early_answer_under(policy: AuditFailurePolicy) -> Option<axum::response::Response> {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (meta, log, _) =
        audit_owner::fixture::logged_meta_for_test(dir.path(), "early-answer", policy);
    log.set_append_failure_for_test(true);
    let meta = Arc::new(meta);
    audit_owner::owned(Arc::clone(&meta), async {
        audit_owner::fixture::hold_record_for_test(&meta, "early").await;
        super::commit_before_early_answer(&RequestId::Number(7), "early-session").await
    })
    .await
}

#[tokio::test]
async fn a_failed_write_under_fail_closed_withholds_an_early_answer() {
    let withheld = early_answer_under(AuditFailurePolicy::FailClosed)
        .await
        .expect("the early answer is withheld");
    assert_eq!(
        withheld.status(),
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    );
    let body = axum::body::to_bytes(withheld.into_body(), usize::MAX)
        .await
        .expect("the body reads");
    let answer: serde_json::Value = serde_json::from_slice(&body).expect("a JSON answer");
    assert_eq!(
        (answer["id"].clone(), answer["error"]["code"].clone()),
        (serde_json::json!(7), serde_json::json!(-32005)),
        "{answer}"
    );
}

#[tokio::test]
async fn a_failed_write_under_fail_open_lets_an_early_answer_leave() {
    assert!(
        early_answer_under(AuditFailurePolicy::BestEffort)
            .await
            .is_none()
    );
}
