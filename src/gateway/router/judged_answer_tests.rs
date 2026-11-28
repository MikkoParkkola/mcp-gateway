// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! An early answer (a refusal before the tail, or the client's cancel) writes
//! the call's held records before it leaves, and under fail-closed a failed
//! write withholds it.

use std::sync::Arc;

use crate::gateway::meta_mcp::invoke::audit_owner;
use crate::protocol::RequestId;
use crate::security::audit::AuditFailurePolicy;

/// What the owner holds when the early answer leaves.
enum Held {
    Nothing,
    ARecord,
}

/// Whether the log takes the write.
enum Write {
    Fails,
    Lands,
}

/// The invocation records the log at `path` holds.
fn records(path: &std::path::Path) -> usize {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter(|line| line.contains("\"request_hash\""))
        .count()
}

/// The early answer for request 7 under `policy` (`None`: it leaves as it
/// was), and how many records the log holds when it leaves (counted inside
/// the request, before the owner's own commit at its end could write them)
/// and once the request has ended (its owner's end commit included).
async fn early_answer(
    policy: AuditFailurePolicy,
    held: Held,
    write: Write,
) -> (Option<axum::response::Response>, usize, usize) {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (meta, log, path) =
        audit_owner::fixture::logged_meta_for_test(dir.path(), "early-answer", policy);
    log.set_append_failure_for_test(matches!(write, Write::Fails));
    let meta = Arc::new(meta);
    let (answer, landed) = audit_owner::owned(Arc::clone(&meta), async {
        if matches!(held, Held::ARecord) {
            audit_owner::fixture::hold_record_for_test(&meta, "early").await;
        }
        let answer =
            super::commit_before_early_answer(&RequestId::Number(7), "early-session").await;
        (answer, records(&path))
    })
    .await;
    (answer, landed, records(&path))
}

async fn early_answer_under(
    policy: AuditFailurePolicy,
) -> (Option<axum::response::Response>, usize) {
    let (answer, _, ended) = early_answer(policy, Held::ARecord, Write::Fails).await;
    (answer, ended)
}

/// With nothing held, the commit writes nothing, so even a failing
/// fail-closed log lets the early answer leave.
#[tokio::test]
async fn an_early_answer_holding_nothing_leaves_under_fail_closed() {
    let (answer, landed, ended) =
        early_answer(AuditFailurePolicy::FailClosed, Held::Nothing, Write::Fails).await;
    assert!(answer.is_none());
    assert_eq!((landed, ended), (0, 0));
}

/// A held record that lands lets the early answer leave, and is written
/// before it does, once: the request's end writes it no second time.
#[tokio::test]
async fn an_early_answer_whose_record_lands_leaves_after_the_write() {
    let (answer, landed, ended) =
        early_answer(AuditFailurePolicy::FailClosed, Held::ARecord, Write::Lands).await;
    assert!(answer.is_none());
    assert_eq!(
        (landed, ended),
        (1, 1),
        "the held record is written before the answer leaves, and once"
    );
}

#[tokio::test]
async fn a_failed_write_under_fail_closed_withholds_an_early_answer() {
    let withheld = early_answer_under(AuditFailurePolicy::FailClosed)
        .await
        .0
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
    let (answer, ended) = early_answer_under(AuditFailurePolicy::BestEffort).await;
    assert!(answer.is_none());
    // The failed write is not retried at the request's end.
    assert_eq!(ended, 0, "a fail-open failed write still landed a record");
}
