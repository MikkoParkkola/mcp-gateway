// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! D2.1 on the direct route: the scan's refusal is the call's audit input,
//! over the code the visibility memo keeps for a withheld target.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::direct_audit::{DirectCall, record};
use crate::gateway::router::helpers::RpcHttp;
use crate::gateway::router::tests::test_router_app_state;
use crate::security::audit::AuditFailurePolicy;

/// A withheld target (the memo keeps its -32003) whose answer the scan then
/// refuses is recorded with the firewall's -32600. A live path: a withheld
/// name's catalogue answer is scanned (`key_check::key_refusal`).
#[tokio::test]
async fn d2_1_a_withheld_direct_call_whose_answer_the_scan_refuses_records_the_firewall_code() {
    let (mut state, _store) = test_router_app_state().await;
    let dir = crate::test_dir_keep::kept_tempdir();
    let (_, log, path) =
        crate::gateway::meta_mcp::invoke::audit_owner::fixture::logged_meta_for_test(
            dir.path(),
            "direct-withheld",
            AuditFailurePolicy::BestEffort,
        );
    Arc::get_mut(&mut state)
        .expect("the state is not shared yet")
        .transparency_log = Some(log);
    let store = Arc::new(crate::counters::CounterStore::new(
        crate::clock::unix_secs().expect("a readable clock"),
    ));
    state.meta_mcp.set_counters(Arc::clone(&store));
    let sent = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                      "params": {"name": "t", "arguments": {}}});
    let call = DirectCall::of(&sent, None, None, &state.record_key(), None).expect("a tools/call");
    let ((), notes) = crate::gateway::meta_mcp::invoke::audit::with_dispatch_scope(async {
        crate::gateway::meta_mcp::invoke::audit::note_response_refused();
    })
    .await;
    let refused = json!({"jsonrpc": "2.0", "id": 3, "result": {"content": [], "isError": true}});
    let answer = RpcHttp::gateway(StatusCode::OK, refused);
    crate::gateway::meta_mcp::visible::memo::with_visibility_memo(async {
        crate::gateway::meta_mcp::visible::memo::note_denial_code("alpha", "t", -32003, None);
        let _ = record(&state, ("alpha", "withheld"), call, answer, notes).await;
    })
    .await;
    let text = std::fs::read_to_string(&path).expect("the log reads");
    let line: Value = text
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .find(|entry: &Value| entry.get("request_hash").is_some())
        .unwrap_or_else(|| panic!("an invocation record: {text}"));
    assert_eq!(
        (line["outcome"].clone(), line["error_code"].clone()),
        (json!("denied"), json!(-32600)),
        "{line}"
    );
    // Counted once, blocked, as a firewall catch: calls, blocks, errors,
    // firewall catches, cache hits.
    assert_eq!(
        crate::counters::test_totals::totals(&store),
        [1, 1, 0, 1, 0]
    );
}
