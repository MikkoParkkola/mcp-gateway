// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A direct call read for a gateway with no transparency log: counted and
//! answered as any other, and never passed off as written when a log is there.

use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::direct_audit::{DirectCall, record};
use crate::gateway::router::helpers::RpcHttp;
use crate::gateway::router::tests::test_router_app_state;
use crate::security::audit::AuditFailurePolicy;

fn sent() -> Value {
    json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
           "params": {"name": "t", "arguments": {}}})
}

fn answer() -> RpcHttp {
    let body = json!({"jsonrpc": "2.0", "id": 3, "result": {"content": [], "isError": false}});
    RpcHttp::gateway(StatusCode::OK, body)
}

async fn notes() -> crate::gateway::meta_mcp::invoke::audit::DispatchNotes {
    let ((), notes) = crate::gateway::meta_mcp::invoke::audit::with_dispatch_scope(async {}).await;
    notes
}

#[tokio::test]
async fn without_a_log_a_call_is_answered_and_counted_once() {
    let (state, _store) = test_router_app_state().await;
    let store = Arc::new(crate::counters::CounterStore::new(
        crate::clock::unix_secs().expect("a readable clock"),
    ));
    state.meta_mcp.set_counters(Arc::clone(&store));
    let call = DirectCall::counted(&sent(), None, None, &state.record_key(), None);
    assert!(call.is_some(), "a tools/call is counted");
    let delivered = record(
        &state,
        ("alpha", "plain"),
        call.expect("a call"),
        answer(),
        notes().await,
    )
    .await;
    assert_eq!(delivered.status, StatusCode::OK);
    assert_eq!(crate::counters::test_totals::totals(&store)[0], 1);

    let listed = json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"});
    assert!(DirectCall::counted(&listed, None, None, &state.record_key(), None).is_none());
}

/// Should a call ever reach a `FailClosed` log without its entry, its result
/// is withheld as after any failed write.
#[tokio::test]
async fn a_call_read_without_its_entry_is_withheld_by_a_fail_closed_log() {
    for (policy, status) in [
        (
            AuditFailurePolicy::FailClosed,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (AuditFailurePolicy::BestEffort, StatusCode::OK),
    ] {
        let (mut state, _store) = test_router_app_state().await;
        let dir = crate::test_dir_keep::kept_tempdir();
        let (_, log, _path) =
            crate::gateway::meta_mcp::invoke::audit_owner::fixture::logged_meta_for_test(
                dir.path(),
                "direct-counted",
                policy,
            );
        Arc::get_mut(&mut state)
            .expect("the state is not shared yet")
            .transparency_log = Some(log);
        let call = DirectCall::counted(&sent(), None, None, &state.record_key(), None)
            .expect("a tools/call");
        let delivered = record(&state, ("alpha", "counted"), call, answer(), notes().await).await;
        assert_eq!(delivered.status, status, "{policy:?}");
    }
}
