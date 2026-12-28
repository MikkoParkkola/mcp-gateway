// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A call run as a background task is held to the same allow and deny rules
//! as a direct one, and runs the tool it named.

use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use super::{Answer, configured, fixture, invocations, meta_raw, submit_task_raw, task_with};
use super::{key_admits_policy_denies, key_denies_policy_admits};
use crate::config::Config;

/// A check's name in the audit record, and a config under which it denies.
type Denial = (&'static str, fn(&mut Config));

fn refused(answer: &Value) -> bool {
    answer.get("error").is_some() || answer.pointer("/result/isError") == Some(&json!(true))
}

/// A tool that a rule denies is refused as a new task by the check that
/// refuses the direct call: no task is made and the backend is not called.
#[tokio::test(flavor = "current_thread")]
async fn a_new_task_of_a_denied_tool_is_refused_by_the_direct_calls_check() {
    let rows: [Denial; 2] = [
        ("tool_policy", key_admits_policy_denies),
        ("client_tool_scope", key_denies_policy_admits),
    ];
    for (check, deny) in rows {
        let fx = fixture(Answer::Ok, None).await;
        fx.state.live_config.set(configured(&fx, deny));
        let direct = meta_raw(&fx, json!({})).await;
        assert!(refused(&direct), "{check}: premise: {direct}");
        let task = submit_task_raw(&fx, "new-denied", json!({})).await;
        assert!(refused(&task), "{check}: {task}");
        assert!(task.pointer("/result/taskId").is_none(), "{check}: {task}");
        assert_eq!(fx.calls.load(Ordering::SeqCst), 0, "{check}: dispatched");
        let records = invocations(&fx).await;
        let kinds: Vec<&Value> = records.iter().map(|r| &r["decision"]["kind"]).collect();
        assert_eq!(kinds, [check, check], "the direct call, then the task");
    }
}

/// The backend gets one call, of the tool and with the arguments submitted.
#[tokio::test(flavor = "current_thread")]
async fn a_task_runs_exactly_the_call_it_names() {
    let fx = fixture(Answer::Ok, None).await;
    let arguments = json!({"cmd": "list"});
    let done = task_with(&fx, "exact-call", arguments.clone()).await;
    let status = done.pointer("/result/status").and_then(Value::as_str);
    assert_eq!(status, Some("completed"), "{done}");
    let sent = fx.seen.lock().unwrap().clone();
    let [call] = sent.as_slice() else {
        panic!("wanted one backend call: {sent:?}");
    };
    assert_eq!(call["name"], "read", "{call}");
    assert_eq!(call["arguments"], arguments, "{call}");
}
