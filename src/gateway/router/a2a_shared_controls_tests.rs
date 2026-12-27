// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A call to an A2A agent passes the same spend budget, audit log and relay
//! detection as a call to an MCP backend, on the direct route
//! (`/mcp/alpha-a2a`) and through `gateway_invoke` on `/mcp`. The MCP twins
//! are in `direct_guards_tests.rs`, `direct_effect_tests.rs` and
//! `collusion_direct_tests.rs`. Each row counts what reached the agent.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use super::direct_guards_fixture::{
    Answer, Fx, fixture_logged, fixture_relayed, keep_every_kgram_next, post_direct,
    post_meta_invoke,
};
use super::direct_guards_fixture_a2a::{A2A_BACKEND, A2aAnswer, register_a2a};
use crate::gateway::meta_mcp::grant_audit_fixture::{entries, logger};
use crate::security::audit::AuditFailurePolicy;

/// Backend prose past the relay detector's 48-character floor.
const PROSE: &str =
    "Harbour dues for the winter quarter rise by four percent across every berth class.";

/// The caller's own words, about as long as [`PROSE`]: a detector that refused
/// every long text would refuse them too.
const OWN_PROSE: &str =
    "Please book the smallest meeting room on Thursday, with tea and cake for nine guests.";

/// The route a call takes.
#[derive(Clone, Copy)]
enum Route {
    /// `/mcp/{backend}`.
    Direct,
    /// `gateway_invoke` on `/mcp`.
    Meta,
}

/// One call of `tool` on `backend` as `key`.
async fn call(
    fx: &Fx,
    route: Route,
    key: &str,
    (backend, tool): (&str, &str),
    args: Value,
) -> Value {
    let (_, body) = match route {
        Route::Direct => post_direct(fx, backend, key, tool, args, None, None).await,
        Route::Meta => post_meta_invoke(fx, key, backend, tool, args, None, None).await,
    };
    body
}

/// One `send_message` carrying `text` to the agent, as `key`.
async fn message(fx: &Fx, route: Route, key: &str, text: &str) -> Value {
    let target = (A2A_BACKEND, "send_message");
    call(fx, route, key, target, json!({ "message": text })).await
}

/// Limit 2.5 at 1.0 a message: two messages reach the agent and are charged
/// to the key, the third is refused before it is sent.
#[cfg(feature = "cost-governance")]
async fn draws_on_the_key_budget(route: Route) {
    use super::direct_guards_tests::{budget_fixture, key_spend};
    let (bodies, sends, spent) = crate::test_day::same_utc_day_async(|| async move {
        let fx = budget_fixture(Answer::Ok, 2.5).await;
        let sends = register_a2a(&fx, A2aAnswer::Text("ok"), None).await;
        let mut bodies = Vec::new();
        for _ in 0..3 {
            bodies.push(message(&fx, route, "k-budget", "hi").await);
        }
        (bodies, sends.load(Ordering::SeqCst), key_spend(&fx))
    })
    .await;
    for body in &bodies[..2] {
        assert!(body.get("result").is_some(), "{body}");
    }
    assert_eq!(
        bodies[2]["error"]["code"], -32003,
        "a message past the budget was not refused: {}",
        bodies[2]
    );
    assert_eq!(sends, 2, "messages that reached the agent");
    assert!((spent - 2.0).abs() < 1e-9, "charged {spent}");
}

#[cfg(feature = "cost-governance")]
#[tokio::test]
async fn a_direct_a2a_call_draws_on_the_key_budget() {
    draws_on_the_key_budget(Route::Direct).await;
}

#[cfg(feature = "cost-governance")]
#[tokio::test]
async fn an_invoked_a2a_call_draws_on_the_key_budget() {
    draws_on_the_key_budget(Route::Meta).await;
}

/// One message to the agent leaves one invocation record that names the
/// agent and its tool and carries both hashes.
async fn leaves_its_audit_record(route: Route) {
    let dir = crate::test_dir_keep::kept_tempdir();
    let log = logger(&dir, AuditFailurePolicy::FailClosed);
    let fx = Box::pin(fixture_logged(Answer::Ok, Arc::clone(&log), |mut meta| {
        meta.enable_transparency_log(log);
        meta
    }))
    .await;
    let sends = register_a2a(&fx, A2aAnswer::Text("ok"), None).await;
    let body = message(&fx, route, "k-std", "hi").await;
    assert!(body.get("result").is_some(), "{body}");
    assert_eq!(sends.load(Ordering::SeqCst), 1, "{body}");
    let records: Vec<Value> = entries(&dir)
        .into_iter()
        .filter(|e| e["server"] == A2A_BACKEND && e["event"] != "response_delivery_attempt")
        .collect();
    assert_eq!(
        records.len(),
        1,
        "invocation records of the agent's call: {records:?}"
    );
    let record = &records[0];
    assert_eq!(record["tool"], "send_message", "{record}");
    assert!(record["request_hash"].is_string(), "{record}");
    assert!(record["response_hash"].is_string(), "{record}");
}

#[tokio::test]
async fn a_direct_a2a_call_leaves_its_audit_record() {
    leaves_its_audit_record(Route::Direct).await;
}

#[tokio::test]
async fn an_invoked_a2a_call_leaves_its_audit_record() {
    leaves_its_audit_record(Route::Meta).await;
}

/// Text one caller read from a backend is refused when another caller sends
/// it on to the agent; that caller's own words reach the agent.
async fn refuses_a_relay(route: Route) {
    // The verdict must not depend on the per-process hash key.
    keep_every_kgram_next();
    let fx = fixture_relayed(Answer::Text(PROSE)).await;
    let sends = register_a2a(&fx, A2aAnswer::Text("ok"), None).await;
    let read = call(&fx, route, "k-std", ("alpha", "read"), json!({})).await;
    assert!(
        read.to_string().contains(PROSE),
        "premise: k-std was delivered the text: {read}"
    );
    let own = message(&fx, route, "k-budget", OWN_PROSE).await;
    assert!(own.get("result").is_some(), "{own}");
    assert_eq!(sends.load(Ordering::SeqCst), 1, "{own}");

    let relayed = message(&fx, route, "k-budget", PROSE).await;
    assert_eq!(
        relayed["error"]["code"], -32002,
        "the relay was not refused: {relayed}"
    );
    assert_eq!(
        sends.load(Ordering::SeqCst),
        1,
        "the relayed text reached the agent: {relayed}"
    );
}

/// The other way round: text the agent answered one caller is refused when
/// another caller sends it on to a backend; that caller's own words pass.
async fn refuses_a_relay_of_the_agents_answer(route: Route) {
    keep_every_kgram_next();
    let fx = fixture_relayed(Answer::Ok).await;
    let sends = register_a2a(&fx, A2aAnswer::Text(PROSE), None).await;
    let read = message(&fx, route, "k-std", "hi").await;
    assert!(
        read.to_string().contains(PROSE),
        "premise: k-std was delivered the agent's text: {read}"
    );
    let reached_alpha = || fx.calls.load(Ordering::SeqCst) - sends.load(Ordering::SeqCst);
    let send = |text: &str| {
        let args = json!({ "cmd": text });
        call(&fx, route, "k-budget", ("alpha", "read"), args)
    };
    let own = send(OWN_PROSE).await;
    assert!(own.get("result").is_some(), "{own}");
    assert_eq!(reached_alpha(), 1, "{own}");

    let relayed = send(PROSE).await;
    assert_eq!(
        relayed["error"]["code"], -32002,
        "the relay was not refused: {relayed}"
    );
    assert_eq!(
        reached_alpha(),
        1,
        "the agent's text reached the backend: {relayed}"
    );
}

#[tokio::test]
async fn a_direct_relay_of_an_a2a_agents_answer_is_refused() {
    refuses_a_relay_of_the_agents_answer(Route::Direct).await;
}

#[tokio::test]
async fn an_invoked_relay_of_an_a2a_agents_answer_is_refused() {
    refuses_a_relay_of_the_agents_answer(Route::Meta).await;
}

#[tokio::test]
async fn a_direct_relay_to_an_a2a_agent_is_refused() {
    refuses_a_relay(Route::Direct).await;
}

#[tokio::test]
async fn an_invoked_relay_to_an_a2a_agent_is_refused() {
    refuses_a_relay(Route::Meta).await;
}
