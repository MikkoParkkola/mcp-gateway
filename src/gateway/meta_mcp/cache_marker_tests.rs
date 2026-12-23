// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A response served from the gateway's cache says so: its `_meta` carries
//! `io.mcp-gateway/cache` with the entry's age and, when the entry belongs to
//! one caller, the trace id of the call that stored it.

use super::*;

const MARKER: &str = "io.mcp-gateway/cache";

fn marker(answer: &serde_json::Value) -> Option<&serde_json::Value> {
    answer.get("_meta").and_then(|meta| meta.get(MARKER))
}

/// Every entry of the fixture's cache was stored `secs` earlier.
fn backdate(meta: &MetaMcp, secs: u64) {
    meta.cache
        .as_deref()
        .expect("the fixture caches")
        .backdate_for_test(Duration::from_secs(secs));
}

/// An authenticated caller: the cache keys its entries on `who` alone.
fn named(who: &str) -> crate::gateway::meta_mcp::MetaMcpCallerContext<'_> {
    crate::gateway::meta_mcp::MetaMcpCallerContext {
        credential_principal: Some(who),
        authentication: crate::gateway::meta_mcp::Authentication::Authenticated,
        ..allow_all_ctx_named(Some(who), None)
    }
}

/// `docs:read` under `ctx`; the answer the caller receives.
async fn read_with(
    meta: &MetaMcp,
    ctx: &crate::gateway::meta_mcp::MetaMcpCallerContext<'_>,
) -> serde_json::Value {
    meta.invoke_tool(
        &json!({"server": "docs", "tool": "read", "arguments": {}}),
        Some("session-1"),
        ctx,
    )
    .await
    .expect("the read is answered")
}

/// The answer's own trace id.
fn trace_of(answer: &serde_json::Value) -> String {
    answer["_trace_id"]
        .as_str()
        .unwrap_or_else(|| panic!("premise: the answer names its call: {answer}"))
        .to_owned()
}

/// c1b: a hit names its age and the call that stored it. Mutants: a constant
/// age; `stored_by` taken from the current call.
#[tokio::test]
async fn c1b_a_hit_names_its_age_and_the_call_that_stored_it() {
    let (meta, gates) = gateway(&["docs"]).await;
    let alice = named("alice");
    let first = read_with(&meta, &alice).await;
    let stored = trace_of(&first);
    backdate(&meta, 30);
    let hit = read_with(&meta, &alice).await;
    assert_eq!(gates[0].reads(), 1, "premise: the second read is a hit");
    let mark = marker(&hit).unwrap_or_else(|| panic!("the hit carries no marker: {hit}"));
    let age = mark["age_secs"]
        .as_u64()
        .expect("age_secs is a whole number");
    assert!((30..=31).contains(&age), "age_secs {age}, want 30");
    assert_eq!(
        mark["stored_by"],
        json!(stored),
        "stored_by names the storing call"
    );
    assert_ne!(
        mark["stored_by"],
        json!(trace_of(&hit)),
        "stored_by is the current call"
    );
}

/// c4: an answer from the backend carries no marker. Mutant: stamped on
/// every answer.
#[tokio::test]
async fn c4_a_live_answer_carries_no_marker() {
    let (meta, gates) = gateway(&["docs"]).await;
    let live = read_with(&meta, &named("alice")).await;
    assert_eq!(gates[0].reads(), 1, "premise: the read reached the backend");
    assert!(marker(&live).is_none(), "a live answer is marked: {live}");
}

/// c5: an entry callers without a credential share names no storing call, so
/// one caller's trace id never reaches another; a named caller's own hit
/// does. Mutant: `stored_by` recorded for a shared key.
#[tokio::test]
async fn c5_a_shared_entry_names_no_storing_call() {
    let (meta, gates) = gateway(&["docs"]).await;
    let _ = read_with(&meta, &allow_all_ctx_named(Some("alice"), None)).await;
    let hit = read_with(&meta, &allow_all_ctx_named(Some("bob"), None)).await;
    assert_eq!(gates[0].reads(), 1, "premise: bob's read is alice's entry");
    let mark = marker(&hit).unwrap_or_else(|| panic!("the hit carries no marker: {hit}"));
    assert!(
        mark["age_secs"].is_u64(),
        "the shared hit has no age: {hit}"
    );
    assert!(
        mark.get("stored_by").is_none(),
        "a shared entry named its storing call: {hit}"
    );
}

/// c2: a backend's own copy of the member never reaches the caller, live or
/// cached; the hit carries the gateway's. Mutant: the member missing from
/// the reserved-member table, or allowed to a backend.
#[tokio::test]
async fn c2_a_backend_supplied_marker_is_removed() {
    let (meta, gates) = gateway(&["docs"]).await;
    *gates[0].forge.lock() = true;
    let alice = named("alice");
    let live = read_with(&meta, &alice).await;
    assert!(
        marker(&live).is_none(),
        "the backend's marker was delivered: {live}"
    );
    let stored = trace_of(&live);
    let hit = read_with(&meta, &alice).await;
    assert_eq!(gates[0].reads(), 1, "premise: the second read is a hit");
    let mark = marker(&hit).unwrap_or_else(|| panic!("the hit carries no marker: {hit}"));
    assert_eq!(
        mark["stored_by"],
        json!(stored),
        "the hit carries the backend's copy"
    );
}
