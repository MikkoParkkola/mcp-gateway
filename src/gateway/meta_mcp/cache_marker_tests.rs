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
    *gates[0].meta.lock() = Some(json!({(MARKER): {"age_secs": 9999, "stored_by": "forged"}}));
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

/// One `gateway_invoke` of `docs:read` as alice, as the JSON she receives.
async fn wrapped_read(meta: &MetaMcp, id: i64) -> serde_json::Value {
    let response = Box::pin(meta.handle_tools_call(
        RequestId::Number(id),
        "gateway_invoke",
        json!({"server": "docs", "tool": "read", "arguments": {}}),
        Some("session-1"),
        named("alice"),
    ))
    .await;
    serde_json::to_value(&response).expect("serialises")
}

/// The tool result a wrapped answer holds as text, parsed, less the current
/// call's id, which differs on every call.
fn wrapped_text(response: &serde_json::Value) -> serde_json::Value {
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("premise: a wrapped text answer: {response}"));
    assert!(!text.contains(MARKER), "the marker is in the text: {text}");
    let mut tool: serde_json::Value =
        serde_json::from_str(text).unwrap_or_else(|_| panic!("the text is JSON: {text}"));
    if let Some(object) = tool.as_object_mut() {
        object.remove("_trace_id");
    }
    tool
}

/// c1: in the wrapped shape the marker sits in the result's `_meta`, never in
/// the text, and the hit's text equals the live answer's, the backend's own
/// `_meta` member included. Mutants: the member left in the text; the
/// backend's `_meta` replaced.
#[tokio::test]
async fn c1_a_wrapped_hit_keeps_the_live_text() {
    let (meta, gates) = gateway(&["docs"]).await;
    *gates[0].meta.lock() = Some(json!({"example.com/note": "kept"}));
    let live = wrapped_read(&meta, 1).await;
    let hit = wrapped_read(&meta, 2).await;
    assert_eq!(gates[0].reads(), 1, "premise: the second read is a hit");
    assert!(
        hit["result"]["_meta"].get(MARKER).is_some(),
        "the wrapped hit carries no marker: {hit}"
    );
    let text = wrapped_text(&live);
    assert_eq!(
        text["_meta"]["example.com/note"],
        json!("kept"),
        "premise: the backend's own member is in the text: {text}"
    );
    assert_eq!(
        wrapped_text(&hit),
        text,
        "the hit's text differs from the live answer's"
    );
}

/// `capabilities:lookup` as the authenticated caller `who`.
async fn lookup(meta: &MetaMcp, who: &str) -> serde_json::Value {
    meta.invoke_tool(
        &json!({"server": "capabilities", "tool": "lookup", "arguments": {}}),
        Some("session-1"),
        &named(who),
    )
    .await
    .expect("the lookup is answered")
}

/// c3: bob has no response-cache entry of his own, but the capability's key
/// (no identity) is the one alice's call stored, so the executor answers: the
/// answer is marked, names no storing call, and the response cache does not
/// store it again. Mutants: an inner hit left unmarked; the outer store
/// restarting the entry's age.
#[tokio::test]
async fn c3_an_inner_hit_is_marked_and_not_stored_again() {
    let (meta, _) = gateway(&[]).await;
    let (hits, _) = super::capability::capability_pair(&meta).await;
    let live = lookup(&meta, "alice").await;
    assert!(marker(&live).is_none(), "a live answer is marked: {live}");
    let outer = meta.cache.as_deref().expect("the fixture caches");
    let stored = outer.stats().size;
    let hit = lookup(&meta, "bob").await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "premise: an inner hit");
    let mark = marker(&hit).unwrap_or_else(|| panic!("the inner hit is not marked: {hit}"));
    assert!(mark["age_secs"].is_u64(), "no age: {hit}");
    assert!(
        mark.get("stored_by").is_none(),
        "a shared inner entry named its storing call: {hit}"
    );
    assert_eq!(
        outer.stats().size,
        stored,
        "the response cache stored the inner hit again"
    );
}

/// c7: with no response cache, the second lookup can only be the executor's
/// hit; its entry is shared, so it has an age and no storing call. Mutant:
/// only outer hits marked.
#[tokio::test]
async fn c7_an_inner_hit_with_no_outer_cache_is_marked() {
    let meta = super::capability::without_response_cache();
    let (hits, _) = super::capability::capability_pair(&meta).await;
    let _ = lookup(&meta, "alice").await;
    let hit = lookup(&meta, "alice").await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "premise: an inner hit");
    let mark = marker(&hit).unwrap_or_else(|| panic!("the inner hit is not marked: {hit}"));
    assert!(mark["age_secs"].is_u64(), "no age: {hit}");
    assert!(
        mark.get("stored_by").is_none(),
        "a shared inner entry named its storing call: {hit}"
    );
}
