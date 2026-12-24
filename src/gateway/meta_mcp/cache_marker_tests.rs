// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A response served from a cache says so: the delivered result's own `_meta`
//! carries `io.mcp-gateway/cache` with the entry's age and, when the entry
//! belongs to one caller, the trace id of the call that stored it. The mark
//! sits beside the payload, so every row reads it from a delivered message,
//! inside a delivery cell, as a client would.

use super::*;

const MARKER: &str = "io.mcp-gateway/cache";

/// The marker on a delivered message, if any.
fn marker(response: &serde_json::Value) -> Option<&serde_json::Value> {
    response["result"]["_meta"].get(MARKER)
}

/// Every entry of the fixture's cache was stored `secs` earlier; returns how
/// many seconds it moved (none on a clock younger than that).
fn backdate(meta: &MetaMcp, secs: u64) -> u64 {
    meta.cache
        .as_deref()
        .expect("the fixture caches")
        .backdate_for_test(Duration::from_secs(secs))
        .as_secs()
}

/// An authenticated caller: the cache keys its entries on `who` alone.
fn named(who: &str) -> crate::gateway::meta_mcp::MetaMcpCallerContext<'_> {
    crate::gateway::meta_mcp::MetaMcpCallerContext {
        credential_principal: Some(who),
        authentication: crate::gateway::meta_mcp::Authentication::Authenticated,
        ..allow_all_ctx_named(Some(who), None)
    }
}

/// One `gateway_invoke` of `server:tool` under `ctx`, delivered in a cell of
/// its own: the message the caller receives.
async fn delivered(
    meta: &MetaMcp,
    (server, tool): (&str, &str),
    ctx: crate::gateway::meta_mcp::MetaMcpCallerContext<'_>,
) -> serde_json::Value {
    crate::gateway::delivery_facts::scope(async {
        let response = Box::pin(meta.handle_tools_call(
            RequestId::Number(1),
            "gateway_invoke",
            json!({"server": server, "tool": tool, "arguments": {}}),
            Some("session-1"),
            ctx,
        ))
        .await;
        serde_json::to_value(&response).expect("serialises")
    })
    .await
}

/// `docs:read` delivered to `ctx`.
async fn read(
    meta: &MetaMcp,
    ctx: crate::gateway::meta_mcp::MetaMcpCallerContext<'_>,
) -> serde_json::Value {
    delivered(meta, ("docs", "read"), ctx).await
}

/// The tool result a wrapped message holds as text, parsed. The text never
/// carries the marker.
fn tool_result(response: &serde_json::Value) -> serde_json::Value {
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("premise: a wrapped text answer: {response}"));
    assert!(!text.contains(MARKER), "the marker is in the text: {text}");
    serde_json::from_str(text).unwrap_or_else(|_| panic!("the text is JSON: {text}"))
}

/// The call id a wrapped message names.
fn trace_of(response: &serde_json::Value) -> String {
    tool_result(response)["_trace_id"]
        .as_str()
        .unwrap_or_else(|| panic!("premise: the answer names its call: {response}"))
        .to_owned()
}

/// The tool result less its call id, which differs on every call.
fn text_without_trace(response: &serde_json::Value) -> serde_json::Value {
    let mut tool = tool_result(response);
    if let Some(object) = tool.as_object_mut() {
        object.remove("_trace_id");
    }
    tool
}

/// c1b: a hit names its age and the call that stored it. Mutants: a constant
/// age; `stored_by` taken from the current call.
#[tokio::test]
async fn c1b_a_hit_names_its_age_and_the_call_that_stored_it() {
    let (meta, gates) = gateway(&["docs"]).await;
    let first = read(&meta, named("alice")).await;
    let stored = trace_of(&first);
    let moved = backdate(&meta, 30);
    let hit = read(&meta, named("alice")).await;
    assert_eq!(gates[0].reads(), 1, "premise: the second read is a hit");
    let mark = marker(&hit).unwrap_or_else(|| panic!("the hit carries no marker: {hit}"));
    let age = mark["age_secs"]
        .as_u64()
        .expect("age_secs is a whole number");
    assert!(
        (moved..=moved + 1).contains(&age),
        "age_secs {age}, want {moved}"
    );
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

/// `meta` with `docs:read` surfaced, so a client can call it by its own name.
fn surfaced(meta: MetaMcp) -> MetaMcp {
    meta.with_surfaced_tools(vec![crate::config::SurfacedToolConfig {
        server: "docs".to_owned(),
        tool: "read".to_owned(),
    }])
}

/// `read` called by its own name as alice (the native shape: the result is
/// the tool result itself), delivered in a cell of its own.
async fn read_by_name(meta: &MetaMcp) -> serde_json::Value {
    crate::gateway::delivery_facts::scope(async {
        let response = Box::pin(meta.handle_tools_call(
            RequestId::Number(3),
            "read",
            json!({}),
            Some("session-1"),
            named("alice"),
        ))
        .await;
        serde_json::to_value(&response).expect("serialises")
    })
    .await
}

/// n1: a direct caller's cached hit says so too: age and storing call on
/// the delivered result. Mutant: only the wrapped shape marked.
#[tokio::test]
async fn n1_a_hit_by_name_names_its_age_and_storing_call() {
    let (meta, gates) = gateway(&["docs"]).await;
    let meta = surfaced(meta);
    let live = read_by_name(&meta).await;
    assert!(marker(&live).is_none(), "a live answer is marked: {live}");
    let stored = live["result"]["_trace_id"].clone();
    assert!(
        stored.is_string(),
        "premise: the answer names its call: {live}"
    );
    let moved = backdate(&meta, 30);
    let hit = read_by_name(&meta).await;
    assert_eq!(gates[0].reads(), 1, "premise: the second read is a hit");
    let mark = marker(&hit).unwrap_or_else(|| panic!("the hit carries no marker: {hit}"));
    let age = mark["age_secs"].as_u64().unwrap_or(u64::MAX);
    assert!(
        (moved..=moved + 1).contains(&age),
        "age_secs {age}, want {moved}"
    );
    assert_eq!(
        mark["stored_by"], stored,
        "stored_by names the storing call"
    );
}

/// n2: a direct caller's answer whose `_meta` the backend sent as a
/// non-object is left as sent and unmarked. Mutant: the backend's `_meta`
/// overwritten.
#[tokio::test]
async fn n2_an_odd_meta_by_name_is_left_as_sent() {
    let (meta, gates) = gateway(&["docs"]).await;
    *gates[0].meta.lock() = Some(json!("odd"));
    let meta = surfaced(meta);
    let _ = read_by_name(&meta).await;
    let hit = read_by_name(&meta).await;
    assert_eq!(gates[0].reads(), 1, "premise: the second read is a hit");
    assert_eq!(hit["result"]["_meta"], json!("odd"), "{hit}");
}

/// g1: a chain of two cached steps stored by two calls at different times is
/// marked with the older entry's age and names no storing call, since the
/// answer has two. Mutants: the younger age kept; one step's trace id kept.
#[tokio::test]
async fn g1_two_cached_steps_give_the_older_age_and_no_storing_call() {
    let (meta, gates) = gateway(&["docs"]).await;
    let meta = meta.with_code_mode(true);
    let first = json!({"tool": "docs:read", "arguments": {}});
    let second = json!({"tool": "docs:read", "arguments": {"q": 1}});
    let _ = chain(&meta, json!([first.clone()])).await;
    let moved = backdate(&meta, 30);
    let _ = chain(&meta, json!([second.clone()])).await;
    let response = chain(&meta, json!([first, second])).await;
    assert_eq!(gates[0].reads(), 2, "premise: both steps were hits");
    let mark =
        marker(&response).unwrap_or_else(|| panic!("the chain carries no marker: {response}"));
    let age = mark["age_secs"].as_u64().unwrap_or(u64::MAX);
    assert!(
        (moved..=moved + 1).contains(&age),
        "age_secs {age}, want the older {moved}"
    );
    assert!(
        mark.get("stored_by").is_none(),
        "a two-entry answer named one storing call: {response}"
    );
}

/// c4: an answer from the backend carries no marker. Mutant: every answer
/// marked.
#[tokio::test]
async fn c4_a_live_answer_carries_no_marker() {
    let (meta, gates) = gateway(&["docs"]).await;
    let live = read(&meta, named("alice")).await;
    assert_eq!(gates[0].reads(), 1, "premise: the read reached the backend");
    assert!(marker(&live).is_none(), "a live answer is marked: {live}");
}

/// c5: an entry callers without a credential share names no storing call,
/// so one caller's trace id never reaches another. Mutant: `stored_by`
/// recorded for a shared key.
#[tokio::test]
async fn c5_a_shared_entry_names_no_storing_call() {
    let (meta, gates) = gateway(&["docs"]).await;
    let _ = read(&meta, allow_all_ctx_named(Some("alice"), None)).await;
    let hit = read(&meta, allow_all_ctx_named(Some("bob"), None)).await;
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
/// cached; the hit carries the gateway's. Mutant: the member missing from the
/// reserved-member table, or allowed to a backend.
#[tokio::test]
async fn c2_a_backend_supplied_marker_is_removed() {
    let (meta, gates) = gateway(&["docs"]).await;
    *gates[0].meta.lock() = Some(json!({(MARKER): {"age_secs": 9999, "stored_by": "forged"}}));
    let live = read(&meta, named("alice")).await;
    assert!(
        marker(&live).is_none(),
        "the backend's marker was delivered: {live}"
    );
    let stored = trace_of(&live);
    let hit = read(&meta, named("alice")).await;
    assert_eq!(gates[0].reads(), 1, "premise: the second read is a hit");
    let mark = marker(&hit).unwrap_or_else(|| panic!("the hit carries no marker: {hit}"));
    assert_eq!(
        mark["stored_by"],
        json!(stored),
        "the hit carries the backend's copy"
    );
}

/// A hit of a backend whose answers carry `backend_meta`: the hit is marked
/// in the result's own `_meta`, and its text equals the live answer's.
async fn hit_keeps_the_live_text(backend_meta: serde_json::Value) -> serde_json::Value {
    let (meta, gates) = gateway(&["docs"]).await;
    *gates[0].meta.lock() = Some(backend_meta);
    let live = read(&meta, named("alice")).await;
    let hit = read(&meta, named("alice")).await;
    assert_eq!(gates[0].reads(), 1, "premise: the second read is a hit");
    assert!(marker(&hit).is_some(), "the hit carries no marker: {hit}");
    let text = text_without_trace(&live);
    assert_eq!(
        text_without_trace(&hit),
        text,
        "the hit's text differs from the live answer's"
    );
    text
}

/// c1: the backend's own `_meta` member stays in the text, as in a live
/// answer. Mutants: the marker written into the payload; the backend's
/// `_meta` replaced.
#[tokio::test]
async fn c1_a_wrapped_hit_keeps_the_live_text() {
    let text = hit_keeps_the_live_text(json!({"example.com/note": "kept"})).await;
    assert_eq!(
        text["_meta"]["example.com/note"],
        json!("kept"),
        "premise: the backend's own member is in the text: {text}"
    );
}

/// c1e: an empty `_meta` from the backend stays an empty `_meta` in the text.
/// Mutant: the marker written into the payload's `_meta`.
#[tokio::test]
async fn c1e_an_empty_backend_meta_stays_as_sent() {
    let text = hit_keeps_the_live_text(json!({})).await;
    assert_eq!(text["_meta"], json!({}), "{text}");
}

/// c1o: a backend `_meta` that is not an object does not stop the mark,
/// which is the gateway's own result object's. Mutant: the mark skipped when
/// the payload's `_meta` is odd.
#[tokio::test]
async fn c1o_an_odd_backend_meta_does_not_stop_the_mark() {
    let text = hit_keeps_the_live_text(json!("odd")).await;
    assert_eq!(text["_meta"], json!("odd"), "{text}");
}

/// The provenance receipt's cache outcome a wrapped message carries.
fn receipt(response: &serde_json::Value) -> Option<String> {
    response
        .pointer("/result/_meta/provenance/receipt/cache")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
}

/// c3: bob has no response-cache entry of his own, but the capability's key
/// (no identity) is the one alice's call stored, so the executor answers: the
/// answer is marked, names no storing call, its receipt says Hit, and the
/// response cache does not store it again. Mutants: an inner hit unmarked;
/// its receipt left Miss; the outer store restarting the entry's age.
#[tokio::test]
async fn c3_an_inner_hit_is_marked_and_not_stored_again() {
    let (mut meta, _) = gateway(&[]).await;
    meta.enable_provenance_stamping(crate::attestation::BnautAttestationSigner::new(
        b"c3-key".to_vec(),
        "c3",
    ));
    let (hits, _) = super::capability::capability_pair(&meta).await;
    let lookup = ("capabilities", "lookup");
    let live = delivered(&meta, lookup, named("alice")).await;
    assert!(marker(&live).is_none(), "a live answer is marked: {live}");
    assert_eq!(receipt(&live).as_deref(), Some("miss"), "{live}");
    let outer = meta.cache.as_deref().expect("the fixture caches");
    let stored = outer.stats().size;
    let hit = delivered(&meta, lookup, named("bob")).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "premise: an inner hit");
    assert_eq!(receipt(&hit).as_deref(), Some("hit"), "{hit}");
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
    let lookup = ("capabilities", "lookup");
    let _ = delivered(&meta, lookup, named("alice")).await;
    let hit = delivered(&meta, lookup, named("alice")).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "premise: an inner hit");
    let mark = marker(&hit).unwrap_or_else(|| panic!("the inner hit is not marked: {hit}"));
    assert!(mark["age_secs"].is_u64(), "no age: {hit}");
    assert!(
        mark.get("stored_by").is_none(),
        "a shared inner entry named its storing call: {hit}"
    );
}

/// One `gateway_execute` chain of `steps` as alice, delivered in a cell of
/// its own: the message the caller receives.
async fn chain(meta: &MetaMcp, steps: serde_json::Value) -> serde_json::Value {
    crate::gateway::delivery_facts::scope(async {
        let response = Box::pin(meta.handle_tools_call(
            RequestId::Number(2),
            "gateway_execute",
            json!({"chain": steps}),
            Some("session-1"),
            named("alice"),
        ))
        .await;
        serde_json::to_value(&response).expect("serialises")
    })
    .await
}

/// A real composite with two steps: a capability whose own cache answers
/// (bob stored it; alice has no response-cache entry), and a fresh read, in
/// the order `fresh_first` says. The client's message is marked whatever the
/// order, each step's receipt is its own, and the fresh step is stored.
async fn hit_and_fresh_in_one_message(fresh_first: bool) {
    let (mut meta, gates) = gateway(&["docs"]).await;
    meta.enable_provenance_stamping(crate::attestation::BnautAttestationSigner::new(
        b"order-key".to_vec(),
        "order",
    ));
    let meta = meta.with_code_mode(true);
    let (hits, _) = super::capability::capability_pair(&meta).await;
    let _ = delivered(&meta, ("capabilities", "lookup"), named("bob")).await;
    let cached = json!({"tool": "capabilities:lookup", "arguments": {}});
    let fresh = json!({"tool": "docs:read", "arguments": {"q": 1}});
    let steps = if fresh_first {
        json!([fresh, cached])
    } else {
        json!([cached, fresh])
    };
    let response = chain(&meta, steps).await;
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "premise: the lookup was a hit"
    );
    assert_eq!(gates[0].reads(), 1, "premise: the read reached the backend");
    assert!(
        marker(&response).is_some(),
        "a message with a cached step is not marked: {response}"
    );
    let text = tool_result(&response);
    let receipt_of = |at: usize| {
        text.pointer(&format!(
            "/results/{at}/result/_meta/provenance/receipt/cache"
        ))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
    };
    let (hit, miss) = (Some("hit".to_owned()), Some("miss".to_owned()));
    let want = if fresh_first {
        [miss, hit]
    } else {
        [hit, miss]
    };
    assert_eq!([receipt_of(0), receipt_of(1)], want, "{text}");
    let _ = meta
        .invoke_tool(
            &json!({"server": "docs", "tool": "read", "arguments": {"q": 1}}),
            Some("session-1"),
            &named("alice"),
        )
        .await;
    assert_eq!(gates[0].reads(), 1, "the fresh step was not stored");
}

/// o1: a hit, then a fresh step. Mutants: the store skipped for the whole
/// message; the fresh step's receipt taken from the message.
#[tokio::test]
async fn o1_a_hit_then_a_fresh_step() {
    hit_and_fresh_in_one_message(false).await;
}

/// o2: a fresh step, then a hit. Mutant: a later hit not reaching the
/// message's mark.
#[tokio::test]
async fn o2_a_fresh_step_then_a_hit() {
    hit_and_fresh_in_one_message(true).await;
}

/// r1: a keyed call served from the cache is marked; the same key again is
/// replayed from the idempotency store, unmarked, as the docs say. Mutant: a
/// replay marked from a fact of an earlier delivery.
#[tokio::test]
async fn r1_a_keyed_replay_of_a_hit_carries_no_marker() {
    let (mut meta, gates) = gateway(&["docs"]).await;
    meta.enable_idempotency(
        Arc::new(crate::idempotency::IdempotencyCache::new()),
        Duration::from_secs(300),
    );
    let _ = read(&meta, named("alice")).await;
    let retry = crate::protocol::mrtr::RetryFields {
        idempotency_key: Some("r1-key".to_owned()),
        ..crate::protocol::mrtr::RetryFields::default()
    };
    let keyed = || crate::gateway::meta_mcp::MetaMcpCallerContext {
        retry: &retry,
        ..named("alice")
    };
    let first = read(&meta, keyed()).await;
    assert!(
        marker(&first).is_some(),
        "premise: the keyed call is a marked hit: {first}"
    );
    let again = read(&meta, keyed()).await;
    assert_eq!(
        gates[0].reads(),
        1,
        "premise: no keyed call reached the backend"
    );
    assert!(
        marker(&again).is_none(),
        "the replay carries the marker: {again}"
    );
}
