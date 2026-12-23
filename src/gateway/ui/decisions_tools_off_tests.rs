// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A changed item says its tool is off only while the catalogue serves nothing
//! from that file. A record by itself refuses no call: a call is dispatched
//! from the catalogue, and nothing on that path reads the records.

use super::lock::{Bench, CHANGED, cap, of_kind};
use super::*;

/// The changed item for `a.yaml` once the list holds one.
async fn changed_item(bench: &Bench) -> Value {
    let body = bench.listed(CHANGED).await;
    let items = of_kind(&body, CHANGED);
    assert_eq!(items.len(), 1, "{body}");
    items[0].clone()
}

/// What a real call of `approved` does: `true` when the catalogue dispatches
/// it, whatever the outbound request then answers (the host is under
/// `.invalid`, a name that never resolves); `false` when the catalogue refuses
/// it with no capability found.
async fn call_goes_through(bench: &Bench) -> bool {
    match bench
        .backend
        .call_tool("approved", serde_json::json!({}))
        .await
    {
        Err(e) => !e.to_string().contains("Capability not found"),
        Ok(_) => true,
    }
}

/// A scan under a lock in force records an edit and unloads nothing: the
/// approved definition is still served, so the item does not say it is off.
#[tokio::test]
async fn a_changed_item_whose_tool_is_still_served_does_not_say_it_is_off() {
    let bench = Bench::start(&[], &[]).await;
    std::fs::write(bench.file("a.yaml"), cap("approved", "edited")).expect("edit");
    bench.backend.detect_rug_pulls().await;
    assert!(
        bench.backend.has_capability("approved"),
        "the scan unloads nothing"
    );
    assert!(call_goes_through(&bench).await, "a call still goes through");
    let item = changed_item(&bench).await;
    assert_eq!(item["tools_off"], 0, "{item}");
    assert!(item["off_since"].is_null(), "{item}");
}

/// After the reload that holds the edit back, nothing is served from the
/// file: the item says its tool is off.
#[tokio::test]
async fn a_changed_item_whose_tool_is_held_back_says_it_is_off() {
    let bench = Bench::start(&[], &[]).await;
    std::fs::write(bench.file("a.yaml"), cap("approved", "edited")).expect("edit");
    bench.backend.detect_rug_pulls().await;
    bench.backend.reload().await.expect("reloads");
    assert!(
        !bench.backend.has_capability("approved"),
        "the reload holds it back"
    );
    assert!(!call_goes_through(&bench).await, "a call is refused");
    let item = changed_item(&bench).await;
    assert_eq!(item["tools_off"], 1, "{item}");
    assert!(item["off_since"].is_string(), "{item}");
}
