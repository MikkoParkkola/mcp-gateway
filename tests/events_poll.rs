// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/poll` through the shipped binary: the transport's checks and the
//! dispatcher's whole-answer judge, which hub rows never reach.
#![cfg(unix)]

#[path = "mik_7630_events/delivery.rs"]
#[allow(dead_code, reason = "shared helpers; each binary uses a subset")]
mod delivery;
#[path = "mik_7630_events/gateway.rs"]
#[allow(dead_code, reason = "shared harness; each binary uses a subset")]
mod gateway;
#[path = "mik_7630_events/receiver.rs"]
#[allow(dead_code, reason = "shared receiver; each binary uses a subset")]
mod receiver;

use std::time::Duration;

use delivery::{push, push_ref};
use gateway::{ALICE, EVENT, Gateway, config, error};
use serde_json::{Value, json};

/// Polls `cursor` until a page carries an event or 10 s pass; the last answer.
async fn poll_until_event(gw: &Gateway, cursor: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let answer = gw
            .rpc(
                Some(ALICE),
                "events/poll",
                json!({"name": EVENT, "cursor": cursor}),
            )
            .await;
        let some = answer["result"]["events"]
            .as_array()
            .is_some_and(|events| !events.is_empty());
        if some || tokio::time::Instant::now() > deadline {
            return answer;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A gateway with `firewall`, the catalogue loaded, and alice's head cursor.
async fn started(root: &std::path::Path, firewall: Value) -> (Gateway, String) {
    let mut cfg = config(root, &json!({}));
    if !firewall.is_null() {
        cfg["security"]["firewall"] = firewall;
    }
    let gw = Gateway::start(root, cfg).await;
    gw.event_names(Some(ALICE), Some(EVENT)).await;
    let head = gw
        .rpc(
            Some(ALICE),
            "events/poll",
            json!({"name": EVENT, "cursor": null}),
        )
        .await;
    let cursor = head["result"]["cursor"]
        .as_str()
        .unwrap_or_else(|| panic!("a head cursor: {head}"))
        .to_owned();
    (gw, cursor)
}

/// Redacting rules plus a blocking tenant verdict on `repo`.
fn redacting_block() -> Value {
    json!({
        "rules": [{"match": "*", "action": "warn"}],
        "tenant_guard": {"arg_keys": ["repo"], "cross_tenant_reads": "block"},
    })
}

/// POST `body` to the push route; the route must accept it.
async fn post(gw: &Gateway, delivery_id: &str, body: &Value) {
    let status = gw.webhook(delivery_id, body).await;
    assert!(
        (200..300).contains(&status),
        "inbound webhook answered {status}"
    );
}

/// A modern poll is served: a page with the occurrence and a cursor.
#[tokio::test]
async fn a_modern_poll_is_served() {
    let root = tempfile::tempdir().expect("root");
    let (gw, cursor) = started(root.path(), Value::Null).await;
    post(&gw, "d-p1", &push("o/r")).await;
    let page = poll_until_event(&gw, &cursor).await;
    let repo = &page["result"]["events"][0]["data"]["fields"]["repo"];
    assert_eq!(repo, "o/r", "{page}");
    assert!(page["result"]["cursor"].is_string(), "{page}");
}

/// A 2025-revision peer is not offered `events/poll`: -32601.
#[tokio::test]
async fn a_legacy_peer_is_not_offered_poll() {
    let root = tempfile::tempdir().expect("root");
    let (gw, _) = started(root.path(), Value::Null).await;
    let (_, session) = gw.legacy_initialize(ALICE).await;
    let params = json!({"name": EVENT, "cursor": null});
    let answer = gw.legacy_rpc(ALICE, &session, "events/poll", params).await;
    assert_eq!(error(&answer)["code"], -32601, "{answer}");
}

/// A page naming one tenant whose data also carries a redacted credential is
/// served with a cursor: the dispatcher's judge does not read the marker as
/// a second tenant, so the poller is never wedged on it.
#[tokio::test]
async fn a_redacted_credential_on_a_tenant_page_is_served() {
    // Built at run time: a GitHub token shape, 36 characters after the prefix.
    let token = format!("{}_{}", "ghp", "ab".repeat(18));
    let root = tempfile::tempdir().expect("root");
    let (gw, cursor) = started(root.path(), redacting_block()).await;
    // The whole `ref` is the token, so redaction leaves exactly the marker:
    // the string the whole-answer scan would read as an unread document.
    let body = push_ref("acme/r", &token);
    post(&gw, "d-p2", &body).await;
    let page = poll_until_event(&gw, &cursor).await;
    assert!(page.get("error").is_none(), "the page was refused: {page}");
    let event = &page["result"]["events"][0];
    assert_eq!(event["data"]["fields"]["repo"], "acme/r", "{page}");
    let marker = "[REDACTED:credential]";
    assert_eq!(
        event["data"]["fields"]["ref"], marker,
        "redacted whole: {page}"
    );
    let text = page.to_string();
    assert!(
        text.contains("REDACTED") && !text.contains(&token),
        "{page}"
    );
    assert!(page["result"]["cursor"].is_string(), "{page}");
}

/// Through the dispatcher, a cross-tenant occurrence stays withheld: after
/// the first tenant's occurrence, the second tenant's is never served, and
/// a later first-tenant occurrence (posted after it, so processed after it)
/// is the next one the caller sees.
#[tokio::test]
async fn a_cross_tenant_occurrence_stays_withheld() {
    let root = tempfile::tempdir().expect("root");
    let (gw, cursor) = started(root.path(), redacting_block()).await;
    post(&gw, "d-p3", &push("acme/r")).await;
    let first = poll_until_event(&gw, &cursor).await;
    let repo = &first["result"]["events"][0]["data"]["fields"]["repo"];
    assert_eq!(repo, "acme/r", "{first}");
    let next = first["result"]["cursor"]
        .as_str()
        .expect("cursor")
        .to_owned();
    post(&gw, "d-p4", &push("other/r")).await;
    post(&gw, "d-p5", &push_ref("acme/r", "later")).await;
    let second = poll_until_event(&gw, &next).await;
    let events = second["result"]["events"]
        .as_array()
        .unwrap_or_else(|| panic!("a page: {second}"));
    let refs: Vec<&Value> = events
        .iter()
        .map(|e| &e["data"]["fields"]["ref"])
        .collect();
    assert_eq!(refs, [&json!("later")], "other/r withheld: {second}");
}
