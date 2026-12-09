// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! SEP-3415 Error Handling: each events refusal answers the extension's own
//! code, -32023..-32027, with the name the table gives it.

#![cfg_attr(
    test,
    allow(
        clippy::disallowed_methods,
        reason = "test code stamps a stored row with the host clock"
    )
)]
use std::sync::Arc;

use serde_json::{Value, json};

use super::{NAME, Probe, caller, seed_verified, services, url, whsec};
use crate::events::EventsHub;
use crate::events::outbox::EndedRow;

/// A started hub on `dir` under `config`, offering the probe's event.
fn hub(dir: &std::path::Path, config: &crate::config::EventsConfig) -> Arc<EventsHub> {
    let hub = EventsHub::open(config, dir).expect("hub");
    hub.register_source(Arc::new(Probe::default()));
    let _ = hub.runtime.services.set(Arc::new(services()));
    hub
}

/// A webhook delivery to `callback`.
fn webhook(callback: &str) -> Value {
    json!({"mode": "webhook", "url": callback, "secret": whsec()})
}

/// The code and name `caller`'s subscribe to `name` is refused with.
async fn refused(
    hub: &Arc<EventsHub>,
    caller: &crate::events::Caller,
    name: &str,
    delivery: Value,
) -> (i32, &'static str) {
    let params = json!({"name": name, "arguments": {"k": "v"}, "delivery": delivery});
    let error = hub
        .subscribe(caller, Some(&params))
        .await
        .expect_err("the subscribe is refused");
    (error.code, error.message)
}

#[tokio::test]
async fn sep3415_an_unknown_event_is_not_found_32023() {
    let dir = tempfile::tempdir().expect("dir");
    let hub = hub(dir.path(), &crate::config::EventsConfig::default());
    let answer = refused(&hub, &caller("p"), "no.such.event", webhook(&url("p"))).await;
    assert_eq!(answer, (-32023, "NotFound"));
}

#[tokio::test]
async fn sep3415_no_principal_is_forbidden_32024() {
    let dir = tempfile::tempdir().expect("dir");
    let hub = hub(dir.path(), &crate::config::EventsConfig::default());
    let mut anonymous = caller("p");
    anonymous.principal = None;
    let answer = refused(&hub, &anonymous, NAME, webhook(&url("p"))).await;
    assert_eq!(answer, (-32024, "Forbidden"));
}

#[tokio::test]
async fn sep3415_a_full_cap_is_resource_exhausted_32025() {
    let dir = tempfile::tempdir().expect("dir");
    let config = crate::config::EventsConfig {
        max_subscriptions_per_principal: 1,
        ..crate::config::EventsConfig::default()
    };
    let hub = hub(dir.path(), &config);
    // The seeded row takes the principal's one slot.
    seed_verified(&hub, &config, "p");
    let answer = refused(&hub, &caller("p"), NAME, webhook(&url("p"))).await;
    assert_eq!(answer, (-32025, "ResourceExhausted"));
}

#[tokio::test]
async fn sep3415_a_mode_other_than_webhook_is_unsupported_32026() {
    let dir = tempfile::tempdir().expect("dir");
    let hub = hub(dir.path(), &crate::config::EventsConfig::default());
    let delivery = json!({"mode": "sse", "url": url("p"), "secret": whsec()});
    let answer = refused(&hub, &caller("p"), NAME, delivery).await;
    assert_eq!(answer, (-32026, "Unsupported"));
}

/// A loopback literal is refused before any callback traffic, so the
/// verification fails with no network.
#[tokio::test]
async fn sep3415_a_failed_callback_verification_is_32027() {
    let dir = tempfile::tempdir().expect("dir");
    let hub = hub(dir.path(), &crate::config::EventsConfig::default());
    let answer = refused(&hub, &caller("p"), NAME, webhook("https://127.0.0.1/cb")).await;
    assert_eq!(answer, (-32027, "CallbackEndpointError"));
}

/// An ended row stored with a code from before SEP-3415 numbering still
/// notices the subscriber with the new code and its name.
#[test]
fn sep3415_an_ended_row_with_a_legacy_code_notices_the_new_one() {
    let at = chrono::Utc::now();
    for (legacy, code, message) in [
        (-32011, -32023, "NotFound"),
        (-32012, -32024, "Forbidden"),
        (-32013, -32025, "ResourceExhausted"),
        (-32014, -32026, "Unsupported"),
        (-32015, -32027, "CallbackEndpointError"),
    ] {
        let stored = json!({
            "v": 1, "id": "s1", "principal": "p", "url": url("p"), "name": NAME,
            "arguments": {}, "secret": "whsec_x", "previous_secret": null,
            "previous_until": null, "granted_at": at, "expires_at": null,
            "active": true, "failed_since": null, "last_delivery_at": null,
            "last_error": null,
            "ended": {"at": at, "code": legacy, "event_id": "evt_old"}
        });
        let row: EndedRow = serde_json::from_value(stored).expect("an ended row");
        let body: Value = serde_json::from_slice(&row.notice_body()).expect("json");
        assert_eq!(
            (&body["data"]["code"], &body["data"]["message"]),
            (&json!(code), &json!(message)),
            "stored as {legacy}"
        );
    }
}
