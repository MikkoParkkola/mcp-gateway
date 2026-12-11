// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! SEP-3415: a modern `events/subscribe`, `events/unsubscribe` or
//! `events/poll` carries
//! `Mcp-Name` = `params.name`. A header that disagrees with the body, or is
//! missing, is refused 400 `HeaderMismatch` (-32020) before the hub reads the
//! request; a matching one reaches the hub.
use super::super::super::*;
use super::super::support::*;

/// The event every row names; no catalogue offers it, so a request that
/// reaches the hub is answered by the hub, never by the header check.
const EVENT: &str = "no.such.event";

/// The suite's state with an events hub installed.
async fn with_events() -> (Arc<AppState>, crate::gateway::router::tests::FixtureDir) {
    let (state, store) = fixture_state(&two_principal_auth()).await;
    let hub = crate::events::EventsHub::open(
        &crate::config::EventsConfig::default(),
        &store.path().join("events"),
    )
    .expect("the events hub opens");
    state.meta_mcp.set_events(hub);
    (state, store)
}

/// A modern `method` call naming [`EVENT`], sent as `key-a` with `Mcp-Name`
/// set to `mcp_name`, or with no `Mcp-Name` at all.
async fn send(state: &Arc<AppState>, method: &str, mcp_name: Option<&str>) -> (StatusCode, Value) {
    let body = task_method(
        80601,
        method,
        json!({ "name": EVENT, "delivery": { "mode": "webhook", "url": "https://hooks.example/n" } }),
    );
    let mut request = http_request(Some("key-a"), &body);
    request.headers_mut().remove("mcp-name");
    if let Some(name) = mcp_name {
        request
            .headers_mut()
            .insert("mcp-name", name.parse().expect("a valid header value"));
    }
    let response = create_router(Arc::clone(state))
        .oneshot(request)
        .await
        .expect("the router must answer");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the body must read");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Refused by the header check, naming `Mcp-Name`.
fn assert_header_mismatch(status: StatusCode, body: &Value, what: &str) {
    std::assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {body}");
    std::assert_eq!(
        body.pointer("/error/code"),
        Some(&json!(-32020)),
        "{what}: {body}"
    );
    let message = body
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(message.contains("Mcp-Name"), "{what}: {body}");
}

#[tokio::test]
async fn sep3415_a_mismatched_mcp_name_on_events_is_header_mismatch_32020() {
    let (state, _store) = with_events().await;
    for method in ["events/subscribe", "events/unsubscribe", "events/poll"] {
        let (status, body) = send(&state, method, Some("other.event")).await;
        assert_header_mismatch(status, &body, method);
    }
}

#[tokio::test]
async fn sep3415_a_missing_mcp_name_on_events_is_header_mismatch_32020() {
    let (state, _store) = with_events().await;
    for method in ["events/subscribe", "events/unsubscribe", "events/poll"] {
        let (status, body) = send(&state, method, None).await;
        assert_header_mismatch(status, &body, method);
    }
}

/// Twin: with a matching header, subscribe and poll get past the check and the
/// hub itself answers `NotFound` (-32023) for the unlisted event; a stubbed or
/// refused dispatch could not give that answer. Unsubscribe of a live
/// subscription is covered end to end in `tests/mik_7630_events_subscribe.rs`.
#[tokio::test]
async fn sep3415_a_matching_mcp_name_on_events_reaches_the_hub() {
    let (state, _store) = with_events().await;
    for method in ["events/subscribe", "events/poll"] {
        let (status, body) = send(&state, method, Some(EVENT)).await;
        std::assert_eq!(status, StatusCode::OK, "{method}: {body}");
        std::assert_eq!(
            body.pointer("/error/code"),
            Some(&json!(-32023)),
            "{method}: {body}"
        );
        std::assert_eq!(
            body.pointer("/error/message"),
            Some(&json!("NotFound")),
            "{method}: {body}"
        );
    }
}

/// With events off (no hub, the default) the events methods are not served
/// here: a mismatched `Mcp-Name` keeps today's method-not-found answer and
/// is never refused 400.
#[tokio::test]
async fn sep3415_with_events_off_a_mismatched_mcp_name_is_still_method_not_found() {
    let (state, _store) = fixture_state(&two_principal_auth()).await;
    for method in ["events/subscribe", "events/unsubscribe", "events/poll"] {
        let (status, body) = send(&state, method, Some("other.event")).await;
        std::assert_ne!(status, StatusCode::BAD_REQUEST, "{method}: {body}");
        std::assert_eq!(
            body.pointer("/error/code"),
            Some(&json!(-32601)),
            "{method}: {body}"
        );
    }
}
