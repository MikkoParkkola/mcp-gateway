// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/stream` through the router: the header check, a refusal as plain
//! JSON, an admitted stream as SSE, and its own pool beside listen's.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures::StreamExt as _;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use crate::events::stream_test_support::{PROBE_NAME, probe_hub, probe_put};
use crate::gateway::router::tests::{FixtureDir, test_router_app_state};
use crate::gateway::router::{AppState, create_router};

const REVISION: &str = "2026-07-28";

/// A router state serving the 2026 revision, which `events/stream` needs.
async fn modern_state() -> (Arc<AppState>, FixtureDir) {
    let (state, store) = test_router_app_state().await;
    let mut config = (*state.live_config.get()).clone();
    config.server.modern_protocol = true;
    state.live_config.set(config);
    (state, store)
}

/// A router state with events on and the probe type offered.
async fn serving() -> (Arc<AppState>, Arc<crate::events::EventsHub>, FixtureDir) {
    let (state, store) = modern_state().await;
    let hub = probe_hub(&store.path().join("events"));
    state.meta_mcp.set_events(Arc::clone(&hub));
    (state, hub, store)
}

/// A modern `events/stream` POST for `name`; `mcp_name` is the header sent.
fn request(name: &str, mcp_name: Option<&str>) -> Request<Body> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "events/stream",
        "params": {
            "name": name,
            "heartbeatMs": 5000,
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": REVISION,
                "io.modelcontextprotocol/clientCapabilities": {
                    "extensions": { "io.modelcontextprotocol/events": {} }
                }
            }
        }
    });
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", REVISION)
        .header("mcp-method", "events/stream");
    if let Some(value) = mcp_name {
        builder = builder.header("mcp-name", value);
    }
    builder.body(Body::from(body.to_string())).expect("request")
}

fn content_type(response: &axum::response::Response) -> String {
    let value = response.headers().get("content-type");
    value
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// The answer of a refusal decided by the request checks before the
/// dispatcher, which may frame it as one SSE event for a client that
/// accepts a stream. Not for the stream's own refusals: those are
/// [`plain_json`], and must be.
async fn json_body(response: axum::response::Response) -> Value {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    let bytes = bytes.expect("body");
    let text = String::from_utf8_lossy(&bytes);
    let framed = text.lines().find_map(|line| line.strip_prefix("data: "));
    serde_json::from_str(framed.unwrap_or(&text))
        .unwrap_or_else(|_| panic!("{status}, not JSON: {text:?}"))
}

/// A body that is JSON and nothing else: no SSE framing accepted.
async fn plain_json(response: axum::response::Response) -> Value {
    let status = response.status();
    let kind = content_type(&response);
    assert!(kind.starts_with("application/json"), "{status}: {kind}");
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    let bytes = bytes.expect("body");
    serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        panic!(
            "{status}, not plain JSON: {:?}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

/// `response` when its status is `want`; else a failure naming its body.
async fn with_status(
    response: axum::response::Response,
    want: StatusCode,
) -> axum::response::Response {
    if response.status() == want {
        return response;
    }
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await;
    let body = String::from_utf8_lossy(&bytes.expect("body")).into_owned();
    panic!("expected {want}, got {status}: {body:?}")
}

// 3.2: with events off the method does not exist, and the header check
// for it does not run.
#[tokio::test]
async fn events_off_is_method_not_found() {
    let (state, _store) = modern_state().await;
    for mcp_name in [Some(PROBE_NAME), Some("another.name"), None] {
        let router = create_router(Arc::clone(&state));
        let response = router.oneshot(request(PROBE_NAME, mcp_name)).await.unwrap();
        let answer = json_body(response).await;
        assert_eq!(answer["error"]["code"], -32601, "{mcp_name:?}: {answer}");
    }
}

// 3.4 and 3.5: a missing Mcp-Name and one naming another type are each
// HTTP 400 with HeaderMismatch, answered as plain JSON like the stream's own
// refusals.
#[tokio::test]
async fn mcp_name_must_mirror_the_event_name() {
    let (state, _hub, _store) = serving().await;
    for mcp_name in [None, Some("another.name")] {
        let router = create_router(Arc::clone(&state));
        let response = router.oneshot(request(PROBE_NAME, mcp_name)).await.unwrap();
        let response = with_status(response, StatusCode::BAD_REQUEST).await;
        let answer = plain_json(response).await;
        assert_eq!(answer["error"]["code"], -32020, "{mcp_name:?}: {answer}");
    }
}

// 3.1: a refusal is plain JSON under the request's id, even for a client
// that accepts an event stream.
#[tokio::test]
async fn refusals_before_the_stream_are_json() {
    let (state, _hub, _store) = serving().await;
    let router = create_router(state);
    let missing = "webhook.nothing";
    let response = router
        .oneshot(request(missing, Some(missing)))
        .await
        .unwrap();
    let response = with_status(response, StatusCode::OK).await;
    let answer = plain_json(response).await;
    assert_eq!(answer["id"], 7);
    assert_eq!(answer["error"]["code"], -32023, "{answer}");
    assert_eq!(answer["error"]["data"], json!({ "kind": "event" }));
}

/// The next SSE event's `data`, parsed.
async fn next_frame(body: &mut axum::body::BodyDataStream) -> Value {
    let chunk = crate::test_pause::within("an SSE event", body.next()).await;
    let bytes = chunk.expect("the stream is open").expect("a chunk");
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let data = text.lines().find_map(|line| line.strip_prefix("data: "));
    serde_json::from_str(data.unwrap_or_else(|| panic!("no data line in {text:?}"))).expect("JSON")
}

// 4.16: the conformance scenario: an admitted stream is an SSE response
// whose first event is the confirmation, then each occurrence, all tagged
// with the request's id.
#[tokio::test]
async fn conformance_push_scenario() {
    const KEY: &str = "io.modelcontextprotocol/subscriptionId";
    let (state, hub, _store) = serving().await;
    let router = create_router(state);
    let response = router
        .oneshot(request(PROBE_NAME, Some(PROBE_NAME)))
        .await
        .unwrap();
    let response = with_status(response, StatusCode::OK).await;
    assert!(content_type(&response).starts_with("text/event-stream"));
    let mut body = response.into_body().into_data_stream();
    let active = next_frame(&mut body).await;
    assert_eq!(active["method"], "notifications/events/active", "{active}");
    assert_eq!(active["params"]["truncated"], false);
    assert_eq!(active["params"]["heartbeatMs"], 5000);
    assert!(active["params"]["cursor"].is_string());
    assert_eq!(active["params"]["_meta"][KEY], 7);
    probe_put(&hub, "e1").await;
    let event = next_frame(&mut body).await;
    assert_eq!(event["method"], "notifications/events/event", "{event}");
    assert_eq!(event["params"]["name"], PROBE_NAME);
    assert_eq!(event["params"]["data"]["tag"], "e1");
    assert!(event["params"]["cursor"].is_string());
    assert_eq!(event["params"]["_meta"][KEY], 7);
    // A client that goes away gives the slot back.
    drop(body);
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(hub.stream_tasks(), 0);
}

/// The router's gate over a judge that blocks a second tenant for reader
/// key `k`.
#[cfg(feature = "firewall")]
async fn blocking_gate() -> (super::Gate, FixtureDir) {
    use crate::security::firewall::tenant_guard::{CrossTenantReads, TenantGuardConfig};
    use crate::security::firewall::{Firewall, FirewallConfig};
    let (state, hub, store) = serving().await;
    let guard = Firewall::from_config(
        FirewallConfig {
            tenant_guard: TenantGuardConfig {
                arg_keys: vec!["repo".to_owned()],
                cross_tenant_reads: CrossTenantReads::Block,
                ..TenantGuardConfig::default()
            },
            ..FirewallConfig::default()
        },
        None,
    );
    let judge = state
        .meta_mcp
        .stream_judge(Some(Arc::new(guard)), Some("k".to_owned()));
    let gate = super::Gate {
        state,
        hub,
        credential: None,
        subject: crate::gateway::streaming::ViewSubject::default(),
        session_id: String::new(),
        judge,
    };
    (gate, store)
}

/// An event frame whose data is `data`.
#[cfg(feature = "firewall")]
fn event_frame(data: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/events/event",
        "params": { "eventId": "e", "name": PROBE_NAME, "data": data }
    })
}

// 4.6: through the real judge, an occurrence that names a second tenant
// for the same reader is withheld; and one whose tenant was redacted out of
// its data is still judged on what it named before redaction.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn event_frame_blocked_by_the_read_verdict_is_omitted() {
    use crate::events::StreamGate as _;
    use crate::security::tenant_reads::ReadAttribution;
    let (gate, _store) = blocking_gate().await;
    let first = gate
        .judge(event_frame(&json!({ "repo": "t1" })), None)
        .await;
    let first = first.expect("control: the reader's first tenant is admitted");
    assert!((first.0)().is_some(), "and it is written");
    let second = gate
        .judge(event_frame(&json!({ "repo": "t2" })), None)
        .await;
    assert!(second.is_none(), "a second tenant is withheld");
    // Redacted: the data no longer names any tenant, the attribution does.
    let redacted = || event_frame(&json!({ "note": "x" }));
    let plain = gate.judge(redacted(), None).await;
    assert!(
        plain.is_some(),
        "control: with no tenant named it is admitted"
    );
    let named: std::collections::BTreeSet<String> = std::iter::once("t2".to_owned()).collect();
    let hidden = ReadAttribution::of(named, false);
    let judged = gate.judge(redacted(), Some(hidden)).await;
    assert!(judged.is_none(), "judged on what it named before redaction");
}

// `admits` asks the same judge as `judge` but records nothing and commits
// nothing: asked of one tenant, it leaves a second tenant still admitted;
// after `judge` recorded the first, the same question about the second is
// answered no.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn admits_judges_without_recording() {
    use crate::events::StreamGate as _;
    let (gate, _store) = blocking_gate().await;
    assert!(
        gate.admits(event_frame(&json!({ "repo": "t1" })), None)
            .await
    );
    assert!(
        gate.admits(event_frame(&json!({ "repo": "t2" })), None)
            .await,
        "asking recorded nothing, so t2 is still the reader's first tenant"
    );
    let recorded = gate
        .judge(event_frame(&json!({ "repo": "t1" })), None)
        .await;
    assert!(recorded.is_some(), "control: t1 is admitted and recorded");
    assert!(
        !gate
            .admits(event_frame(&json!({ "repo": "t2" })), None)
            .await,
        "after t1 was recorded, t2 would be withheld"
    );
}

// The backlog probe writes no rejection: a frame it finds would be withheld
// is not handed to the audit (the recorded path is the one that audits).
// An auditor with no permits counts every hand-over as saturated.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn admits_hands_nothing_to_the_audit() {
    use crate::events::StreamGate as _;
    use crate::security::firewall::tenant_guard::{CrossTenantReads, TenantGuardConfig};
    use crate::security::firewall::{Firewall, FirewallConfig};
    let (state, hub, _store) = serving().await;
    let guard = Firewall::from_config(
        FirewallConfig {
            tenant_guard: TenantGuardConfig {
                arg_keys: vec!["repo".to_owned()],
                cross_tenant_reads: CrossTenantReads::Block,
                ..TenantGuardConfig::default()
            },
            ..FirewallConfig::default()
        },
        None,
    );
    let audit = Arc::new(crate::gateway::outbound::RejectionAudit::new(None, 0));
    let judge =
        crate::gateway::outbound::StreamJudge::new(Some(Arc::new(guard)), Arc::clone(&audit), None);
    judge.bind("k".to_owned());
    let gate = super::Gate {
        state,
        hub,
        credential: None,
        subject: crate::gateway::streaming::ViewSubject::default(),
        session_id: String::new(),
        judge,
    };
    let first = gate
        .judge(event_frame(&json!({ "repo": "t1" })), None)
        .await;
    assert!(first.is_some(), "control: the first tenant is admitted");
    assert!(
        !gate
            .admits(event_frame(&json!({ "repo": "t2" })), None)
            .await,
        "control: the probe finds a second tenant withheld"
    );
    assert_eq!(
        audit.saturated(),
        0,
        "the probe handed its rejection to the audit"
    );
    let second = gate
        .judge(event_frame(&json!({ "repo": "t2" })), None)
        .await;
    assert!(second.is_none(), "control: the recorded path withholds it");
    assert_eq!(audit.saturated(), 1, "control: the recorded path audits it");
}

// 3.21: event streams and listen streams have separate pools.
#[tokio::test]
async fn listen_at_capacity_does_not_refuse_events_stream() {
    let (state, hub, _store) = serving().await;
    let mut listeners = Vec::new();
    while let Some(listener) = state.subscriptions.subscribe() {
        listeners.push(listener);
    }
    assert_eq!(
        state.subscriptions.available(),
        0,
        "control: listen is full"
    );
    let router = create_router(Arc::clone(&state));
    let response = router
        .oneshot(request(PROBE_NAME, Some(PROBE_NAME)))
        .await
        .unwrap();
    assert!(content_type(&response).starts_with("text/event-stream"));
    // And the reverse: with every event-stream slot gone, listen admits.
    drop(listeners);
    hub.limit_streams_for_test(1);
    let router = create_router(Arc::clone(&state));
    let full = router
        .oneshot(request(PROBE_NAME, Some(PROBE_NAME)))
        .await
        .unwrap();
    assert_eq!(plain_json(full).await["error"]["code"], -32025);
    assert!(state.subscriptions.subscribe().is_some());
    drop(response);
}
