// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A stream and the catalogue: a type removed or changed in place ends its
//! streams, and push is advertised exactly where poll is.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};

use super::fanout::SourceEvent;
use super::stream_test_support::{
    ACTIVE, HEARTBEAT, NAME, RESULT, TERMINATED, caller, code, fixture, method, methods,
};
use super::types::{EventDescriptor, RpcError, SourceKind, Visibility};
use super::{EventSource, StreamGate, StreamOpen};

fn error_data(frame: &Value) -> &Value {
    &frame["params"]["error"]["data"]
}

// 4.1: a schema changed in place ends the stream as Unsupported, naming
// which schema.
#[tokio::test(start_paused = true)]
async fn schema_change_terminates_unsupported() {
    for feature in ["inputSchema", "payloadSchema"] {
        let f = fixture();
        let mut reader = f.open().await;
        let changed = json!({"type": "object", "required": ["x"]});
        if feature == "inputSchema" {
            *f.probe.input_schema.lock() = changed;
        } else {
            *f.probe.payload_schema.lock() = changed;
        }
        let close = reader.terminal().await;
        assert_eq!(methods(&close), [TERMINATED, RESULT], "{feature}");
        assert_eq!(code(&close[0]), -32026);
        let want = json!({ "feature": feature, "reason": "schema_changed" });
        assert_eq!(error_data(&close[0]), &want);
    }
}

// 4.2: a type that left the catalogue ends its streams as NotFound.
#[tokio::test(start_paused = true)]
async fn removed_type_terminates_not_found() {
    let f = fixture();
    let mut reader = f.open().await;
    f.probe.offered.store(false, Ordering::SeqCst);
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32023);
    assert_eq!(error_data(&close[0]), &json!({ "kind": "event" }));
}

// 4.3: a catalogue read that finds nothing changed keeps the stream.
#[tokio::test(start_paused = true)]
async fn unchanged_reload_keeps_the_stream() {
    let f = fixture();
    let mut reader = f.open().await;
    let same = f.probe.input_schema.lock().clone();
    *f.probe.input_schema.lock() = same;
    assert_eq!(method(&reader.frame().await), HEARTBEAT);
    assert_eq!(method(&reader.frame().await), HEARTBEAT);
}

// 4.4, a KNOWN LIMIT, not the behaviour SEP-3415 asks for: a purely additive
// schema change ends the stream too. SEP-3415 says it must not; no
// additive-aware compare exists here, so any change ends it and the client
// reconnects. The row pins that the end is the schema-change end for the
// payload schema, so the limit cannot pass for an unrelated close.
#[tokio::test(start_paused = true)]
async fn additive_schema_change_terminates() {
    let f = fixture();
    let mut reader = f.open().await;
    *f.probe.payload_schema.lock() = json!({
        "type": "object",
        "properties": { "added": { "type": "string" } }
    });
    let close = reader.terminal().await;
    assert_eq!(methods(&close), [TERMINATED, RESULT]);
    assert_eq!(code(&close[0]), -32026);
    let want = json!({ "feature": "payloadSchema", "reason": "schema_changed" });
    assert_eq!(error_data(&close[0]), &want);
}

/// A type whose source emits only while a subscription asks it to.
struct OnDemand;

#[async_trait::async_trait]
impl EventSource for OnDemand {
    fn kind(&self) -> SourceKind {
        SourceKind::BackendNotification
    }
    fn descriptors(&self) -> Vec<EventDescriptor> {
        vec![EventDescriptor {
            name: "b.demand".into(),
            description: "test".into(),
            input_schema: json!({"type": "object"}),
            payload_schema: json!({"type": "object"}),
            scope: Visibility::Backend("b".into()),
            kind: SourceKind::BackendNotification,
        }]
    }
    fn matches(
        &self,
        _: &str,
        _: &Value,
        _: &SourceEvent,
        _: chrono::DateTime<chrono::Utc>,
    ) -> bool {
        true
    }
}

// 3.12, 4.8 and 4.9: push is advertised exactly where poll is, and a type
// outside that set refuses a stream as an unsupported delivery mode.
#[tokio::test(start_paused = true)]
async fn push_and_poll_are_advertised_on_the_same_set() {
    let f = fixture();
    f.hub.register_source(Arc::new(OnDemand));
    let listed = f.hub.list(&caller("alice"), None).expect("listed");
    let delivery = |name: &str| {
        let events = listed["events"].as_array().expect("events");
        let entry = events.iter().find(|e| e["name"] == name).expect("listed");
        entry["delivery"].clone()
    };
    assert_eq!(delivery(NAME), json!(["webhook", "poll", "push"]));
    assert_eq!(delivery("b.demand"), json!(["webhook"]));
    let refusal = f
        .open_as(caller("alice"), json!({ "name": "b.demand" }))
        .await
        .err()
        .expect("refused");
    assert_eq!(refusal.code, -32026);
    let data = refusal.data.expect("data");
    assert_eq!(data["feature"], "deliveryMode");
    assert_eq!(data["value"], "push");
    assert_eq!(f.hub.stream_tasks(), 0);
}

// 4.7: every frame a stream writes passes the judge first: the
// confirmation, an occurrence, a heartbeat, the terminated notice and the
// result.
#[tokio::test(start_paused = true)]
async fn every_frame_is_judged() {
    let f = fixture();
    let mut reader = f.open().await;
    f.put("e1").await;
    let _ = reader.frame().await;
    let _ = reader.frame().await;
    let _revoked = super::stream_test_support::revoke();
    let _ = reader.terminal().await;
    let judged = f.gate.judged.lock();
    let seen: Vec<&str> = judged.iter().map(method).collect();
    assert_eq!(
        seen,
        [
            ACTIVE,
            "notifications/events/event",
            HEARTBEAT,
            TERMINATED,
            RESULT
        ]
    );
    // An occurrence reaches the judge as the frame the reader would get.
    assert_eq!(judged[1]["params"]["data"]["tag"], "e1");
}

// 4.12: a stream opened after the stop gets its confirmation, then the
// graceful end.
#[tokio::test(start_paused = true)]
async fn stream_opened_after_stop_ends_after_its_active() {
    let f = fixture();
    f.stop.send_replace(true);
    let mut reader = f.open().await;
    assert_eq!(method(&reader.first), ACTIVE);
    assert_eq!(methods(&reader.terminal().await), [RESULT]);
}

// 4.15: the frames, byte for byte in shape, with a string request id.
#[tokio::test(start_paused = true)]
async fn frame_shapes_match_the_sep_examples() {
    const KEY: &str = "io.modelcontextprotocol/subscriptionId";
    let f = fixture();
    let open = StreamOpen {
        id: json!("req-1"),
        params: Some(json!({ "name": NAME, "heartbeatMs": 5000 })),
        param_headers: Vec::new(),
    };
    let gate = Arc::clone(&f.gate) as Arc<dyn StreamGate>;
    let opened = f
        .hub
        .open_stream(caller("alice"), open, gate, f.stop.subscribe())
        .await;
    let mut reader = super::stream_test_support::Reader::of(opened.expect("opened"));
    let cursor = reader.first["params"]["cursor"].clone();
    let active = json!({
        "jsonrpc": "2.0",
        "method": "notifications/events/active",
        "params": {
            "cursor": cursor, "truncated": false, "heartbeatMs": 5000,
            "_meta": { KEY: "req-1" }
        }
    });
    assert_eq!(reader.first, active);
    let beat = reader.frame().await;
    let cursor = beat["params"]["cursor"].clone();
    let heartbeat = json!({
        "jsonrpc": "2.0",
        "method": "notifications/events/heartbeat",
        "params": { "cursor": cursor, "_meta": { KEY: "req-1" } }
    });
    assert_eq!(beat, heartbeat);
    let _revoked = super::stream_test_support::revoke();
    let close = reader.terminal().await;
    let forbidden = RpcError::forbidden();
    let terminated = json!({
        "jsonrpc": "2.0",
        "method": "notifications/events/terminated",
        "params": {
            "error": { "code": -32024, "message": forbidden.message },
            "_meta": { KEY: "req-1" }
        }
    });
    let result = json!({
        "jsonrpc": "2.0",
        "id": "req-1",
        "result": { "resultType": "complete", "_meta": { KEY: "req-1" } }
    });
    assert_eq!(close, [terminated, result]);
}
