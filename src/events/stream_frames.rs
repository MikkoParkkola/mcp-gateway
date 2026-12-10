// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The frames an `events/stream` writes (SEP-3415 push delivery). Every one
//! carries the request's id as its subscription id.

use serde_json::{Value, json};

use super::types::RpcError;

/// The `_meta` key of the subscription id, as the core protocol names it.
const SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";

/// Builds one stream's frames: its subscription id and granted heartbeat.
pub(super) struct Frames {
    id: Value,
    heartbeat_ms: u64,
}

impl Frames {
    pub(super) fn new(id: Value, heartbeat_ms: u64) -> Self {
        Self { id, heartbeat_ms }
    }

    fn meta(&self) -> Value {
        json!({ SUBSCRIPTION_ID: self.id })
    }

    fn notification(method: &str, params: Value) -> Value {
        let mut frame = serde_json::Map::new();
        frame.insert("jsonrpc".to_owned(), json!("2.0"));
        frame.insert("method".to_owned(), json!(method));
        // Moved in, not copied: an occurrence's params can be a full body.
        frame.insert("params".to_owned(), params);
        Value::Object(frame)
    }

    /// The confirmation, at open and again after a gap: the one constructor,
    /// so every confirmation carries the heartbeat grant.
    pub(super) fn active(&self, cursor: &str, truncated: bool) -> Value {
        Self::notification(
            "notifications/events/active",
            json!({
                "cursor": cursor,
                "truncated": truncated,
                "heartbeatMs": self.heartbeat_ms,
                "_meta": self.meta(),
            }),
        )
    }

    /// One occurrence: the delivery body a webhook would receive, with the
    /// cursor that resumes right after it. `None` when the body is not a
    /// JSON object, which a rendered body always is.
    pub(super) fn event(&self, body: &[u8], cursor: &str) -> Option<Value> {
        let mut params: Value = serde_json::from_slice(body).ok()?;
        let fields = params.as_object_mut()?;
        fields.insert("cursor".to_owned(), json!(cursor));
        // The occurrence's own `_meta` (its provenance) is kept; the
        // subscription id joins it.
        let meta = fields.entry("_meta").or_insert_with(|| json!({}));
        if !meta.is_object() {
            *meta = json!({});
        }
        meta[SUBSCRIPTION_ID] = self.id.clone();
        Some(Self::notification("notifications/events/event", params))
    }

    /// The keepalive: where the stream has checked up to.
    pub(super) fn heartbeat(&self, cursor: &str) -> Value {
        Self::notification(
            "notifications/events/heartbeat",
            json!({ "cursor": cursor, "_meta": self.meta() }),
        )
    }

    /// The subscription ended, and why.
    pub(super) fn terminated(&self, error: &RpcError) -> Value {
        let mut detail = json!({ "code": error.code, "message": error.message });
        if let Some(data) = &error.data {
            detail["data"] = data.clone();
        }
        Self::notification(
            "notifications/events/terminated",
            json!({ "error": detail, "_meta": self.meta() }),
        )
    }

    /// The request's own answer, last on a stream the server ends: it says
    /// nothing, and every request gets one.
    pub(super) fn result(&self) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": self.id,
            "result": { "resultType": "complete", "_meta": self.meta() },
        })
    }
}
