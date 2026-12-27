// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A 2026-07-28 server that blocks a call needing approval unless the request
//! itself declares form elicitation, and records every request it receives.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::Barrier;

/// Asks for approval with a form before it answers.
pub const APPROVE: &str = "approve";
/// Read-only; gives a declaring caller a fuller answer.
pub const READ: &str = "read";
/// Read-only; answers only once two calls are in flight together.
pub const PAIR: &str = "pair";

/// Asks the client's model for a text, whatever the request declares.
pub const SAMPLE: &str = "sample";
/// Asks for the client's folders, whatever the request declares.
pub const ROOTS: &str = "roots";

const CAPABILITIES: &str = "/params/_meta/io.modelcontextprotocol~1clientCapabilities";

pub struct Fake {
    pub url: String,
    seen: Arc<Mutex<Vec<Value>>>,
    met: Arc<AtomicUsize>,
}

impl Fake {
    pub async fn start() -> Self {
        let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
        let sink = Arc::clone(&seen);
        let both = Arc::new(Barrier::new(2));
        let met: Arc<AtomicUsize> = Arc::default();
        let overlapped = Arc::clone(&met);
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |axum::Json(request): axum::Json<Value>| {
                let (sink, both) = (Arc::clone(&sink), Arc::clone(&both));
                let overlapped = Arc::clone(&overlapped);
                async move {
                    sink.lock().expect("sink").push(request.clone());
                    if request["method"] == "tools/call" && request["params"]["name"] == PAIR {
                        // Bounded, so a missing partner fails the row's
                        // assertion on `overlapped` instead of hanging it.
                        let limit = Duration::from_secs(10);
                        if tokio::time::timeout(limit, both.wait()).await.is_ok() {
                            overlapped.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    axum::Json(answer(&request))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            url: format!("http://{address}/"),
            seen,
            met,
        }
    }

    /// How many [`PAIR`] calls were in flight together with their partner.
    pub fn overlapped(&self) -> usize {
        self.met.load(Ordering::SeqCst)
    }

    pub fn seen(&self) -> Vec<Value> {
        self.seen.lock().expect("sink").clone()
    }

    /// The capabilities on each `tools/call` whose arguments name `who`, in
    /// arrival order.
    pub fn declared(&self, who: &str) -> Vec<Value> {
        self.seen()
            .iter()
            .filter(|r| r["method"] == "tools/call" && r["params"]["arguments"]["who"] == who)
            .map(|r| r.pointer(CAPABILITIES).cloned().unwrap_or(Value::Null))
            .collect()
    }

    /// What was answered to this server's question on each call for `who` that
    /// brought an answer.
    pub fn answers(&self, who: &str) -> Vec<Value> {
        self.seen()
            .iter()
            .filter(|r| r["params"]["arguments"]["who"] == who)
            .filter_map(|r| r.pointer("/params/inputResponses/q").cloned())
            .collect()
    }

    /// How often the approved action was carried out for `who`.
    pub fn carried_out(&self, who: &str) -> usize {
        self.seen()
            .iter()
            .filter(|r| r["params"]["arguments"]["who"] == who && carries_out(r))
            .count()
    }

    /// Methods other than `tools/call` that carried an elicitation capability.
    pub fn other_methods_declaring(&self) -> Vec<String> {
        self.seen()
            .iter()
            .filter(|r| r["method"] != "tools/call" && declares_form(r))
            .map(|r| r["method"].to_string())
            .collect()
    }
}

fn declares_form(request: &Value) -> bool {
    request
        .pointer(CAPABILITIES)
        .and_then(|c| c.pointer("/elicitation/form"))
        .is_some()
}

/// Whether this request makes the server do what [`APPROVE`] asks approval for:
/// it brings an answer, and that answer is the client's own "accept".
fn carries_out(request: &Value) -> bool {
    request["method"] == "tools/call"
        && request["params"]["name"] == APPROVE
        && declares_form(request)
        && request
            .pointer("/params/inputResponses/q/action")
            .is_some_and(|action| action == "accept")
}

fn text(text: &str) -> Value {
    json!({"resultType": "complete", "content": [{"type": "text", "text": text}]})
}

fn tool(name: &str, read_only: bool) -> Value {
    json!({"name": name, "description": name, "inputSchema": {"type": "object"},
        "annotations": {"readOnlyHint": read_only}})
}

/// Completes a call that brings an answer; asks `method` of any other.
fn asking(request: &Value, method: &str, params: &Value) -> Value {
    if request.pointer("/params/inputResponses/q").is_some() {
        return text("answered");
    }
    json!({"resultType": "input_required", "requestState": "fake-state",
        "inputRequests": {"q": {"method": method, "params": params}}})
}

fn answer(request: &Value) -> Value {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let result = match request["method"].as_str() {
        Some("server/discover") => json!({"resultType": "complete",
            "supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}},
            "serverInfo": {"name": "fake", "version": "0"}}),
        Some("tools/list") => json!({"resultType": "complete",
            "tools": [tool(APPROVE, false), tool(READ, true), tool(PAIR, true),
                tool(SAMPLE, false), tool(ROOTS, false)]}),
        Some("tools/call") if request["params"]["name"] == APPROVE => {
            if !declares_form(request) {
                return json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32021,
                    "message": "this call needs form elicitation",
                    "data": {"requiredCapabilities": {"elicitation": {"form": {}}}}}});
            }
            if carries_out(request) {
                text("approved")
            } else if request.pointer("/params/inputResponses").is_some() {
                text("nothing was done")
            } else {
                json!({"resultType": "input_required", "requestState": "fake-state",
                    "inputRequests": {"q": {"method": "elicitation/create", "params": {
                        "mode": "form", "message": "Allow this?",
                        "requestedSchema": {"type": "object", "properties": {}}}}}})
            }
        }
        Some("tools/call") if request["params"]["name"] == SAMPLE => asking(
            request,
            "sampling/createMessage",
            &json!({"maxTokens": 8,
                "messages": [{"role": "user", "content": {"type": "text", "text": "a word"}}]}),
        ),
        Some("tools/call") if request["params"]["name"] == ROOTS => {
            asking(request, "roots/list", &json!({}))
        }
        Some("tools/call") if declares_form(request) => text("full list"),
        Some("tools/call") => text("short list"),
        _ => {
            return json!({"jsonrpc": "2.0", "id": id,
                "error": {"code": -32601, "message": "unknown method"}});
        }
    };
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}
