// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A write sent on the direct route (`/mcp/{backend}`) strands the meta
//! route's cached reads of that backend, through either forwarding arm: the
//! sanitized arm (the ordinary validated call) and the plain arm (a backend
//! configured `passthrough: true`).
//!
//! The reads go through `/mcp` as `gateway_invoke`, the writes through the
//! direct route, both on one router whose Meta-MCP holds a response cache.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::Notify;
use tower::ServiceExt;

use super::create_router;
use crate::backend::Backend;
use crate::config::{BackendConfig, FailsafeConfig};
use crate::protocol::{JsonRpcResponse, RequestId};

/// Backend `ledger`: `read` (read-only), `write` (a write), `unknown` (no
/// annotations). Counts `read` calls and every call (`sent`); parks the next
/// call of `park` until `release`.
#[derive(Default)]
struct Ledger {
    reads: AtomicUsize,
    sent: AtomicUsize,
    park: parking_lot::Mutex<Option<&'static str>>,
    arrived: Notify,
    release: Notify,
}

#[async_trait::async_trait]
impl crate::transport::Transport for Ledger {
    async fn request(&self, method: &str, params: Option<Value>) -> crate::Result<JsonRpcResponse> {
        let id = RequestId::Number(1);
        if method == "tools/list" {
            let tool = |name: &str, annotations: Value| {
                json!({"name": name, "description": "d", "inputSchema": {"type": "object"},
                       "annotations": annotations})
            };
            let tools = json!({"tools": [
                tool("read", json!({"readOnlyHint": true})),
                tool("write", json!({"readOnlyHint": false})),
                tool("unknown", Value::Null),
            ]});
            return Ok(JsonRpcResponse::success(id, tools));
        }
        let name = params
            .as_ref()
            .and_then(|p| p["name"].as_str())
            .unwrap_or_default()
            .to_owned();
        self.sent.fetch_add(1, Ordering::SeqCst);
        if name == "read" {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        let parks = {
            let mut park = self.park.lock();
            let hit = park.is_some_and(|tool| tool == name);
            if hit {
                *park = None;
            }
            hit
        };
        if parks {
            self.arrived.notify_one();
            self.release.notified().await;
        }
        let text = json!({"content": [{"type": "text", "text": name}], "isError": false});
        Ok(JsonRpcResponse::success(id, text))
    }

    async fn notify(&self, _method: &str, _params: Option<Value>) -> crate::Result<()> {
        Ok(())
    }

    fn is_connected(&self) -> bool {
        true
    }

    async fn close(&self) -> crate::Result<()> {
        Ok(())
    }
}

struct Fx {
    state: Arc<super::AppState>,
    ledger: Arc<Ledger>,
    _store: crate::gateway::router::tests::FixtureDir,
}

impl Fx {
    fn reads(&self) -> usize {
        self.ledger.reads.load(Ordering::SeqCst)
    }

    fn sent(&self) -> usize {
        self.ledger.sent.load(Ordering::SeqCst)
    }
}

/// The router suite's authenticated state (one key, `a`), its Meta-MCP
/// replaced by one with a response cache reading the router's live config (as
/// the collusion suite wires it), and `ledger` registered and listed.
async fn fixture(passthrough: bool) -> Fx {
    let auth = crate::config::AuthConfig {
        enabled: true,
        api_keys: vec![crate::config::ApiKeyConfig {
            key_sha256: Some(crate::config::api_key_digest_spec(b"a")),
            name: "alice".to_string(),
            backends: vec!["ledger".to_string()],
            ..Default::default()
        }],
        public_paths: vec!["/health".to_string()],
        ..crate::config::AuthConfig::default()
    };
    let (mut state, store) = super::tests::test_router_app_state_with_auth(&auth).await;
    let st = Arc::get_mut(&mut state).expect("state is unique");
    let mut meta = crate::gateway::meta_mcp::MetaMcp::with_features(
        Arc::clone(&st.backends),
        Some(Arc::new(crate::cache::ResponseCache::new())),
        None,
        None,
        Duration::from_secs(300),
    );
    meta.set_live_config(Arc::clone(&st.live_config));
    st.meta_mcp = Arc::new(meta);
    let backend = Arc::new(Backend::new(
        "ledger",
        BackendConfig {
            passthrough,
            ..BackendConfig::default()
        },
        &FailsafeConfig::default(),
        Duration::from_secs(60),
    ));
    let ledger = Arc::new(Ledger::default());
    let transport: Arc<dyn crate::transport::Transport> = Arc::clone(&ledger) as _;
    backend.set_transport_for_test(transport);
    backend.get_tools_shared().await.expect("tools/list");
    assert!(st.backends.register(backend), "fixture registration");
    Fx {
        state,
        ledger,
        _store: store,
    }
}

/// POST one modern `tools/call` of `name` to `uri` as bearer `a`; the
/// JSON-RPC envelope, from JSON or one SSE `data:` frame.
async fn post(fx: &Fx, uri: &str, name: &str, arguments: &Value) -> Value {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": name, "arguments": arguments,
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                  "io.modelcontextprotocol/clientCapabilities": {}}}});
    let request = axum::http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/call")
        .header("mcp-name", name)
        .header("authorization", "Bearer a")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    let response = create_router(Arc::clone(&fx.state))
        .oneshot(request)
        .await
        .unwrap();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    let (start, end) = (text.find('{'), text.rfind('}'));
    let (Some(start), Some(end)) = (start, end) else {
        panic!("no JSON in {text}");
    };
    serde_json::from_str(&text[start..=end]).unwrap_or_else(|e| panic!("{e}: {text}"))
}

/// `ledger:read` through `/mcp`, the cached route.
async fn meta_read(fx: &Fx) {
    let arguments = json!({"server": "ledger", "tool": "read", "arguments": {}});
    let answer = post(fx, "/mcp", "gateway_invoke", &arguments).await;
    assert!(
        answer.get("result").is_some(),
        "base: the read is answered: {answer}"
    );
}

/// `ledger:{tool}` on the direct route.
async fn direct_call(fx: &Fx, tool: &str) -> Value {
    post(fx, "/mcp/ledger", tool, &json!({})).await
}

/// A direct call's answer must be a success the backend gave.
fn assert_wrote(answer: &Value, sent_before: usize, fx: &Fx) {
    assert!(
        answer.get("result").is_some() && answer["result"]["isError"] != json!(true),
        "premise: the direct write succeeded: {answer}"
    );
    assert_eq!(
        fx.sent(),
        sent_before + 1,
        "premise: the write reached the backend"
    );
}

/// Read, read (a hit), direct `tool`, read: the reads the backend saw.
async fn read_around(passthrough: bool, tool: &str) -> usize {
    let fx = fixture(passthrough).await;
    meta_read(&fx).await;
    meta_read(&fx).await;
    assert_eq!(fx.reads(), 1, "premise: the second read is a hit");
    let sent = fx.sent();
    let answer = direct_call(&fx, tool).await;
    assert_wrote(&answer, sent, &fx);
    meta_read(&fx).await;
    let after = fx.reads();
    // The read after that one is a hit again: the cache still caches.
    meta_read(&fx).await;
    assert_eq!(fx.reads(), after, "the read after that one was not a hit");
    after
}

/// w8a: a write through the sanitized arm. Mutant: the guard removed from
/// `forward_sanitized` only (w8b stays green).
#[tokio::test]
async fn w8a_a_direct_write_through_the_sanitized_arm_strands_the_read() {
    assert_eq!(
        read_around(false, "write").await,
        2,
        "the read after a direct write was a hit"
    );
}

/// w8b: a write through the plain arm (`passthrough: true`). Mutant: the guard
/// removed from `forward_plain` only (w8a stays green).
#[tokio::test]
async fn w8b_a_direct_write_through_the_plain_arm_strands_the_read() {
    assert_eq!(
        read_around(true, "write").await,
        2,
        "the read after a direct write was a hit"
    );
}

/// w8c: a direct call to a tool that declares nothing counts as a write, as
/// on the meta route. Mutant: the direct guard asks for a declared write.
#[tokio::test]
async fn w8c_a_direct_call_to_an_undeclared_tool_strands_the_read() {
    assert_eq!(
        read_around(false, "unknown").await,
        2,
        "an undeclared direct call kept the hit"
    );
}

/// The race, on one arm: a direct write parked at the backend before it
/// commits; a meta read fills the cache while it is parked (a second read is
/// its hit); the write completes; the next read reaches the backend.
async fn parked_write_strands(passthrough: bool) {
    const STEP_BOUND: std::time::Duration = std::time::Duration::from_secs(30);
    let fx = fixture(passthrough).await;
    *fx.ledger.park.lock() = Some("write");
    let write = direct_call(&fx, "write");
    tokio::pin!(write);
    let parked = async {
        tokio::select! {
            answer = &mut write => panic!("the write finished before its release: {answer}"),
            () = fx.ledger.arrived.notified() => {}
        }
    };
    tokio::time::timeout(STEP_BOUND, parked)
        .await
        .expect("the direct write never reached the backend");
    meta_read(&fx).await;
    meta_read(&fx).await;
    assert_eq!(
        fx.reads(),
        1,
        "premise: the read during the write stored, and the next one hit it"
    );
    fx.ledger.release.notify_one();
    let answer = tokio::time::timeout(STEP_BOUND, write)
        .await
        .expect("the released direct write never finished");
    // Before it, the backend saw the parked write and the one read that
    // reached it; the write counted on arrival.
    assert_wrote(&answer, 1, &fx);
    meta_read(&fx).await;
    assert_eq!(
        fx.reads(),
        2,
        "the read cached during the write was served after it"
    );
    meta_read(&fx).await;
    assert_eq!(fx.reads(), 2, "the read after that one was not a hit");
}

/// w8d: the race on the sanitized arm. Mutant: that arm's guard dropped
/// before the dispatch await (`let _ =`).
#[tokio::test]
async fn w8d_a_read_cached_while_a_sanitized_direct_write_is_parked_is_stranded() {
    parked_write_strands(false).await;
}

/// w8e: the race on the plain arm. Mutant: that arm's guard dropped before
/// the dispatch await.
#[tokio::test]
async fn w8e_a_read_cached_while_a_plain_direct_write_is_parked_is_stranded() {
    parked_write_strands(true).await;
}
