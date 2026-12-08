// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A local MCP peer for the pool retirement tests: it records every method it
//! is sent, mints one session per `initialize`, records session DELETEs, and
//! can park the next `initialize` so a test holds a start inside its window.

use std::sync::{Arc, Mutex};

use axum::http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use tokio::sync::{Notify, oneshot};

type Gate = (oneshot::Sender<()>, oneshot::Receiver<()>);

/// What the peer saw, in order. `DELETE` stands for a closed session.
#[derive(Default)]
pub(super) struct Peer {
    seen: Mutex<Vec<String>>,
    gate: Mutex<Option<Gate>>,
    deleted: Notify,
}

impl Peer {
    pub(super) fn count(&self, method: &str) -> usize {
        let seen = self.seen.lock().expect("peer log");
        seen.iter().filter(|seen| seen.as_str() == method).count()
    }

    /// Park the next `initialize`: the first receiver fires once it arrives,
    /// and it is answered only after the returned sender fires.
    pub(super) fn park_next_initialize(&self) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        *self.gate.lock().expect("peer gate") = Some((entered_tx, release_rx));
        (entered_rx, release_tx)
    }

    /// Resolves once a session DELETE has arrived.
    pub(super) async fn session_closed(&self) {
        self.deleted.notified().await;
    }

    async fn answer(&self, request: Value) -> (HeaderMap, axum::Json<Value>) {
        let method = request["method"].as_str().unwrap_or_default().to_owned();
        self.seen.lock().expect("peer log").push(method.clone());
        let mut headers = HeaderMap::new();
        if method == "initialize" {
            let gate = self.gate.lock().expect("peer gate").take();
            if let Some((entered, release)) = gate {
                let _ = entered.send(());
                let _ = release.await;
            }
            let session = format!("s-{}", self.count("initialize"));
            headers.insert("Mcp-Session-Id", session.parse().expect("ascii"));
        }
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let body = match method.as_str() {
            "server/discover" => json!({
                "jsonrpc": "2.0", "id": id,
                "error": { "code": -32601, "message": "method not found" }
            }),
            "initialize" => json!({
                "jsonrpc": "2.0", "id": id,
                "result": {
                    "protocolVersion": crate::protocol::PROTOCOL_VERSION,
                    "capabilities": {},
                    "serverInfo": { "name": "peer", "version": "0" }
                }
            }),
            _ => json!({ "jsonrpc": "2.0", "id": id, "result": { "content": [] } }),
        };
        (headers, axum::Json(body))
    }
}

/// Serve `peer` on a loopback port and return its URL.
pub(super) async fn spawn(peer: Arc<Peer>) -> String {
    let on_post = Arc::clone(&peer);
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(request): axum::Json<Value>| {
            let peer = Arc::clone(&on_post);
            async move { peer.answer(request).await }
        })
        .delete(move || {
            let peer = Arc::clone(&peer);
            async move {
                peer.seen.lock().expect("peer log").push("DELETE".into());
                peer.deleted.notify_one();
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("peer port");
    let url = format!("http://{}/", listener.local_addr().expect("bound"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    url
}
