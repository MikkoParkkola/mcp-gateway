// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Session recovery under a closed resend gate: once the dispatch says the
//! session's authorization is retired, a dead session is neither
//! re-initialized nor resent.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router, routing::post};
use serde_json::{Value, json};

use super::{make_transport, set_default_session};
use crate::transport::Transport as _;

/// Counts handshakes; every request on the seeded session reads as expired.
async fn expiring(State(handshakes): State<Arc<AtomicU32>>, Json(body): Json<Value>) -> Response {
    if body.get("id").is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    if body["method"] == "initialize" {
        handshakes.fetch_add(1, Ordering::SeqCst);
        let mut headers = HeaderMap::new();
        headers.insert("mcp-session-id", "renewed".parse().expect("header"));
        let result = json!({"protocolVersion": "2025-11-25", "capabilities": {}});
        let reply = json!({"jsonrpc": "2.0", "id": body["id"], "result": result});
        return (StatusCode::OK, headers, Json(reply)).into_response();
    }
    StatusCode::NOT_FOUND.into_response()
}

#[tokio::test]
async fn closed_gate_skips_session_recovery() {
    // GIVEN: a peer that expires the session the transport holds
    let handshakes = Arc::new(AtomicU32::new(0));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
    let app = Router::new()
        .route("/mcp", post(expiring))
        .with_state(Arc::clone(&handshakes));
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    let transport = make_transport(&url);
    *transport.message_url.write() = Some(url.clone());
    set_default_session(&transport, "seeded");
    // WHEN: a resendable request rides it under a gate that has closed
    let request = transport.request("tools/list", None);
    let answer = crate::transport::gated(Arc::new(|| false), request).await;
    // THEN: the expiry is reported as is, with no handshake and no resend
    assert!(answer.is_err());
    assert_eq!(handshakes.load(Ordering::SeqCst), 0);
    server.abort();
}
