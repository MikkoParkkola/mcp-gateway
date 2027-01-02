// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A 2025-11-25 client on `POST /mcp/{name}` when the server behind the name
//! speaks 2026-07-28 only.
//!
//! The server is a real HTTP peer that refuses what its revision removed the
//! way the revision's HTTP binding does, `-32601` under a 404, so these rows
//! meet the error a live one causes and not a transport double's.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::to_bytes;
use axum::http::StatusCode;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::direct_guards_fixture::{Answer, Fx, fixture};
use crate::backend::Backend;
use crate::config::{BackendConfig, FailsafeConfig, TransportConfig};
use crate::failsafe::CircuitState;

const KEY: &str = "k-std";
const NAME: &str = "modern-only";
const TOOL: &str = "echo";
const CLIENT_REVISION: &str = "2025-11-25";

type Seen = Arc<Mutex<Vec<String>>>;

fn answer(request: &Value) -> (StatusCode, Value) {
    let id = request["id"].clone();
    let result = match request["method"].as_str().unwrap_or_default() {
        "server/discover" => json!({
            "resultType": "complete",
            "supportedVersions": ["2026-07-28"],
            "capabilities": { "tools": { "listChanged": true }, "logging": {} },
            "instructions": "Echoes what it is sent.",
            "_meta": {
                "io.modelcontextprotocol/serverInfo": { "name": "stub", "version": "7.1" }
            },
            "ttlMs": 60_000,
            "cacheScope": "private",
        }),
        "tools/list" => json!({
            "resultType": "complete",
            "tools": [{ "name": TOOL, "inputSchema": { "type": "object" } }],
            "ttlMs": 60_000,
            "cacheScope": "private",
        }),
        "tools/call" => json!({
            "resultType": "complete",
            "content": [{ "type": "text", "text": "echoed" }],
            "isError": false,
        }),
        _ => {
            return (
                StatusCode::NOT_FOUND,
                json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32601, "message": "Method not found" }
                }),
            );
        }
    };
    (
        StatusCode::OK,
        json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    )
}

/// The fixture's gateway with the modern-only server registered as [`NAME`],
/// not yet started: the first request below starts it, as in production.
async fn gateway() -> (Fx, Arc<Backend>, Seen) {
    let seen = Seen::default();
    let sink = Arc::clone(&seen);
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(request): axum::Json<Value>| {
            let method = request["method"].as_str().unwrap_or_default().to_owned();
            sink.lock().expect("seen lock").push(method);
            async move {
                let (status, body) = answer(&request);
                (status, axum::Json(body))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a port for the stub server");
    let url = format!("http://{}/", listener.local_addr().expect("bound address"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let fx = fixture(Answer::Ok, |_| {}).await;
    let backend = Arc::new(Backend::new(
        NAME,
        BackendConfig {
            enabled: true,
            transport: TransportConfig::Http {
                http_url: url,
                streamable_http: Some(true),
                protocol_version: None,
            },
            ..BackendConfig::default()
        },
        &FailsafeConfig::default(),
        Duration::from_secs(60),
    ));
    assert!(
        fx.state.backends.register(Arc::clone(&backend)),
        "the stub server must be registered"
    );
    (fx, backend, seen)
}

/// One message as a 2025 client sends it: the revision header follows the
/// handshake, and there is no modern `_meta`.
async fn send(fx: &Fx, message: Value) -> (StatusCode, Value) {
    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri(format!("/mcp/{NAME}"))
        .header("authorization", format!("Bearer {KEY}"))
        .header("content-type", "application/json");
    if message["method"] != "initialize" {
        request = request.header("mcp-protocol-version", CLIENT_REVISION);
    }
    let request = request
        .body(axum::body::Body::from(message.to_string()))
        .expect("a request");
    let response = fx.router.clone().oneshot(request).await.expect("an answer");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&bytes).expect("a JSON body"))
}

fn call(id: i64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn initialize(id: i64) -> Value {
    call(
        id,
        "initialize",
        json!({
            "protocolVersion": CLIENT_REVISION,
            "capabilities": {},
            "clientInfo": { "name": "old-client", "version": "1" }
        }),
    )
}

#[tokio::test]
async fn a_2025_client_initializes_lists_and_calls_on_a_modern_only_server() {
    let (fx, _backend, seen) = gateway().await;

    let (status, hello) = send(&fx, initialize(1)).await;
    assert_eq!(status, StatusCode::OK, "{hello}");
    assert_eq!(hello["id"], 1, "{hello}");
    let result = &hello["result"];
    assert_eq!(result["protocolVersion"], CLIENT_REVISION, "{hello}");
    assert_eq!(
        result["serverInfo"],
        json!({ "name": "stub", "version": "7.1" }),
        "this address is the server's, so it names the server: {hello}"
    );
    assert_eq!(result["instructions"], "Echoes what it is sent.", "{hello}");
    assert!(result["capabilities"]["tools"].is_object(), "{hello}");
    assert!(
        result["capabilities"].get("logging").is_none(),
        "logging/setLevel is refused for this server, so it is not offered: {hello}"
    );

    let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let (status, _) = send(&fx, initialized).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    let (status, listed) = send(&fx, call(2, "tools/list", json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["result"]["tools"][0]["name"], TOOL, "{listed}");

    let params = json!({ "name": TOOL, "arguments": {} });
    let (status, called) = send(&fx, call(3, "tools/call", params)).await;
    assert_eq!(status, StatusCode::OK, "{called}");
    assert_eq!(called["result"]["content"][0]["text"], "echoed", "{called}");

    let seen = seen.lock().expect("seen lock");
    assert!(
        !seen.iter().any(|method| method == "initialize"),
        "the server's revision has no handshake: {seen:?}"
    );
}

#[tokio::test]
async fn a_2025_clients_ping_is_answered_for_a_modern_only_server() {
    let (fx, _backend, seen) = gateway().await;

    let (status, pong) = send(&fx, call(1, "ping", json!({}))).await;
    assert_eq!(status, StatusCode::OK, "{pong}");
    assert_eq!(pong["result"], json!({}), "{pong}");

    let seen = seen.lock().expect("seen lock");
    assert!(
        !seen.iter().any(|method| method == "ping"),
        "the server's revision has no ping: {seen:?}"
    );
}

/// The server answered each time, so it is up. The same refusal under a 200
/// already counts as an answer.
#[tokio::test]
async fn method_not_found_from_a_server_that_answers_opens_no_breaker() {
    let (fx, backend, seen) = gateway().await;
    let tries = backend.circuit_breaker_stats().failure_threshold + 1;

    for id in 0..i64::from(tries) {
        let (_, refused) = send(&fx, call(id, "prompts/list", json!({}))).await;
        assert_eq!(refused["error"]["code"], -32601, "{refused}");
    }

    let stats = backend.circuit_breaker_stats();
    assert_eq!(stats.state, CircuitState::Closed, "{stats:?}");
    assert_eq!(stats.current_failures, 0, "{stats:?}");
    let asked = seen.lock().expect("seen lock");
    let asked = asked.iter().filter(|m| *m == "prompts/list").count();
    assert_eq!(asked, tries as usize, "every try must reach the server");
}
