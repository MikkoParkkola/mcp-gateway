// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A server that lists its tools to anyone, as Google's own do, is still
//! signed in to before the gateway asks it anything but the metadata `ping`.

use std::sync::Mutex as StdMutex;

use super::login_window::{Browser, login_backend, spawn_start};
use super::*;

/// A server on loopback whose MCP endpoint answers without a token, and the
/// method of each request that endpoint got.
async fn open_server() -> (String, Arc<StdMutex<Vec<String>>>) {
    use axum::{Json, Router, routing::get, routing::post};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let metadata = json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/authorize"),
        "token_endpoint": format!("{origin}/token"),
        "code_challenge_methods_supported": ["S256"],
    });
    let methods = Arc::new(StdMutex::new(Vec::new()));
    let seen = Arc::clone(&methods);
    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let body = metadata.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/mcp",
            post(move |Json(request): Json<Value>| async move {
                let method = request["method"].as_str().unwrap_or_default().to_string();
                seen.lock().unwrap().push(method);
                Json(json!({ "jsonrpc": "2.0", "id": request["id"], "result": { "tools": [] } }))
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });
    (origin, methods)
}

#[tokio::test]
async fn an_open_server_gets_only_the_metadata_ping_before_the_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    let (origin, methods) = open_server().await;
    let browser = Browser::new();
    let backend = login_backend(&origin, dir.path(), &browser, Duration::from_secs(30), None);
    let start = spawn_start(&backend);
    browser.opened(1, "the sign-in opens").await;
    assert_eq!(*methods.lock().unwrap(), ["ping"]);
    start.abort();
}
