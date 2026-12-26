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

/// The entry `add` writes, loaded as a start loads it: the sign-in asks with
/// the user's own client, for exactly the scopes of that entry.
#[cfg(feature = "webui")]
#[tokio::test]
async fn an_added_google_server_signs_in_with_the_users_client_and_its_scopes() {
    use crate::config::Config;
    use crate::gateway::test_helpers::{write_config_fixture, write_owner_only};
    use crate::gateway::ui::backend_ops::{add_backend, resolve_backend};
    use std::collections::BTreeSet;

    const NAME: &str = "google-calendar";
    let dir = tempfile::tempdir().unwrap();
    let vars = dir.path().join("secrets.env");
    let names = "GOOGLE_MCP_CLIENT_ID=an-id\nGOOGLE_MCP_CLIENT_SECRET=canary\n";
    write_owner_only(&vars, names).unwrap();
    let mut config = Config {
        env_files: vec![vars.display().to_string()],
        ..Config::default()
    };
    let entry = resolve_backend(NAME, None, None, None, HashMap::new()).expect("a Google entry");
    add_backend(&mut config, NAME, entry).unwrap();
    let path = dir.path().join("gateway.yaml");
    write_config_fixture(&path, &config).unwrap();
    let mut loaded = Config::load(Some(&path)).expect("the config loads");
    let mut written = loaded.backends.remove(NAME).expect("the added entry");
    let scopes = written
        .oauth
        .as_ref()
        .expect("an oauth stanza")
        .scopes
        .clone();

    // Only the address differs from the real entry: a server on loopback.
    let (origin, _) = open_server().await;
    let TransportConfig::Http { http_url, .. } = &mut written.transport else {
        panic!("the entry is not http");
    };
    *http_url = format!("{origin}/mcp");
    let backend = Arc::new(Backend::new(
        NAME,
        written,
        &crate::config::FailsafeConfig::default(),
        Duration::from_secs(60),
    ));
    let browser = Browser::new();
    let double = login_backend(&origin, dir.path(), &browser, Duration::from_secs(30), None);
    *backend.oauth_test_seam.lock() = double.oauth_test_seam.lock().take();

    let start = spawn_start(&backend);
    let link = browser.opened(1, "the sign-in opens").await;
    start.abort();
    let link = url::Url::parse(&link).expect("an authorization link");
    let asked: HashMap<_, _> = link.query_pairs().into_owned().collect();
    assert_eq!(asked["client_id"], "an-id");
    let asked: BTreeSet<&str> = asked["scope"].split(' ').collect();
    let entry: BTreeSet<&str> = scopes.iter().map(String::as_str).collect();
    assert_eq!(asked, entry);
    assert!(
        !link.as_str().contains("canary"),
        "the secret is in the link"
    );
}
