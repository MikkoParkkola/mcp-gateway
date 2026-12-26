// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `oauth.client_id` and `oauth.client_secret` written as
//! references reach the provider resolved, the value shows nowhere else, and
//! a name nobody set stops only this server, before a browser opens.

use std::sync::Mutex as StdMutex;

use super::login_window::{Browser, approve, spawn_start, within};
use super::*;
use crate::config::{EnvOverlay, LiveEnv, ResolvedEnvFiles};

const ID: &str = "canary-client-id";
const SECRET: &str = "canary-client-secret";

/// What the provider saw: each token request's body, and the method of each
/// request to `/mcp`. Nothing here ever sends a bearer token.
#[derive(Default)]
struct Seen {
    token_bodies: StdMutex<Vec<String>>,
    mcp_methods: StdMutex<Vec<String>>,
}

/// A provider on loopback whose MCP endpoint answers without a token, and
/// whose token endpoint refuses every code, echoing the request back.
async fn provider() -> (String, Arc<Seen>) {
    use axum::{Json, Router, http::StatusCode, routing::get, routing::post};
    let seen = Arc::new(Seen::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let metadata = json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/authorize"),
        "token_endpoint": format!("{origin}/token"),
        "code_challenge_methods_supported": ["S256"],
    });
    let (tokens, calls) = (Arc::clone(&seen), Arc::clone(&seen));
    let app = Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(move || {
                let body = metadata.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/token",
            post(move |body: String| async move {
                tokens.token_bodies.lock().unwrap().push(body.clone());
                (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant", "error_description": body })),
                )
            }),
        )
        .route(
            "/mcp",
            post(move |Json(request): Json<Value>| async move {
                let method = request["method"].as_str().unwrap_or_default().to_string();
                calls.mcp_methods.lock().unwrap().push(method);
                Json(json!({ "jsonrpc": "2.0", "id": request["id"], "result": { "tools": [] } }))
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });
    (origin, seen)
}

/// A backend at `origin` with the client fields as written, whose gateway
/// environment is an owner-only env file holding `vars`.
fn backend(
    origin: &str,
    dir: &std::path::Path,
    browser: &Arc<Browser>,
    vars: &str,
    (client_id, client_secret): (&str, &str),
) -> Arc<Backend> {
    let env_file = dir.join("gateway.env");
    crate::gateway::test_helpers::write_owner_only(&env_file, vars).unwrap();
    let env = LiveEnv::new(
        Arc::new(EnvOverlay::from_paths(&[env_file])),
        ResolvedEnvFiles::default(),
    );
    let backend = Arc::new(Backend::new(
        "refs",
        BackendConfig {
            transport: TransportConfig::Http {
                http_url: format!("{origin}/mcp"),
                streamable_http: Some(true),
                protocol_version: None,
            },
            timeout: Duration::from_secs(30),
            oauth: Some(crate::config::OAuthConfig {
                scopes: vec!["read".to_string()],
                client_id: Some(client_id.to_string()),
                client_secret: Some(client_secret.to_string()),
                callback_host: Some("127.0.0.1".to_string()),
                ..crate::config::OAuthConfig::default()
            }),
            ..BackendConfig::default()
        },
        &crate::config::FailsafeConfig::default(),
        Duration::from_secs(60),
    ));
    backend.stamp_secret_resolver(Arc::new(
        crate::secrets::SecretResolver::new().with_env(Arc::new(env)),
    ));
    *backend.oauth_test_seam.lock() = Some(browser.seam(dir));
    backend
}

fn param(pairs: url::form_urlencoded::Parse<'_>, name: &str) -> String {
    pairs
        .into_owned()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
        .unwrap_or_default()
}

async fn references_reach_the_provider_resolved(written: (&str, &str)) {
    let dir = tempfile::tempdir().unwrap();
    let (origin, seen) = provider().await;
    let browser = Browser::new();
    let vars = format!("OAUTH_REF_ID={ID}\nOAUTH_REF_SECRET={SECRET}\n");
    let backend = backend(&origin, dir.path(), &browser, &vars, written);

    let start = spawn_start(&backend);
    let url = browser.opened(1, "the sign-in opens").await;
    let sent = url::Url::parse(&url).unwrap();
    assert_eq!(
        param(sent.query_pairs(), "client_id"),
        ID,
        "the sign-in page gets the resolved client id"
    );
    assert!(!url.contains(SECRET), "the sign-in address has the secret");

    approve(&url).await;
    let refused = within("the refused sign-in ends", start)
        .await
        .unwrap()
        .expect_err("the provider refuses the code");
    let body = seen.token_bodies.lock().unwrap()[0].clone();
    let form = || url::form_urlencoded::parse(body.as_bytes());
    assert_eq!(param(form(), "client_id"), ID);
    assert_eq!(
        param(form(), "client_secret"),
        SECRET,
        "the token endpoint gets the resolved secret"
    );

    for text in [refused.to_string(), format!("{refused:?}")] {
        assert!(!text.contains(SECRET), "the error shows the secret: {text}");
    }
    let oauth = backend.config.oauth.as_ref().unwrap();
    assert_eq!(
        (oauth.client_id.as_deref(), oauth.client_secret.as_deref()),
        (Some(written.0), Some(written.1)),
        "the loaded config keeps the written text"
    );
}

#[tokio::test]
async fn template_references_reach_the_provider_resolved() {
    references_reach_the_provider_resolved(("${OAUTH_REF_ID}", "${OAUTH_REF_SECRET}")).await;
}

#[tokio::test]
async fn env_references_reach_the_provider_resolved() {
    references_reach_the_provider_resolved(("env:OAUTH_REF_ID", "env:OAUTH_REF_SECRET")).await;
}

#[tokio::test]
async fn an_unset_name_fails_the_start_before_a_browser_opens() {
    for (vars, field, var) in [
        (
            "OAUTH_REF_ID=\nOAUTH_REF_SECRET=canary-client-secret\n",
            "client_id",
            "OAUTH_REF_ID",
        ),
        (
            "OAUTH_REF_ID=canary-client-id\nOAUTH_REF_SECRET=\n",
            "client_secret",
            "OAUTH_REF_SECRET",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (origin, _seen) = provider().await;
        let browser = Browser::new();
        let written = ("${OAUTH_REF_ID}", "${OAUTH_REF_SECRET}");
        let backend = backend(&origin, dir.path(), &browser, vars, written);
        let start = spawn_start(&backend);
        let ended = tokio::select! {
            ended = start => ended.unwrap(),
            url = browser.opened(1, "the start ends or a sign-in opens") => {
                panic!("{field} is unset, yet a sign-in opened: {url}")
            }
        };
        let message = ended.expect_err("the start fails").to_string();
        assert!(
            message.contains(&format!("backends.refs.oauth.{field}")) && message.contains(var),
            "the message names the field and the variable: {message}"
        );
        assert!(!message.contains("canary"), "{message}");
    }
}

/// Guard: a server that lists its tools to anyone still gets no MCP request
/// but the one metadata `ping` before the sign-in.
#[tokio::test]
async fn an_open_server_gets_only_the_metadata_ping_before_the_sign_in() {
    let dir = tempfile::tempdir().unwrap();
    let (origin, seen) = provider().await;
    let browser = Browser::new();
    let backend = backend(&origin, dir.path(), &browser, "", (ID, SECRET));
    let start = spawn_start(&backend);
    browser.opened(1, "the sign-in opens").await;
    assert_eq!(*seen.mcp_methods.lock().unwrap(), ["ping"]);
    start.abort();
}
