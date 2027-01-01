// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The interactive token step (`detach_token_step`) and a lazy start's OAuth
//! handshake (`connect`) each run in a task of their own, so a destination
//! refusal raised inside cannot reach the calling delivery's task-local
//! record. The caller records it where it joins the task.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Mutex as TokioMutex;

use crate::gateway::delivery_facts;
use crate::oauth::client::destination::client_with_refused_refresh;
use crate::oauth::login_gate::LoginGate;
use crate::oauth::{OAuthClient, OAuthClientConfig, TokenStorage};
use crate::security::ssrf::DestinationPolicy;
use crate::security::ssrf::is_ssrf_refusal;

/// A tool call whose detached token refresh is refused by the destination
/// policy records `refused` on that call's delivery.
#[tokio::test]
async fn a_refused_detached_refresh_records_refused_on_the_call() {
    let dir = tempfile::tempdir().unwrap();
    let gate = Arc::new(LoginGate::default());
    let client = client_with_refused_refresh(dir.path())
        .await
        .with_login_gate(Arc::clone(&gate));
    let set_out = gate.set_out_now();
    let oauth = Arc::new(TokioMutex::new(client));
    let (outcome, facts) = delivery_facts::scope(async {
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            super::detach_token_step(oauth, gate, set_out, "listed-backend".to_owned()),
        )
        .await
        .expect("answered promptly");
        (outcome, delivery_facts::snapshot())
    })
    .await;
    let error = outcome.expect_err("a refused refresh must surface");
    // The classifier the join point keys on: a change to how this refusal
    // is built fails here. The cleartext refusals are pinned the same way
    // in `oauth/client/cleartext_tests.rs`.
    assert!(is_ssrf_refusal(&error), "{error}");
    // Read as the delivery record renders it.
    let mut fields = serde_json::Map::new();
    delivery_facts::record_fields(facts.as_ref(), false, &mut fields);
    assert_eq!(
        fields.get("response_effect"),
        Some(&"refused".into()),
        "{fields:?}"
    );
}

/// A transport whose OAuth discovery the destination policy refuses: the
/// resource is a loopback literal, which `Public` denies before any request.
fn transport_with_refused_discovery(dir: &std::path::Path) -> Arc<crate::transport::HttpTransport> {
    let base = "http://127.0.0.1:1/mcp";
    let client = OAuthClient::with_destination(
        DestinationPolicy::Public,
        crate::oauth::client::destination::http_client(DestinationPolicy::Public).unwrap(),
        "listed-backend".to_string(),
        base.to_string(),
        vec![],
        Arc::new(TokenStorage::new(dir.to_path_buf()).unwrap()),
        OAuthClientConfig::default(),
    );
    crate::transport::HttpTransport::new_with_oauth(
        base,
        std::collections::HashMap::new(),
        Duration::from_secs(5),
        true,
        Some(client),
        None,
    )
    .unwrap()
}

/// The `response_effect` a connect leaves on the delivery it runs in.
async fn effect_of_connect(
    transport: &crate::transport::HttpTransport,
    interactive: bool,
) -> Option<serde_json::Value> {
    let connect = async {
        let outcome = tokio::time::timeout(Duration::from_secs(10), transport.connect())
            .await
            .expect("answered promptly");
        let error = outcome.expect_err("a refused discovery must surface");
        assert!(is_ssrf_refusal(&error), "{error}");
        delivery_facts::snapshot()
    };
    let facts = if interactive {
        delivery_facts::scope(connect).await
    } else {
        delivery_facts::scope(crate::oauth::login_gate::non_interactive(connect)).await
    };
    let mut fields = serde_json::Map::new();
    delivery_facts::record_fields(facts.as_ref(), false, &mut fields);
    fields.get("response_effect").cloned()
}

/// A tool call that starts its backend, whose OAuth discovery the destination
/// policy refuses, records `refused` on that call's delivery.
#[tokio::test]
async fn a_lazy_start_refused_in_discovery_records_refused_on_the_call() {
    let dir = tempfile::tempdir().unwrap();
    let transport = transport_with_refused_discovery(dir.path());
    assert_eq!(
        effect_of_connect(&transport, true).await,
        Some("refused".into())
    );
}

/// A non-interactive start (the health probe, an upstream task query) turns
/// the error into an answer of its own, so it records no refusal.
#[tokio::test]
async fn a_non_interactive_start_refused_in_discovery_records_no_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let transport = transport_with_refused_discovery(dir.path());
    assert_eq!(
        effect_of_connect(&transport, false).await,
        Some("delivered".into())
    );
}

/// A backend that can name another sign-in server, or another token host.
struct Backend {
    base: String,
    named: parking_lot::Mutex<(&'static str, &'static str)>,
}

const FIRST: (&str, &str) = ("one", "http://127.0.0.1:8");

/// What the backend names later, and what the person reads about it.
const MOVED: [((&str, &str), &str); 2] = [
    (("two", FIRST.1), "now names the sign-in server"),
    (
        (FIRST.0, "http://127.0.0.1:9"),
        "now sends its token requests to",
    ),
];

impl Backend {
    async fn open() -> Arc<Self> {
        // port-check: the listener serves on in the spawned task
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = Arc::new(Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            named: parking_lot::Mutex::new(FIRST),
        });
        let app = axum::Router::new()
            .fallback(documents)
            .with_state(Arc::clone(&backend));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        backend
    }

    /// A client with a configured id, as a gateway start builds it.
    fn client(&self, dir: &std::path::Path) -> OAuthClient {
        OAuthClient::with_destination(
            DestinationPolicy::Configured,
            crate::oauth::client::destination::http_client(DestinationPolicy::Configured).unwrap(),
            "listed-backend".to_string(),
            format!("{}/mcp", self.base),
            vec![],
            Arc::new(TokenStorage::new(dir.to_path_buf()).unwrap()),
            OAuthClientConfig {
                client_id: Some("configured-id".to_string()),
                ..OAuthClientConfig::default()
            },
        )
    }
}

async fn documents(
    axum::extract::State(backend): axum::extract::State<Arc<Backend>>,
    uri: axum::http::Uri,
) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
    let (issuer, tokens) = *backend.named.lock();
    let base = &backend.base;
    let document = if uri.path().contains("/oauth-protected-resource") {
        serde_json::json!({
            "resource": format!("{base}/mcp"),
            "authorization_servers": [format!("{base}/{issuer}")],
        })
    } else if uri.path().contains("/oauth-authorization-server") {
        serde_json::json!({
            "issuer": format!("{base}/{issuer}"),
            "authorization_endpoint": format!("{base}/authorize"),
            "token_endpoint": format!("{tokens}/token"),
            "code_challenge_methods_supported": ["S256"],
        })
    } else {
        let nothing = axum::Json(serde_json::Value::Null);
        return (axum::http::StatusCode::NOT_FOUND, nothing);
    };
    (axum::http::StatusCode::OK, axum::Json(document))
}

/// The `response_effect` of a call that `step` refuses with `told`.
async fn effect_of<T>(
    step: impl Future<Output = crate::Result<T>>,
    told: &str,
) -> Option<serde_json::Value> {
    let facts = delivery_facts::scope(async {
        let outcome = tokio::time::timeout(Duration::from_secs(10), step).await;
        let Err(crate::Error::SignInMoved(text)) = outcome.expect("answered promptly") else {
            panic!("a moved sign-in must surface");
        };
        let words = format!("backend 'listed-backend' {told}");
        assert!(text.starts_with(&words), "other words than: {words}");
        delivery_facts::snapshot()
    })
    .await;
    let mut fields = serde_json::Map::new();
    delivery_facts::record_fields(facts.as_ref(), false, &mut fields);
    fields.get("response_effect").cloned()
}

/// A tool call that starts a backend whose sign-in server or token host is no
/// longer the recorded one records `refused` on that call's delivery.
#[tokio::test]
async fn a_moved_sign_in_records_refused_on_a_lazy_start() {
    for (named, told) in MOVED {
        let dir = tempfile::tempdir().unwrap();
        let backend = Backend::open().await;
        let first = backend.client(dir.path()).initialize().await;
        assert!(first.is_ok(), "the first start");
        *backend.named.lock() = named;
        let transport = crate::transport::HttpTransport::new_with_oauth(
            &format!("{}/mcp", backend.base),
            std::collections::HashMap::new(),
            Duration::from_secs(5),
            true,
            Some(backend.client(dir.path())),
            None,
        )
        .unwrap();
        let effect = effect_of(transport.connect(), told).await;
        assert_eq!(effect, Some("refused".into()), "{told}");
    }
}

/// So does one whose token step looks the sign-in server up again, because a
/// sign-in was confirmed under another one.
#[cfg(feature = "webui")]
#[tokio::test]
async fn a_moved_sign_in_records_refused_on_the_token_step() {
    use crate::oauth::client::sign_in::{SignIn, SignInStatus};

    for (named, told) in MOVED {
        let dir = tempfile::tempdir().unwrap();
        let backend = Backend::open().await;
        let gate = Arc::new(LoginGate::default());
        let status = Arc::new(SignInStatus::new(SignIn::NeverSignedIn));
        let mut client = backend
            .client(dir.path())
            .with_login_gate(Arc::clone(&gate))
            .with_sign_in_status(Arc::clone(&status));
        assert!(client.initialize().await.is_ok(), "the first start");
        status.record_install("a sign-in under another server");
        *backend.named.lock() = named;
        let set_out = gate.set_out_now();
        let client = Arc::new(TokioMutex::new(client));
        let step = super::detach_token_step(client, gate, set_out, "listed-backend".to_owned());
        let effect = effect_of(step, told).await;
        assert_eq!(effect, Some("refused".into()), "{told}");
    }
}

/// A non-interactive token step (the health probe, an upstream task query,
/// a close) reads its token in the caller's task, and every such caller turns
/// a refused refresh into an answer of its own: it records no refusal.
#[tokio::test]
async fn a_non_interactive_refused_refresh_records_no_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let client = client_with_refused_refresh(dir.path()).await;
    let transport = crate::transport::HttpTransport::new_with_oauth(
        "http://127.0.0.1:1/mcp",
        std::collections::HashMap::new(),
        Duration::from_secs(5),
        true,
        Some(client),
        None,
    )
    .unwrap();
    let facts = delivery_facts::scope(crate::oauth::login_gate::non_interactive(async {
        let outcome = tokio::time::timeout(Duration::from_secs(10), transport.get_oauth_token())
            .await
            .expect("answered promptly");
        let error = outcome.expect_err("a refused refresh must surface");
        assert!(is_ssrf_refusal(&error), "{error}");
        delivery_facts::snapshot()
    }))
    .await;
    let mut fields = serde_json::Map::new();
    delivery_facts::record_fields(facts.as_ref(), false, &mut fields);
    assert_eq!(
        fields.get("response_effect"),
        Some(&"delivered".into()),
        "{fields:?}"
    );
}
