// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The HTTP routes: who can be asked depends on whether the gateway can tie the
//! answer to the caller, and one caller's declaration never becomes another's.

use std::sync::Arc;
use std::time::Duration;

use mcp_gateway::backend::Backend;
use mcp_gateway::config::{AuthConfig, BackendConfig, FailsafeConfig, TransportConfig};
use serde_json::{Value, json};

use super::common::{self, AppState, Body, Fixture, Request, ServiceExt, create_router};
use super::fake::{APPROVE, Fake, PAIR, READ};
use super::{BACKEND, answering, declaring, form, invoke};

const API_KEY: &str = "form-key";

struct Gateway {
    fake: Fake,
    state: Arc<AppState>,
    _store: tempfile::TempDir,
}

#[derive(Clone, Copy)]
enum Era {
    Modern,
    Older,
}

impl Gateway {
    async fn start(auth: Option<AuthConfig>) -> Self {
        let mut fixture = Fixture::default();
        if let Some(auth) = auth {
            fixture.auth = auth;
        }
        let (state, store) = common::state(fixture).await;
        let fake = Fake::start().await;
        let config = BackendConfig {
            enabled: true,
            transport: TransportConfig::Http {
                http_url: fake.url.clone(),
                streamable_http: Some(true),
                protocol_version: None,
            },
            ..BackendConfig::default()
        };
        let backend = Backend::new(
            BACKEND,
            config,
            &FailsafeConfig::default(),
            Duration::from_secs(60),
        );
        assert!(state.backends.register(Arc::new(backend)));
        Self {
            fake,
            state,
            _store: store,
        }
    }

    /// Callers present an API key, which an answer can be tied to.
    async fn keyed() -> Self {
        let key = common::api_key(API_KEY, 0, None);
        Self::start(Some(common::auth_with(vec![key], None))).await
    }

    async fn call(&self, uri: &str, era: Era, params: Value) -> Value {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {API_KEY}"));
        if matches!(era, Era::Modern) {
            request = request
                .header("mcp-protocol-version", "2026-07-28")
                .header("mcp-method", "tools/call")
                .header("mcp-name", params["name"].as_str().expect("a tool name"));
        }
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params});
        let response = create_router(Arc::clone(&self.state))
            .oneshot(request.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("the router answers");
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&bytes)))
    }
}

/// The direct route and the meta-tool, each without a session.
#[tokio::test]
async fn an_approval_form_completes_for_a_caller_with_an_api_key() {
    let gateway = Gateway::keyed().await;
    let direct = json!({"name": APPROVE, "arguments": {"who": "direct"}});
    for (uri, who, params) in [
        ("/mcp/fixture", "direct", direct),
        ("/mcp", "meta", invoke(APPROVE, "meta")),
    ] {
        let params = declaring(params, &form());
        let asked = gateway.call(uri, Era::Modern, params.clone()).await;
        assert_eq!(gateway.fake.declared(who), [form()], "{who}: {asked}");
        let done = gateway
            .call(uri, Era::Modern, answering(params, &asked))
            .await;
        assert_eq!(
            gateway.fake.declared(who),
            [form(), form()],
            "{who}: {done}"
        );
        assert!(done.to_string().contains("approved"), "{who}: {done}");
    }
}

/// The gateway cannot tie an answer to a caller nobody named, so it does not
/// invite the question.
#[tokio::test]
async fn an_anonymous_caller_declares_nothing_to_the_server() {
    let gateway = Gateway::start(None).await;
    let params = declaring(invoke(APPROVE, "anonymous"), &form());
    let reply = gateway.call("/mcp", Era::Modern, params).await;
    assert_eq!(gateway.fake.declared("anonymous"), [json!({})], "{reply}");
}

/// Without a session an older client has nowhere to have declared anything.
#[tokio::test]
async fn an_older_client_without_a_session_declares_nothing() {
    let gateway = Gateway::keyed().await;
    let reply = gateway
        .call("/mcp", Era::Older, invoke(READ, "older"))
        .await;
    assert_eq!(gateway.fake.declared("older"), [json!({})], "{reply}");
}

/// Before, during and after another caller's declaration on one connection.
#[tokio::test]
async fn a_declaration_does_not_reach_another_call_on_the_same_connection() {
    let gateway = Gateway::keyed().await;
    let plain = |tool, who| declaring(invoke(tool, who), &json!({}));
    gateway
        .call("/mcp", Era::Modern, plain(READ, "before"))
        .await;
    tokio::join!(
        gateway.call("/mcp", Era::Modern, plain(PAIR, "during")),
        gateway.call(
            "/mcp",
            Era::Modern,
            declaring(invoke(PAIR, "asker"), &form())
        ),
    );
    gateway
        .call("/mcp", Era::Modern, plain(READ, "after"))
        .await;
    assert_eq!(
        gateway.fake.overlapped(),
        2,
        "premise: the calls overlapped"
    );
    for who in ["before", "during", "after"] {
        assert_eq!(gateway.fake.declared(who), [json!({})], "{who}");
    }
    assert_eq!(gateway.fake.declared("asker"), [form()]);
}

/// Equal calls in flight together are not joined when only one declares.
#[tokio::test]
async fn equal_calls_in_flight_stay_apart_when_only_one_declares() {
    let gateway = Gateway::keyed().await;
    let call = |capabilities: &Value| {
        let params = declaring(invoke(PAIR, "equal"), capabilities);
        gateway.call("/mcp", Era::Modern, params)
    };
    let (asker, plain) = tokio::join!(call(&form()), call(&json!({})));
    let declared = gateway.fake.declared("equal");
    assert_eq!(declared.len(), 2, "{asker} and {plain}");
    assert_eq!(
        gateway.fake.overlapped(),
        2,
        "premise: the calls overlapped"
    );
    assert!(declared.contains(&form()), "{declared:?}");
    assert!(declared.contains(&json!({})), "{declared:?}");
    assert!(asker.to_string().contains("full list"), "{asker}");
    assert!(plain.to_string().contains("short list"), "{plain}");
}
