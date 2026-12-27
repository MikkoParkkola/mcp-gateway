// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The HTTP routes: who can be asked depends on whether the gateway can tie the
//! answer to the caller, and one caller's declaration never becomes another's.

use std::sync::Arc;
use std::time::Duration;

use axum::http::request::Builder;
use mcp_gateway::backend::Backend;
use mcp_gateway::config::{AuthConfig, BackendConfig, FailsafeConfig, TransportConfig};
use serde_json::{Value, json};

use super::common::{self, AppState, Body, Fixture, Request, ServiceExt, create_router};
use super::fake::{APPROVE, Fake, PAIR, READ};
use super::{BACKEND, answering, declaring, form, invoke};

pub const API_KEY: &str = "form-key";
pub const OTHER_KEY: &str = "other-key";

pub struct Gateway {
    pub fake: Fake,
    pub state: Arc<AppState>,
    /// The key its usual caller presents, empty when there is no sign-in.
    pub key: &'static str,
    _store: tempfile::TempDir,
}

/// `request` with the caller's key on it; without a key, no such header.
pub fn signed(request: Builder, key: &str) -> Builder {
    if key.is_empty() {
        return request;
    }
    request.header("authorization", format!("Bearer {key}"))
}

#[derive(Clone, Copy)]
enum Era {
    Modern,
    Older,
}

impl Gateway {
    pub async fn start(auth: Option<AuthConfig>) -> Self {
        let key = if auth.is_some() { API_KEY } else { "" };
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
            key,
            _store: store,
        }
    }

    /// Callers present an API key, which an answer can be tied to.
    pub async fn keyed() -> Self {
        let key = common::api_key(API_KEY, 0, None);
        let mut other = common::api_key(OTHER_KEY, 0, None);
        other.name = "other".to_string();
        Self::start(Some(common::auth_with(vec![key, other], None))).await
    }

    async fn call(&self, uri: &str, era: Era, params: Value) -> Value {
        self.call_as(API_KEY, uri, era, params).await
    }

    async fn call_as(&self, key: &str, uri: &str, era: Era, params: Value) -> Value {
        let name = params["name"].as_str().expect("a tool name").to_string();
        let headers = match era {
            Era::Modern => vec![
                ("mcp-protocol-version", "2026-07-28"),
                ("mcp-method", "tools/call"),
                ("mcp-name", name.as_str()),
            ],
            Era::Older => Vec::new(),
        };
        self.post(key, uri, &headers, "tools/call", params).await.1
    }

    /// An older client's session, opened with `capabilities` in its handshake.
    pub async fn open_session(&self, key: &str, capabilities: Value) -> String {
        let params = json!({"protocolVersion": "2025-11-25", "capabilities": capabilities,
            "clientInfo": {"name": "form-client", "version": "1"}});
        let (session, reply) = self.post(key, "/mcp", &[], "initialize", params).await;
        session.unwrap_or_else(|| panic!("no session: {reply}"))
    }

    /// A call on a session opened earlier. Returns the session it ran on too.
    pub async fn call_on(
        &self,
        key: &str,
        session: &str,
        params: Value,
    ) -> (Option<String>, Value) {
        let headers = [("mcp-session-id", session)];
        self.post(key, "/mcp", &headers, "tools/call", params).await
    }

    /// The session named in the response, if any, and the reply.
    pub async fn post(
        &self,
        key: &str,
        uri: &str,
        headers: &[(&str, &str)],
        method: &str,
        params: Value,
    ) -> (Option<String>, Value) {
        let mut request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json");
        request = signed(request, key);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let response = create_router(Arc::clone(&self.state))
            .oneshot(request.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("the router answers");
        let session = response
            .headers()
            .get("mcp-session-id")
            .map(|id| id.to_str().expect("a session id").to_string());
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        let reply = serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {}", String::from_utf8_lossy(&bytes)));
        (session, reply)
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

/// The gateway cannot tie a newer client's retry to a caller nobody named, so
/// it does not invite the question. An older client answers on its session.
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

/// Two clients with keys of their own share the backend's connection: while the
/// first one's form is open, during a call of each, and for the same read.
#[tokio::test]
async fn a_declaration_does_not_reach_a_client_with_another_key() {
    let gateway = Gateway::keyed().await;
    let other = |tool, who| {
        let params = declaring(invoke(tool, who), &json!({}));
        gateway.call_as(OTHER_KEY, "/mcp", Era::Modern, params)
    };
    let approve = declaring(invoke(APPROVE, "asker"), &form());
    let asked = gateway.call("/mcp", Era::Modern, approve.clone()).await;
    let refused = other(APPROVE, "other").await;
    let (pair, _) = tokio::join!(
        gateway.call(
            "/mcp",
            Era::Modern,
            declaring(invoke(PAIR, "asker-pair"), &form())
        ),
        other(PAIR, "other-pair"),
    );
    let done = gateway
        .call("/mcp", Era::Modern, answering(approve, &asked))
        .await;
    assert_eq!(
        gateway.fake.overlapped(),
        2,
        "premise: the calls overlapped"
    );
    assert_eq!(gateway.fake.declared("asker"), [form(), form()], "{done}");
    assert_eq!(gateway.fake.declared("asker-pair"), [form()], "{pair}");
    assert_eq!(gateway.fake.declared("other"), [json!({})], "{refused}");
    assert_eq!(gateway.fake.declared("other-pair"), [json!({})]);

    let read = declaring(invoke(READ, "same"), &form());
    let full = gateway.call("/mcp", Era::Modern, read).await;
    let short = other(READ, "same").await;
    assert_eq!(gateway.fake.declared("same"), [form(), json!({})]);
    assert!(full.to_string().contains("full list"), "{full}");
    assert!(short.to_string().contains("short list"), "{short}");
}

/// A session kept open across another client's declarations gains none of them,
/// whether the other client made them at its handshake or on a call.
#[tokio::test]
async fn a_reused_session_gains_nothing_from_a_client_with_another_key() {
    let gateway = Gateway::keyed().await;
    let session = gateway.open_session(OTHER_KEY, json!({})).await;
    gateway
        .call_on(OTHER_KEY, &session, invoke(READ, "first"))
        .await;

    let asker = gateway.open_session(API_KEY, form()).await;
    assert_ne!(asker, session, "premise: each client has its own session");
    gateway
        .call_on(API_KEY, &asker, invoke(READ, "asker-session"))
        .await;
    let read = declaring(invoke(READ, "asker"), &form());
    let reply = gateway.call("/mcp", Era::Modern, read).await;
    assert_eq!(gateway.fake.declared("asker"), [form()], "{reply}");

    let (ran_on, reply) = gateway
        .call_on(OTHER_KEY, &session, invoke(READ, "again"))
        .await;
    assert_eq!(ran_on, Some(session), "premise: the session was reused");
    for who in ["first", "again"] {
        assert_eq!(gateway.fake.declared(who), [json!({})], "{who}: {reply}");
    }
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
