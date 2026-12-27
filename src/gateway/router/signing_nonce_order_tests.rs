// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-7736: under `standard`, a `gateway_invoke` nonce is judged after the
//! invocation policy on the real `/mcp` route, as `prepare_signing_invocation`
//! orders it. A denied call gets the policy refusal and counts no nonce
//! rejection; an allowed one is still refused for its malformed nonce, once.
//! On `/mcp` the denied call is answered by the router's scope check
//! (`authorize_tool_target`); `policy_refusal_is_not_counted_as_a_nonce_rejection`
//! pins the same order inside `prepare_signing_invocation`.
//!
//! MIK-7928: under `hardened` the order inverts: every `tools/call` is
//! signed, and a malformed nonce is refused before policy.
//!
//! The route is driven on a current-thread runtime inside the scoped metrics
//! recorder (`nonce_metrics_support::observe`), so every metric the request
//! emits is seen.

use std::sync::Arc;
use std::time::Duration;

use axum::body::to_bytes;
use axum::http::StatusCode;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{AppState, create_router};
use crate::config::{ApiKeyConfig, ApiKeyKind, AuthConfig};
use crate::gateway::meta_mcp::MetaMcp;
use crate::gateway::meta_mcp::signing::SigningScope;
use crate::security::SecurityPosture;
use crate::security::message_signing::MessageSigner;
use crate::security::message_signing::nonce_metrics_support::{
    INVALID_REFUSAL, assert_no_rejections, assert_single_rejection, observe,
};

const SIGNING_SECRET: &[u8] = b"nonce-order-signing-secret-at-least-32-bytes";

/// Auth on, one key `k` of `kind` scoped to backend `alpha`, its tool
/// `hidden` denied.
fn key_for_alpha(kind: ApiKeyKind) -> AuthConfig {
    AuthConfig {
        enabled: true,
        bearer_token: None,
        api_keys: vec![ApiKeyConfig {
            key: None,
            key_sha256: Some(crate::config::api_key_digest_spec(b"k")),
            expires_at: None,
            name: "alpha-client".to_string(),
            rate_limit: 0,
            backends: vec!["alpha".to_string()],
            allowed_tools: None,
            denied_tools: Some(vec!["hidden".to_string()]),
            admin: false,
            kind,
            ..Default::default()
        }],
        public_paths: vec!["/health".to_string()],
        client_circuit_breaker: None,
        single_user: false,
        dashboard_session: crate::config::DashboardSessionConfig::default(),
    }
}

/// The fixture with signing on under `posture`, through the production entry
/// point. `hardened` refuses a shared key, so its caller holds a personal one.
async fn signed_state(
    posture: SecurityPosture,
) -> (Arc<AppState>, crate::gateway::router::tests::FixtureDir) {
    let kind = match posture {
        SecurityPosture::Hardened => ApiKeyKind::Personal,
        SecurityPosture::Standard => ApiKeyKind::Shared,
    };
    let (mut state, store) =
        super::tests::test_router_app_state_with_auth(&key_for_alpha(kind)).await;
    let app = Arc::get_mut(&mut state).expect("the fixture state is exclusively owned");
    // The route reads the posture the process started with.
    let mut config = (*app.live_config.get()).clone();
    config.security.posture = posture;
    app.live_config = Arc::new(crate::config_reload::LiveConfig::with_auth(
        config,
        std::sync::Arc::clone(app.live_config.generation().auth()),
    ));
    // The key's own backend exists, so `alpha` is allowed, not absent
    // (MIK-8387 S1 answers an unregistered in-scope name as missing); `gamma`
    // is registered outside the key's scope, R1's parity cell.
    for name in ["alpha", "gamma"] {
        assert!(app.backends.register(Arc::new(crate::backend::Backend::new(
            name,
            crate::config::BackendConfig::default(),
            &crate::config::FailsafeConfig::default(),
            Duration::from_secs(60),
        ))));
    }
    let mut meta = MetaMcp::new(Arc::clone(&app.backends));
    meta.enable_message_signing(
        MessageSigner::new(SIGNING_SECRET.to_vec(), None, "order".to_owned()),
        Duration::from_secs(300),
        false,
    );
    meta.set_signing_scope(SigningScope::of(posture));
    app.meta_mcp = Arc::new(meta);
    (state, store)
}

/// A `gateway_invoke` of `server` carrying `nonce`; `null` is the malformed
/// shape. Under `hardened` it is a 2026-07-28 call: a legacy one is served
/// only inside a session.
fn invoke_with_nonce(posture: SecurityPosture, server: &str, nonce: &Value) -> String {
    let mut request = json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "gateway_invoke", "arguments": {
            "server": server, "tool": "read", "arguments": {}, "nonce": nonce,
        }},
    });
    if posture == SecurityPosture::Hardened {
        request["params"]["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        });
    }
    request.to_string()
}

async fn post(state: Arc<AppState>, posture: SecurityPosture, body: String) -> (StatusCode, Value) {
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("authorization", "Bearer k");
    // The headers a 2026-07-28 call carries; without them it reads as legacy.
    if posture == SecurityPosture::Hardened {
        builder = builder
            .header("mcp-protocol-version", "2026-07-28")
            .header("mcp-method", "tools/call")
            .header("mcp-name", "gateway_invoke");
    }
    let request = builder.body(axum::body::Body::from(body)).unwrap();
    let response = create_router(state).oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    // A streamed answer carries the message on its `data:` line.
    let text = String::from_utf8_lossy(&bytes);
    let message = text
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .unwrap_or(&text);
    (
        status,
        serde_json::from_str(message.trim()).unwrap_or(Value::Null),
    )
}

/// [`observed_call`] of `server`'s `read`, carrying `nonce`.
fn observed(
    posture: SecurityPosture,
    server: &str,
    nonce: &Value,
) -> (
    Value,
    Vec<crate::security::message_signing::nonce_metrics_support::Observed>,
) {
    observed_call(posture, invoke_with_nonce(posture, server, nonce))
}

/// One request on a current-thread runtime, observed by the scoped recorder.
fn observed_call(
    posture: SecurityPosture,
    request: String,
) -> (
    Value,
    Vec<crate::security::message_signing::nonce_metrics_support::Observed>,
) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (state, _store) = runtime.block_on(signed_state(posture));
    let ((_, body), events) = observe(|| runtime.block_on(post(state, posture, request)));
    (body, events)
}

/// R1 (the ticket's fail-fast, route level), as MIK-8387 left it: a scoped
/// key's `gateway_invoke` of a backend outside its scope answers as a
/// registered backend outside its scope does (`gamma`), whether or not the
/// name is registered, and counts no nonce rejection. Under a malformed nonce
/// that answer is today's withheld-path answer (MIK-8361), not the policy's;
/// its fix is MIK-8446.
#[test]
fn a_denied_invoke_with_a_malformed_nonce_answers_as_a_registered_denied_one() {
    let (body, events) = observed(SecurityPosture::Standard, "beta", &Value::Null);
    assert!(body["error"].is_object(), "the call is refused: {body}");
    assert_ne!(body["error"]["message"], json!(INVALID_REFUSAL), "{body}");
    assert_no_rejections(&events);
    let (registered, _) = observed(SecurityPosture::Standard, "gamma", &Value::Null);
    assert_eq!(body, registered, "beta answers unlike the registered gamma");
}

/// R1b: the same for a tool the key may not see on its own, registered
/// backend. It is answered before signing reads the nonce, so no rejection is
/// counted, and the answer then cannot be signed over that nonce: -32603.
#[test]
fn a_hidden_tool_with_a_malformed_nonce_counts_no_nonce_rejection() {
    let call = invoke_with_nonce(SecurityPosture::Standard, "alpha", &Value::Null)
        .replace("\"read\"", "\"hidden\"");
    let (body, events) = observed_call(SecurityPosture::Standard, call);
    assert_eq!(body["error"]["code"], json!(-32603), "{body}");
    assert_no_rejections(&events);
}

/// Throwaway: print the whole answers for a hidden, a missing and a visible
/// name on `alpha`, with its tool list known and with it unknown.
#[test]
fn probe_a_hidden_and_a_missing_name_with_a_malformed_nonce() {
    let posture = SecurityPosture::Standard;
    for listed in [true, false] {
        for name in ["hidden", "absent", "read"] {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime");
            let (state, _store) = runtime.block_on(signed_state(posture));
            if listed {
                let tools = ["read", "hidden"].map(|tool| {
                    serde_json::from_value::<crate::protocol::Tool>(
                        json!({"name": tool, "inputSchema": {"type": "object"}}),
                    )
                    .expect("a tool")
                });
                let alpha = state.backends.get("alpha").expect("registered");
                alpha.prefill_tools_for_test(tools.to_vec());
            }
            let call = invoke_with_nonce(posture, "alpha", &Value::Null)
                .replace("\"read\"", &format!("\"{name}\""));
            let ((status, body), events) = observe(|| runtime.block_on(post(state, posture, call)));
            println!(
                "listed={listed} {name}: {status} {body} events={}",
                events.len()
            );
        }
    }
}

/// R2 (control): the same call, allowed by policy, is still refused for its
/// malformed nonce, and counted once.
#[test]
fn an_allowed_invoke_with_a_malformed_nonce_is_still_refused_and_counted() {
    let (body, events) = observed(SecurityPosture::Standard, "alpha", &Value::Null);
    assert_eq!(body["error"]["code"], json!(-32602), "{body}");
    assert_eq!(body["error"]["message"], json!(INVALID_REFUSAL), "{body}");
    assert_single_rejection(&events, "invalid");
}

/// MIK-7928 (inverse): under `hardened` the same denied call is refused for
/// its malformed nonce, before policy, and counted once.
#[test]
fn a_hardened_denied_invoke_with_a_malformed_nonce_is_refused_for_the_nonce() {
    let (body, events) = observed(SecurityPosture::Hardened, "beta", &Value::Null);
    assert_eq!(body["error"]["code"], json!(-32602), "{body}");
    assert_eq!(body["error"]["message"], json!(INVALID_REFUSAL), "{body}");
    assert_single_rejection(&events, "invalid");
}
