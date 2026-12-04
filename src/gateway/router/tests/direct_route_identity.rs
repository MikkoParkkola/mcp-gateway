// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Agent-identity enforcement on the direct route.

use super::*;
use pretty_assertions::assert_eq;

#[tokio::test]
async fn direct_route_rejects_a_missing_agent_id_when_require_id_is_set() {
    let (state, _store) = direct_route_state_with_identity(crate::config::AgentIdentityConfig {
        enabled: true,
        require_id: true,
        known_agents: vec![],
        ..Default::default()
    })
    .await;
    let response = create_router(state)
        .oneshot(direct_route_call(None))
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "require_id is enforced on /mcp, so /mcp/{{name}} must refuse too"
    );
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json.pointer("/error/code"), Some(&json!(-32600)));
    let message = json
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("require_id"),
        "the refusal must name the policy that caused it, got: {message}"
    );
}

#[tokio::test]
async fn direct_route_rejects_an_agent_outside_the_allowlist() {
    let (state, _store) = direct_route_state_with_identity(crate::config::AgentIdentityConfig {
        enabled: true,
        require_id: true,
        known_agents: vec![crate::security::KnownAgent {
            source: crate::security::AgentSourceKey::Mtls,
            id: "known-agent".to_string(),
        }],
        ..Default::default()
    })
    .await;
    let response = create_router(state)
        .oneshot(direct_route_call_proven("stranger", None))
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "an agent absent from known_agents must not be admitted by URL choice"
    );
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json.pointer("/error/code"), Some(&json!(-32600)));
    let message = json
        .pointer("/error/message")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        message.contains("known_agents"),
        "the refusal must name the allowlist, got: {message}"
    );
}

#[tokio::test]
async fn direct_route_rejects_an_unlisted_agent_even_when_id_is_optional() {
    // The allowlist is independent of require_id: it applies whenever an
    // identity resolves. Documented wrongly before this row existed.
    let (state, _store) = direct_route_state_with_identity(crate::config::AgentIdentityConfig {
        enabled: true,
        require_id: false,
        known_agents: vec![crate::security::KnownAgent {
            source: crate::security::AgentSourceKey::Mtls,
            id: "known-agent".to_string(),
        }],
        ..Default::default()
    })
    .await;
    let response = create_router(state)
        .oneshot(direct_route_call_proven("stranger", None))
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "require_id: false governs the absent-ID case only, not the allowlist"
    );
}

#[tokio::test]
async fn direct_route_admits_an_absent_agent_id_when_it_is_optional() {
    // Control for the row above: with require_id false and no ID supplied the
    // guard stays out of the way, so the refusal there is the allowlist.
    let (state, _store) = direct_route_state_with_identity(crate::config::AgentIdentityConfig {
        enabled: true,
        require_id: false,
        known_agents: vec![crate::security::KnownAgent {
            source: crate::security::AgentSourceKey::Mtls,
            id: "known-agent".to_string(),
        }],
        ..Default::default()
    })
    .await;
    let response = create_router(state)
        .oneshot(direct_route_call(None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

/// A direct-route call whose caller PROVED an mTLS identity.
///
/// The parity rows below were written when a header was the only way to supply
/// an agent id, so they exercised a declared label and called it an agent. A
/// proven principal has to arrive the way the handler actually reads one — out
/// of request extensions, put there by the TLS layer — which is what this adds.
fn direct_route_call_proven(
    subject: &str,
    declared: Option<&str>,
) -> axum::http::Request<axum::body::Body> {
    let mut request = direct_route_call(declared);
    request
        .extensions_mut()
        .insert(crate::mtls::identity::CertIdentity::for_test(
            crate::mtls::identity::CertFields {
                common_name: Some(subject.to_string()),
                display_name: "cosmetic".to_string(),
                ..Default::default()
            },
        ));
    request
}

#[tokio::test]
async fn direct_route_admits_an_allowlisted_agent() {
    // Control: the guard refuses the two rows above because of identity, not
    // because it refuses the direct route outright.
    let (state, _store) = direct_route_state_with_identity(crate::config::AgentIdentityConfig {
        enabled: true,
        require_id: true,
        known_agents: vec![crate::security::KnownAgent {
            source: crate::security::AgentSourceKey::Mtls,
            id: "known-agent".to_string(),
        }],
        ..Default::default()
    })
    .await;
    let response = create_router(state)
        .oneshot(direct_route_call_proven("known-agent", None))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

/// A modern `tools/list` to `/mcp`, from a caller presenting `cert` (the TLS
/// layer's proof) and declaring `declared` in `X-Agent-ID`, if given.
fn modern_list(
    cert: Option<crate::mtls::CertIdentity>,
    declared: Option<&str>,
) -> axum::http::Request<axum::body::Body> {
    let frame = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {
        "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                  "io.modelcontextprotocol/clientCapabilities": {},
                  "io.modelcontextprotocol/clientInfo": {"name": "ExampleClient", "version": "1.0.0"}},
    }});
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/list");
    if let Some(id) = declared {
        builder = builder.header("x-agent-id", id);
    }
    let mut request = builder
        .body(axum::body::Body::from(frame.to_string()))
        .unwrap();
    if let Some(cert) = cert {
        request.extensions_mut().insert(cert);
    }
    request
}

/// A real client certificate naming `subject`, through the parser production
/// uses for a verified peer chain.
fn proven(subject: &str) -> crate::mtls::CertIdentity {
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, subject);
    #[allow(
        clippy::disallowed_methods,
        reason = "test code: a throwaway certificate key"
    )]
    let key = rcgen::KeyPair::generate().unwrap();
    let der = params.self_signed(&key).unwrap().der().to_vec();
    crate::mtls::CertIdentity::from_der(&der)
        .unwrap()
        .expect("names someone")
}

/// NFR.SEC.1 control 6, agent identity: with `require_id`, a modern request
/// that proved no identity is refused, one that proved a certificate identity
/// is served, and a declared `X-Agent-ID` label alone is refused.
#[tokio::test]
async fn control_6_a_modern_request_without_an_agent_id_is_refused() {
    let (mut state, _store) = modern_router_app_state().await;
    Arc::get_mut(&mut state)
        .expect("state is uniquely owned here")
        .agent_identity_config = crate::config::AgentIdentityConfig {
        enabled: true,
        require_id: true,
        ..Default::default()
    };
    let call = |request: axum::http::Request<axum::body::Body>| {
        let router = create_router(Arc::clone(&state));
        async move {
            let response = router.oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (
                status,
                serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
            )
        }
    };

    let (status, body) = call(modern_list(None, None)).await;
    assert_eq!(
        (status, body.pointer("/error/code")),
        (StatusCode::FORBIDDEN, Some(&json!(-32600))),
        "a modern request that proved no identity must be refused 403 with -32600 under require_id"
    );

    let (served, _) = call(modern_list(Some(proven("agent-1")), None)).await;
    assert_eq!(
        served,
        StatusCode::OK,
        "a caller that proved an identity must be served under require_id"
    );

    let (declared_only, _) = call(modern_list(None, Some("agent-1"))).await;
    assert_eq!(
        declared_only,
        StatusCode::FORBIDDEN,
        "a declared label satisfied require_id: an allowlist satisfied by self-declaration is not a control"
    );
}

/// A modern (2026-07-28) direct-route `tools/call` of `alpha/read`, request
/// `id`, idempotency key `shared`, from a caller whose certificate the TLS
/// layer proved, optionally also naming `subject` in the identity header.
/// Asserts a served JSON-RPC result; returns the body.
async fn keyed_direct_call(
    fx: &crate::gateway::router::direct_guards_fixture::Fx,
    id: u32,
    cert: crate::mtls::CertIdentity,
    subject: Option<&str>,
) -> Value {
    use crate::protocol::mrtr::IDEMPOTENCY_KEY_META;
    let frame = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": "read", "arguments": {},
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "ExampleClient", "version": "1.0.0"},
            IDEMPOTENCY_KEY_META: "shared",
        },
    }});
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp/alpha")
        .header("content-type", "application/json")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/call")
        .header("mcp-name", "read");
    if let Some(subject) = subject {
        builder = builder.header("x-gateway-identity-subject", subject);
    }
    let mut request = builder
        .body(axum::body::Body::from(frame.to_string()))
        .unwrap();
    request.extensions_mut().insert(cert);
    let response = fx.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::OK, "call {id}: {body}");
    assert!(
        body.get("error").is_none() && body["result"].is_object(),
        "call {id} must be a served result: {body}"
    );
    assert_eq!(
        (&body["jsonrpc"], &body["id"]),
        (&json!("2.0"), &json!(id)),
        "call {id} must answer as JSON-RPC 2.0 under its own id: {body}"
    );
    body
}

/// A real client certificate named only by the URI SAN `uri`, through the
/// parser production uses for a verified peer chain.
fn proven_uri(uri: &str) -> crate::mtls::CertIdentity {
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(uri).unwrap(),
    )];
    #[allow(
        clippy::disallowed_methods,
        reason = "test code: a throwaway certificate key"
    )]
    let key = rcgen::KeyPair::generate().unwrap();
    let der = params.self_signed(&key).unwrap().der().to_vec();
    crate::mtls::CertIdentity::from_der(&der)
        .unwrap()
        .expect("names someone")
}

/// The two counters a caller that resolves to no principal moves: a bypassed
/// response cache and a skipped idempotency guard.
const FAIL_CLOSED_COUNTERS: [&str; 2] = [
    "mcp_cache_bypass_total",
    "mcp_idempotency_guard_skipped_total",
];

/// One running total shared by every fail-closed counter handle.
#[derive(Clone, Default)]
struct FailClosedTotal(Arc<std::sync::atomic::AtomicU64>);

impl telemetry_metrics::CounterFn for FailClosedTotal {
    fn increment(&self, value: u64) {
        self.0.fetch_add(value, std::sync::atomic::Ordering::SeqCst);
    }
    fn absolute(&self, value: u64) {
        self.0.fetch_max(value, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A recorder that feeds [`FAIL_CLOSED_COUNTERS`] into one total and drops
/// every other metric. It needs no `metrics` feature: the counters are emitted
/// through the facade in every build.
struct FailClosedRecorder(FailClosedTotal);

impl telemetry_metrics::Recorder for FailClosedRecorder {
    fn describe_counter(
        &self,
        _: telemetry_metrics::KeyName,
        _: Option<telemetry_metrics::Unit>,
        _: telemetry_metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: telemetry_metrics::KeyName,
        _: Option<telemetry_metrics::Unit>,
        _: telemetry_metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: telemetry_metrics::KeyName,
        _: Option<telemetry_metrics::Unit>,
        _: telemetry_metrics::SharedString,
    ) {
    }
    fn register_counter(
        &self,
        key: &telemetry_metrics::Key,
        _: &telemetry_metrics::Metadata<'_>,
    ) -> telemetry_metrics::Counter {
        if FAIL_CLOSED_COUNTERS.contains(&key.name()) {
            telemetry_metrics::Counter::from_arc(Arc::new(self.0.clone()))
        } else {
            telemetry_metrics::Counter::noop()
        }
    }
    fn register_gauge(
        &self,
        _: &telemetry_metrics::Key,
        _: &telemetry_metrics::Metadata<'_>,
    ) -> telemetry_metrics::Gauge {
        telemetry_metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &telemetry_metrics::Key,
        _: &telemetry_metrics::Metadata<'_>,
    ) -> telemetry_metrics::Histogram {
        telemetry_metrics::Histogram::noop()
    }
}

/// Runs `case` on its own runtime under [`FailClosedRecorder`], then asserts
/// neither fail-closed counter moved. Every caller here resolves, so a
/// bypassed cache or a skipped guard would pass the call counts for the wrong
/// reason.
fn resolved(case: impl std::future::Future<Output = ()>) {
    let total = FailClosedTotal::default();
    let recorder = FailClosedRecorder(total.clone());
    telemetry_metrics::with_local_recorder(&recorder, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(Box::pin(case));
    });
    assert_eq!(
        total.0.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a resolvable caller was left unresolved (cache bypassed or guard skipped)"
    );
}

/// Two callers proving certificates with different URI SANs send one
/// idempotency key on the modern direct route, auth off: each reaches the
/// backend, neither is handed the other's stored result.
#[test]
fn direct_route_idempotency_separates_mtls_callers() {
    use crate::gateway::router::direct_guards_fixture::{Answer, auth_off, fixture};
    resolved(async {
        let fx = Box::pin(auth_off(fixture(Answer::Ok, |_| {}))).await;
        keyed_direct_call(&fx, 1, proven_uri("spiffe://example.test/alice"), None).await;
        let second = keyed_direct_call(&fx, 2, proven_uri("spiffe://example.test/bob"), None).await;
        assert_eq!(
            fx.calls.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "two certificates shared one idempotency entry: {second}"
        );
    });
}

/// Control for the row above: two certificates naming the same URI SAN send
/// the key twice, under different request ids, and the repeat is the stored
/// result, so the separation there is not the guard skipped for everyone.
#[test]
fn direct_route_same_mtls_caller_still_deduplicates() {
    use crate::gateway::router::direct_guards_fixture::{Answer, auth_off, fixture};
    resolved(async {
        let fx = Box::pin(auth_off(fixture(Answer::Ok, |_| {}))).await;
        let first =
            keyed_direct_call(&fx, 1, proven_uri("spiffe://example.test/alice"), None).await;
        let second =
            keyed_direct_call(&fx, 2, proven_uri("spiffe://example.test/alice"), None).await;
        assert_eq!(
            fx.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the keyed repeat ran twice: {second}"
        );
        assert_eq!(
            second["result"], first["result"],
            "the repeat is the first delivery's result"
        );
    });
}

/// Header trust is off by default: the identity header is ignored, so two
/// requests carrying one certificate (one URI SAN) are one caller and pool,
/// even though they name different subjects in the header.
#[test]
fn direct_route_ignores_identity_headers_for_a_certificate_when_trust_is_off() {
    use crate::gateway::router::direct_guards_fixture::{Answer, auth_off, fixture};
    resolved(async {
        let fx = Box::pin(auth_off(fixture(Answer::Ok, |_| {}))).await;
        let cert = || proven_uri("spiffe://example.test/one");
        let first = keyed_direct_call(&fx, 1, cert(), Some("alice")).await;
        let second = keyed_direct_call(&fx, 2, cert(), Some("bob")).await;
        assert_eq!(
            fx.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "untrusted headers split one certificate caller: {second}"
        );
        assert_eq!(
            second["result"], first["result"],
            "the repeat is the first delivery's result"
        );
    });
}
