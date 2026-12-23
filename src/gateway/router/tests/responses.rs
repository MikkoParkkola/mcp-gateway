// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Backend-handler responses on the direct route.
use super::*;
use pretty_assertions::assert_eq;

#[tokio::test]
async fn backend_handler_required_mint_without_route_audit_fails_closed_generically() {
    // Operator-misconfig fail-OPEN guard on the DIRECT route: a
    // `required` backend whose per-user credential mints successfully but whose
    // route-side transparency log is UNCONFIGURED must fail closed (500) — never
    // ship the credential without a durable audit record. CWE-209: the 500 body
    // must be a GENERIC client message, never the transparency-log path / IO
    // error.
    use crate::identity_propagation::{
        IdentityPropagationConfig, PropagationStrategyKind, SessionMode,
    };
    use crate::key_server::oidc::VerifiedIdentity;

    let config = BackendConfig {
        transport: crate::config::TransportConfig::Http {
            http_url: "https://mem.internal/mcp".to_string(),
            streamable_http: true,
            protocol_version: None,
        },
        identity_propagation: Some(IdentityPropagationConfig {
            strategy: PropagationStrategyKind::SignedAssertion,
            audience: "https://mem.internal/mcp".to_string(),
            required: true,
            session_mode: SessionMode::Stateless,
            token_exchange_endpoint: None,
            token_exchange_scope: None,
        }),
        enabled: true,
        ..BackendConfig::default()
    };
    let backend = Arc::new(Backend::new(
        "demo",
        config,
        &FailsafeConfig::default(),
        Duration::from_secs(60),
    ));
    let (state, _store) = test_router_app_state_minting_without_route_audit(backend).await;
    let router = create_router(state);

    let mut request = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp/demo")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": "read", "arguments": {} }
            })
            .to_string(),
        ))
        .unwrap();
    // Inject a verified end-user identity so the required backend actually MINTS
    // a per-user credential. Auth is disabled in this test state, so the
    // middleware does not overwrite the extension.
    request.extensions_mut().insert(
        VerifiedIdentity::new(
            "alice".to_string(),
            "alice@corp".to_string(),
            None,
            vec![],
            "https://idp".to_string(),
        )
        .with_trusted_email(),
    );

    let response = router.oneshot(request).await.unwrap();

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let msg = json["error"]["message"].as_str().unwrap();
    // Generic client-facing message — the whole point of the CWE-209 fix.
    assert_eq!(msg, "identity-propagation audit unavailable");
    // Defense-in-depth: no filesystem path or IO detail leaks to the client.
    assert!(!msg.contains('/'), "must not leak a filesystem path: {msg}");
    assert!(
        !msg.to_lowercase().contains("write failed"),
        "must not leak audit IO detail: {msg}"
    );
}
