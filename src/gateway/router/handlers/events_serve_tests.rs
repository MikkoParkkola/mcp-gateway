// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `serve`, the dispatcher's `events/*` arm, on an intake built from a real
//! request.

use axum::body::Body;
use axum::http::Request;

use super::serve;
use crate::gateway::auth::AuthenticatedClient;
use crate::gateway::meta_mcp::InvokeScope;
use crate::gateway::router::CallerStanding;
use crate::gateway::router::handlers::dispatch_intake::intake;
use crate::gateway::router::tests::test_router_app_state;
use crate::security::audit::CredentialKind;

/// An authenticated API-key client whose matched secret the request does not
/// name. The auth layer always names it; a request without it has no secret
/// to bind the subscription holder to.
fn unbound_api_key_client() -> AuthenticatedClient {
    AuthenticatedClient {
        previous_secret: false,
        name: "alice".to_owned(),
        rate_limit: 0,
        backends: vec!["*".to_owned()],
        allowed_tools: None,
        denied_tools: None,
        admin: false,
        principal: crate::gateway::auth::principal_of("secret"),
        quota_principal: None,
        authenticated: true,
        credential_kind: CredentialKind::ApiKey,
    }
}

/// A credential events cannot keep is refused with -32603 naming why, under
/// the request's own id, before any backend is listed. The ping intake is a
/// fixture for calling `serve` directly: the refusal comes before `answer`
/// dispatches on the method. Mutant: the refusal arm answers anything else.
#[tokio::test]
async fn serve_refuses_a_credential_events_cannot_keep() {
    let (state, store) = test_router_app_state().await;
    let hub = crate::events::EventsHub::open(
        &crate::config::EventsConfig::default(),
        &store.path().join("events"),
    )
    .expect("the events hub opens");
    state.meta_mcp.set_events(std::sync::Arc::clone(&hub));
    let mut request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#))
        .unwrap();
    // The router's outer layer pins a generation before intake runs.
    request
        .extensions_mut()
        .insert(state.live_config.generation());
    request.extensions_mut().insert(unbound_api_key_client());
    let Ok((_, _, admitted)) = intake(&state, request).await else {
        panic!("intake refused the request");
    };
    let scope = InvokeScope::allow_all(CallerStanding::Standard);
    let answer = serve(&state, &admitted, admitted.id.clone(), scope, None).await;
    assert!(answer.result.is_none(), "nothing was listed");
    assert_eq!(
        answer.id.as_ref(),
        Some(&admitted.id),
        "the refusal keeps the request id"
    );
    let error = answer.error.expect("the credential is refused");
    assert_eq!(
        error.code,
        crate::error::rpc_codes::INTERNAL_ERROR,
        "{error:?}"
    );
    assert!(
        error.message.contains("matched secret"),
        "the refusal names why: {error:?}"
    );
}

/// The stream arm refuses a credential events cannot keep the same way: a
/// JSON-RPC internal error under the request's id, never a stream.
#[tokio::test]
async fn stream_refuses_a_credential_events_cannot_keep() {
    let (state, store) = test_router_app_state().await;
    let hub = crate::events::EventsHub::open(
        &crate::config::EventsConfig::default(),
        &store.path().join("events"),
    )
    .expect("the events hub opens");
    state.meta_mcp.set_events(std::sync::Arc::clone(&hub));
    let mut request = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#))
        .unwrap();
    request
        .extensions_mut()
        .insert(state.live_config.generation());
    request.extensions_mut().insert(unbound_api_key_client());
    let Ok((_, _, admitted)) = intake(&state, request).await else {
        panic!("intake refused the request");
    };
    let scope = InvokeScope::allow_all(CallerStanding::Standard);
    let response =
        super::stream::serve(&state, &admitted, admitted.id.clone(), scope, (None, None)).await;
    assert!(
        response
            .extensions()
            .get::<crate::gateway::streaming::Unframed>()
            .is_some(),
        "a refusal is plain JSON: the request-scoped framing must leave it alone"
    );
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a bounded body");
    let answer: serde_json::Value = serde_json::from_slice(&bytes).expect("plain JSON");
    assert_eq!(answer["id"], 7, "{answer}");
    assert_eq!(
        answer["error"]["code"],
        crate::error::rpc_codes::INTERNAL_ERROR,
        "{answer}"
    );
}
