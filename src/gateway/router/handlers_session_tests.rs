// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! F9: session ids are minted by the gateway, never adopted, never empty.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::json;
use tokio::sync::broadcast::error::TryRecvError;
use tower::ServiceExt;

use super::session_owner;
use crate::gateway::auth::{AuthenticatedClient, anonymous_client};
use crate::gateway::router::create_router;
use crate::gateway::router::tests::test_router_app_state;
use crate::gateway::session_id::log_capture::{assert_fingerprinted, capture_debug};

fn unauthenticated(name: &str) -> AuthenticatedClient {
    AuthenticatedClient {
        name: name.to_string(),
        principal: crate::gateway::record_principal::InternalPrincipal::new(String::new()),
        ..anonymous_client()
    }
}

fn credential(principal: &str) -> AuthenticatedClient {
    AuthenticatedClient {
        name: "key".to_string(),
        principal: crate::gateway::auth::principal_of(principal),
        authenticated: true,
        ..anonymous_client()
    }
}

fn legacy_post(session: Option<&str>, body: &serde_json::Value) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("content-type", "application/json");
    if let Some(id) = session {
        builder = builder.header("mcp-session-id", id);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

fn ping() -> serde_json::Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})
}

fn session_header(response: &axum::response::Response) -> Option<String> {
    response
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from)
}

// F9-T1
#[tokio::test]
async fn an_empty_or_blank_session_id_is_never_a_session() {
    for blank in ["", "   "] {
        let (state, _store) = test_router_app_state().await;
        let router = create_router(Arc::clone(&state));
        let response = router
            .oneshot(legacy_post(Some(blank), &ping()))
            .await
            .unwrap();
        assert!(
            !state.multiplexer.has_session(blank),
            "{blank:?} must not become a session"
        );
        let minted = session_header(&response).expect("a minted id comes back");
        assert!(minted.starts_with("gw-"), "minted, not adopted: {minted:?}");
    }
}

// F9-T3b
#[tokio::test]
async fn a_client_chosen_id_is_replaced_on_get_and_post() {
    let chosen = "chosen-by-client";
    let (state, _store) = test_router_app_state().await;
    let get = Request::builder()
        .method("GET")
        .uri("/mcp")
        .header("accept", "text/event-stream")
        .header("mcp-session-id", chosen)
        .body(Body::empty())
        .unwrap();
    let post = legacy_post(Some(chosen), &ping());
    for request in [get, post] {
        let router = create_router(Arc::clone(&state));
        let response = router.oneshot(request).await.unwrap();
        let returned = session_header(&response).expect("a session id comes back");
        assert_ne!(returned, chosen, "the chosen id must not be echoed");
        assert!(returned.starts_with("gw-"), "minted: {returned:?}");
        assert!(!state.multiplexer.has_session(chosen));
    }
}

// F9-T3
#[tokio::test]
async fn a_presented_id_that_names_no_session_is_not_adopted() {
    let (state, _store) = test_router_app_state().await;
    let (id, _rx) = state
        .multiplexer
        .get_or_create_session_for(Some("chosen"), &session_owner(None));
    assert_ne!(id, "chosen");
    assert!(id.starts_with("gw-"), "minted: {id:?}");
    assert!(!state.multiplexer.has_session("chosen"));
}

// F9-T4
#[tokio::test]
async fn anonymous_sessions_are_kept_apart_by_their_minted_ids() {
    let (state, _store) = test_router_app_state().await;
    let m = &state.multiplexer;
    let anon = session_owner(None);
    let (a, _ra) = m.get_or_create_session_for(None, &anon);
    let (b, _rb) = m.get_or_create_session_for(None, &anon);
    assert_ne!(a, b);
    assert_eq!(m.get_or_create_session_for(Some(&a), &anon).0, a);
    assert_eq!(m.get_or_create_session_for(Some(&b), &anon).0, b);
    let (c, _rc) = m.get_or_create_session_for(Some("gw-not-live"), &anon);
    assert!(
        c != a && c != b && c != "gw-not-live",
        "a third, minted id: {c}"
    );
}

// F9-T4b
#[tokio::test]
async fn every_unauthenticated_caller_is_one_owner_class() {
    let public = unauthenticated("public");
    assert_eq!(session_owner(Some(&public)), session_owner(None));
    let (state, _store) = test_router_app_state().await;
    let m = &state.multiplexer;
    let (id, _rx) = m.get_or_create_session_for(None, &session_owner(Some(&public)));
    let (again, _rx2) = m.get_or_create_session_for(Some(&id), &session_owner(None));
    assert_eq!(again, id, "the holder of the minted id resumes it");
}

// F9-T6
#[tokio::test]
async fn credential_and_anonymous_sessions_never_resume_each_other() {
    let (state, _store) = test_router_app_state().await;
    let m = &state.multiplexer;
    let anon = session_owner(None);
    let cred = session_owner(Some(&credential("p1")));
    let (anon_id, _ra) = m.get_or_create_session_for(None, &anon);
    let (cred_id, _rc) = m.get_or_create_session_for(None, &cred);
    assert_ne!(
        m.get_or_create_session_for(Some(&anon_id), &cred).0,
        anon_id
    );
    assert_ne!(
        m.get_or_create_session_for(Some(&cred_id), &anon).0,
        cred_id
    );
}

fn delete(session: &str) -> Request<Body> {
    Request::builder()
        .method("DELETE")
        .uri("/mcp")
        .header("mcp-session-id", session)
        .body(Body::empty())
        .unwrap()
}

// F9-T5b
#[tokio::test]
async fn delete_treats_a_blank_id_as_absent() {
    let (state, _store) = test_router_app_state().await;
    for blank in ["", "  "] {
        let response = create_router(Arc::clone(&state))
            .oneshot(delete(blank))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{blank:?}");
    }
    let response = create_router(Arc::clone(&state))
        .oneshot(delete("gw-owned-by-nobody"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

fn elicit() -> serde_json::Value {
    json!({
        "jsonrpc": "2.0",
        "id": "confirm-1",
        "method": "elicitation/create",
        "params": {"message": "Delete everything?", "requestedSchema": {"type": "object"}}
    })
}

// F9-T2 (+ the legitimate round trip, which must keep working)
#[tokio::test]
async fn a_prompt_reaches_only_its_holder_and_only_its_holder_answers_it() {
    // GIVEN: auth off; anonymous B opens a stream presenting an id it chose,
    // and anonymous A opens its own stream presenting the same id
    let (state, _store) = test_router_app_state().await;
    let anon = session_owner(None);
    let m = &state.multiplexer;
    let (b_id, mut b_rx) = m.get_or_create_session_scoped(Some("gw-shared"), &anon, None);
    let (a_id, mut a_rx) = m.get_or_create_session_scoped(Some("gw-shared"), &anon, None);
    assert_ne!(a_id, b_id, "two callers never share one session");
    // WHEN: A asks for a prompt on the id it was handed
    let router = create_router(Arc::clone(&state));
    let a_for_call = a_id.clone();
    let call = tokio::spawn(async move {
        router
            .oneshot(legacy_post(Some(&a_for_call), &elicit()))
            .await
            .unwrap()
    });
    let prompt = tokio::time::timeout(Duration::from_secs(10), a_rx.recv())
        .await
        .expect("the prompt reaches the session that asked")
        .unwrap();
    let prompt_id = prompt.data["id"].as_str().unwrap().to_string();
    // AND: B answers first, on B's id and on the id both presented. Its answer
    // differs from A's, so one that got through shows in A's result.
    let decline = json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"action": "decline"}});
    for forged in [b_id.as_str(), "gw-shared"] {
        create_router(Arc::clone(&state))
            .oneshot(legacy_post(Some(forged), &decline))
            .await
            .unwrap();
    }
    // AND: A answers on its minted id
    let accept = json!({"jsonrpc": "2.0", "id": prompt_id, "result": {"action": "accept"}});
    create_router(Arc::clone(&state))
        .oneshot(legacy_post(Some(&a_id), &accept))
        .await
        .unwrap();
    let response = tokio::time::timeout(Duration::from_secs(5), call)
        .await
        .expect("A's own answer completes A's prompt")
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    // THEN: A's elicitation/create is answered with the result A sent, not B's
    assert_eq!(json["result"], json!({"action": "accept"}), "{json}");
    // AND: B's stream never carried the prompt. Every copy is queued before
    // the call starts to wait for its answer, so none can still be on its way.
    let leaked = b_rx.try_recv();
    assert!(
        matches!(leaked, Err(TryRecvError::Empty)),
        "B received A's prompt: {leaked:?}"
    );
}

/// The smallest sampling request the gateway passes on.
fn sample() -> serde_json::Value {
    let params = json!({"messages": [], "maxTokens": 1});
    json!({"jsonrpc": "2.0", "id": 7, "method": "sampling/createMessage", "params": params})
}

/// What a client gets back for `ask` when it answers the prompt that arrives
/// on its own session with `reply` (the prompt's `id` filled in here).
async fn answered(ask: serde_json::Value, mut reply: serde_json::Value) -> serde_json::Value {
    let (state, _store) = test_router_app_state().await;
    let owner = session_owner(None);
    let (id, mut rx) = state
        .multiplexer
        .get_or_create_session_scoped(None, &owner, None);
    let asking = create_router(Arc::clone(&state)).oneshot(legacy_post(Some(&id), &ask));
    let replying = async {
        let prompt = rx.recv().await.expect("the prompt is delivered");
        reply["jsonrpc"] = json!("2.0");
        reply["id"] = prompt.data["id"].clone();
        create_router(Arc::clone(&state))
            .oneshot(legacy_post(Some(&id), &reply))
            .await
            .unwrap()
    };
    let both = async { tokio::join!(asking, replying) };
    let (response, _) = tokio::time::timeout(crate::test_wait::HANG_BOUND, both)
        .await
        .expect("the reply ends the call");
    let body = axum::body::to_bytes(response.unwrap().into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice(&body).unwrap()
}

/// The answer to a sampling request is the client's own `result`, not its
/// whole reply inside another one.
#[tokio::test]
async fn a_sampling_request_is_answered_with_the_result_itself() {
    let said = json!({"role": "assistant", "model": "m"});
    let body = answered(sample(), json!({"result": said})).await;
    assert_eq!(body["result"], said, "{body}");
}

/// The same for a question put to the user.
#[tokio::test]
async fn an_elicitation_is_answered_with_the_result_itself() {
    let chosen = json!({"action": "accept", "content": {"name": "a"}});
    let body = answered(elicit(), json!({"result": chosen})).await;
    assert_eq!(body["result"], chosen, "{body}");
}

/// A client that replies with an error is answered with that error, not with
/// a success that has the error inside.
#[tokio::test]
async fn a_prompt_the_client_refuses_is_answered_with_its_error() {
    let refused = json!({"code": -1, "message": "the user said no", "data": {"why": "busy"}});
    for ask in [sample(), elicit()] {
        let method = ask["method"].clone();
        let body = answered(ask, json!({"error": refused})).await;
        assert_eq!(body["error"], refused, "{method}: {body}");
        assert!(body.get("result").is_none(), "{method}: {body}");
    }
}

/// JSON-RPC 2.0 allows a response a `result` or an `error`, never both. A reply
/// with both is no valid answer, so the asker gets an error and no result.
#[tokio::test]
async fn a_reply_with_both_an_error_and_a_result_is_answered_with_an_error_only() {
    let both = json!({
        "error": {"code": -1, "message": "the user said no"},
        "result": {"role": "assistant", "model": "m"}
    });
    let body = answered(sample(), both).await;
    assert!(body["error"]["code"].is_i64(), "{body}");
    assert!(body["error"]["message"].is_string(), "{body}");
    assert!(body.get("result").is_none(), "{body}");
}

// F9-T7: the session-creating and prompt-delivering flow logs fingerprints only
#[tokio::test]
async fn the_prompt_flow_logs_session_fingerprints_only() {
    let (state, _store) = test_router_app_state().await;
    let (captured, _guard) = capture_debug();
    // A fresh legacy POST mints a session (streaming.rs, handlers.rs "Meta-MCP request")
    let response = create_router(Arc::clone(&state))
        .oneshot(legacy_post(None, &ping()))
        .await
        .unwrap();
    let minted = session_header(&response).expect("minted id");
    // A live session asks for a prompt (proxy.rs "Sent elicitation/create")
    let (own, mut rx) = state
        .multiplexer
        .get_or_create_session_for(None, &session_owner(None));
    let router = create_router(Arc::clone(&state));
    let own_for_call = own.clone();
    let call = tokio::spawn(async move {
        router
            .oneshot(legacy_post(Some(&own_for_call), &elicit()))
            .await
            .unwrap()
    });
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("the prompt reaches the asking session")
        .unwrap();
    call.abort();
    let text = captured.text();
    assert_fingerprinted(&text, "Created new streaming session", &minted);
    assert_fingerprinted(&text, "Meta-MCP request", &minted);
    assert_fingerprinted(&text, "Sent elicitation/create", &own);
}

// F9-T7 (GET) and F9-T7c (DELETE, handlers.rs owned and unowned arms)
#[tokio::test]
async fn get_and_delete_log_session_fingerprints_only() {
    let (state, _store) = test_router_app_state().await;
    let (captured, _guard) = capture_debug();
    let get = Request::builder()
        .method("GET")
        .uri("/mcp")
        .header("accept", "text/event-stream")
        .body(Body::empty())
        .unwrap();
    let response = create_router(Arc::clone(&state))
        .oneshot(get)
        .await
        .unwrap();
    let streamed = session_header(&response).expect("minted id");
    drop(response);
    let (owned, _rx) = state
        .multiplexer
        .get_or_create_session_for(None, &session_owner(None));
    let unowned = "gw-7c1e0000-unowned-session";
    for id in [owned.as_str(), unowned] {
        create_router(Arc::clone(&state))
            .oneshot(delete(id))
            .await
            .unwrap();
    }
    let text = captured.text();
    assert_fingerprinted(&text, "Client connected to SSE stream", &streamed);
    assert_fingerprinted(&text, "Session terminated by client", &owned);
    assert_fingerprinted(&text, "No owned session for DELETE", unowned);
}

// F9-T1 (non-UTF-8 arm of the header rule; green today, kept as a regression row)
#[tokio::test]
async fn a_non_utf8_session_id_is_treated_as_absent() {
    let (state, _store) = test_router_app_state().await;
    let mut request = legacy_post(None, &ping());
    request.headers_mut().insert(
        "mcp-session-id",
        axum::http::HeaderValue::from_bytes(b"\xff\xfe").unwrap(),
    );
    let response = create_router(Arc::clone(&state))
        .oneshot(request)
        .await
        .unwrap();
    let minted = session_header(&response).expect("a minted id comes back");
    assert!(minted.starts_with("gw-"), "minted: {minted:?}");
}

// F9 amendment: the dashboard displays sessions by fingerprint, while the
// admin API that inspects a session by id keeps the raw id, its input.
#[cfg(feature = "cost-governance")]
#[tokio::test]
async fn the_dashboard_shows_session_fingerprints_and_the_admin_api_takes_raw_ids() {
    use crate::gateway::router::tests::{
        full_admin_auth_config, test_router_app_state_with_auth_and_config,
    };
    let (state, _store) = test_router_app_state_with_auth_and_config(
        &full_admin_auth_config(),
        crate::config::Config::default(),
    )
    .await;
    let raw = "gw-c057000-costed-session";
    state
        .meta_mcp
        .cost_tracker()
        .record(raw, None, "srv", "tool", 0, 1.0);
    let get = |uri: &str| {
        Request::builder()
            .method("GET")
            .uri(uri)
            .header("authorization", "Bearer scoped-key")
            .body(Body::empty())
            .unwrap()
    };
    let read = |response: axum::response::Response| async move {
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    };
    let dashboard = read(
        create_router(Arc::clone(&state))
            .oneshot(get("/ui/api/costs"))
            .await
            .unwrap(),
    )
    .await;
    let fp = crate::gateway::session_id::session_fp(raw);
    assert!(dashboard.contains(&fp), "{dashboard}");
    assert!(
        !dashboard.contains(raw),
        "the dashboard shows a raw session id: {dashboard}"
    );
    let inspected = read(
        create_router(Arc::clone(&state))
            .oneshot({
                let mut request = get("/api/costs");
                request
                    .headers_mut()
                    .insert("x-cost-session-id", raw.parse().unwrap());
                request
            })
            .await
            .unwrap(),
    )
    .await;
    assert!(
        inspected.contains(raw),
        "inspect-by-id finds the session: {inspected}"
    );
    // The admin API's own listing stays raw: it is where an admin gets the id to inspect.
    let listing = read(
        create_router(Arc::clone(&state))
            .oneshot(get("/api/costs"))
            .await
            .unwrap(),
    )
    .await;
    assert!(
        listing.contains(raw),
        "the admin listing keeps raw ids: {listing}"
    );
}
