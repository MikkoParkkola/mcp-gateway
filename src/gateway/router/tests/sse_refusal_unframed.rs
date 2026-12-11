// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A request refused by `/mcp`'s request checks, before the dispatch, answers
//! plain `application/json` carrying one JSON-RPC error, even when the client
//! offered `text/event-stream`: there is no result to frame, and SEP-3415 asks
//! for "a JSON-RPC error and no stream". An error the dispatch itself produced
//! keeps the event-stream framing the client asked for.

use crate::gateway::router::direct_guards_fixture::{Answer, Fx, fixture, fixture_hardened_signed};
use axum::body::to_bytes;
use axum::http::StatusCode;
use pretty_assertions::assert_eq;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const KEY: &str = "k-std";
const REVISION: &str = "2026-07-28";

/// Complete modern request metadata, declaring no client capability.
fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": REVISION,
        "io.modelcontextprotocol/clientCapabilities": {},
        "io.modelcontextprotocol/clientInfo": { "name": "SseRefusal", "version": "1.0.0" }
    })
}

/// POST `method` to `/mcp` offering both body shapes, with `headers` added
/// verbatim; returns the status, the `Content-Type` and the raw body.
async fn post(
    fx: &Fx,
    method: &str,
    params: Value,
    headers: &[(&str, &str)],
) -> (StatusCode, String, String) {
    let mut builder = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header("authorization", format!("Bearer {KEY}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder
        .body(axum::body::Body::from(
            json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string(),
        ))
        .expect("a fixture request builds");
    let response = fx.router.clone().oneshot(request).await.expect("an answer");
    let status = response.status();
    let content_type = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("the body reads");
    (
        status,
        content_type,
        String::from_utf8(body.to_vec()).expect("a UTF-8 body"),
    )
}

/// The refusal is plain JSON: one JSON-RPC error with `code`, answering id 1.
fn assert_plain_refusal(
    (status, content_type, body): &(StatusCode, String, String),
    want_status: StatusCode,
    code: i64,
) {
    assert_eq!(*status, want_status, "{body}");
    assert!(
        content_type.starts_with("application/json"),
        "a pre-dispatch refusal is not framed as an event: {content_type} {body}"
    );
    let rpc: Value = serde_json::from_str(body).expect("the body is one JSON document");
    assert_eq!(rpc["id"], 1, "{body}");
    assert_eq!(rpc["error"]["code"], code, "{body}");
}

/// Modern headers for `method`, plus `Mcp-Name` when given.
fn mirrors<'a>(method: &'a str, name: Option<&'a str>) -> Vec<(&'a str, &'a str)> {
    let mut headers = vec![("mcp-protocol-version", REVISION), ("mcp-method", method)];
    if let Some(name) = name {
        headers.push(("mcp-name", name));
    }
    headers
}

/// Modern request metadata complete but for `clientCapabilities`.
fn meta_missing_capabilities() -> Value {
    let mut meta = modern_meta();
    meta.as_object_mut()
        .expect("the metadata is an object")
        .remove("io.modelcontextprotocol/clientCapabilities");
    meta
}

/// The refusal names `clientCapabilities`, and only that, as the omission.
fn assert_names_missing_capabilities((_, _, body): &(StatusCode, String, String)) {
    let rpc: Value = serde_json::from_str(body).expect("the body is one JSON document");
    assert_eq!(
        rpc["error"]["message"],
        "missing required request metadata: io.modelcontextprotocol/clientCapabilities",
        "{body}"
    );
}

/// The body is exactly one complete SSE event, blank-line terminated; returns
/// the JSON-RPC message it carries.
fn framed_event((_, content_type, body): &(StatusCode, String, String)) -> Value {
    assert!(
        content_type.starts_with("text/event-stream"),
        "{content_type} {body}"
    );
    let data = body
        .strip_prefix("event: message\ndata: ")
        .and_then(|rest| rest.strip_suffix("\n\n"))
        .expect("one complete framed event");
    serde_json::from_str(data).expect("the event carries one JSON document")
}

/// Row 1: modern metadata missing `clientCapabilities` → 400 / -32602.
#[tokio::test]
async fn missing_request_metadata_is_plain_json() {
    let fx = fixture(Answer::Ok, |_| {}).await;
    let params = json!({ "_meta": meta_missing_capabilities() });
    let answer = post(&fx, "tools/list", params, &mirrors("tools/list", None)).await;
    assert_plain_refusal(&answer, StatusCode::BAD_REQUEST, -32602);
    assert_names_missing_capabilities(&answer);
}

/// Row 2: `tools/call` whose `Mcp-Name` disagrees with `params.name` → 400 /
/// -32020, on a method outside events.
#[tokio::test]
async fn mcp_name_mismatch_on_tools_call_is_plain_json() {
    let fx = fixture(Answer::Ok, |_| {}).await;
    let params = json!({ "name": "gateway_search_tools", "arguments": {}, "_meta": modern_meta() });
    let headers = mirrors("tools/call", Some("gateway_invoke"));
    let answer = post(&fx, "tools/call", params, &headers).await;
    assert_plain_refusal(&answer, StatusCode::BAD_REQUEST, -32020);
}

/// Row 3: the `Mcp-Name` header sent twice → 400 / -32020.
#[tokio::test]
async fn duplicated_mirror_header_is_plain_json() {
    let fx = fixture(Answer::Ok, |_| {}).await;
    let name = "gateway_search_tools";
    let params = json!({ "name": name, "arguments": {}, "_meta": modern_meta() });
    let mut headers = mirrors("tools/call", Some(name));
    headers.push(("mcp-name", name));
    let answer = post(&fx, "tools/call", params, &headers).await;
    assert_plain_refusal(&answer, StatusCode::BAD_REQUEST, -32020);
}

/// Row 4: `roots/list` from a client that never declared `roots` → 400 /
/// -32021.
#[tokio::test]
async fn undeclared_capability_is_plain_json() {
    let fx = fixture(Answer::Ok, |_| {}).await;
    let params = json!({ "_meta": modern_meta() });
    let answer = post(&fx, "roots/list", params, &mirrors("roots/list", None)).await;
    assert_plain_refusal(&answer, StatusCode::BAD_REQUEST, -32021);
}

/// Row 5: `ping`, removed in this revision → 404 / -32601.
#[tokio::test]
async fn removed_method_is_plain_json() {
    let fx = fixture(Answer::Ok, |_| {}).await;
    let params = json!({ "_meta": modern_meta() });
    let answer = post(&fx, "ping", params, &mirrors("ping", None)).await;
    assert_plain_refusal(&answer, StatusCode::NOT_FOUND, -32601);
}

/// Row 6, a guard green before and after the change: an error the dispatch
/// produced still reaches an SSE-accepting client as an event.
#[tokio::test]
async fn an_error_after_dispatch_stays_framed() {
    let fx = fixture(Answer::Ok, |_| {}).await;
    let name = "no_such_tool";
    let params = json!({ "name": name, "arguments": {}, "_meta": modern_meta() });
    let answer = post(
        &fx,
        "tools/call",
        params,
        &mirrors("tools/call", Some(name)),
    )
    .await;
    // The dispatch's unknown-tool answer: 404 / -32601, carried in the event.
    assert_eq!(answer.0, StatusCode::NOT_FOUND, "{}", answer.2);
    let rpc = framed_event(&answer);
    assert_eq!(rpc["id"], 1, "{rpc}");
    assert_eq!(rpc["error"]["code"], -32601, "{rpc}");
}

/// Row 7: under `hardened`, a session-less request that declared the modern
/// revision in its body and omitted a field → 400 / -32602, the session
/// admission's refusal.
#[tokio::test]
async fn hardened_missing_metadata_is_plain_json() {
    let fx = fixture_hardened_signed(Answer::Ok, false).await;
    let params = json!({ "_meta": meta_missing_capabilities() });
    let answer = post(&fx, "tools/list", params, &[]).await;
    assert_plain_refusal(&answer, StatusCode::BAD_REQUEST, -32602);
    assert_names_missing_capabilities(&answer);
}

/// Row 8, a guard green before and after the change: under `hardened`, the
/// legacy client's 403 elicitation refusal is left as it was, framed.
#[tokio::test]
async fn hardened_legacy_refusal_stays_framed() {
    let fx = fixture_hardened_signed(Answer::Ok, false).await;
    let answer = post(&fx, "tools/list", json!({}), &[]).await;
    assert_eq!(answer.0, StatusCode::FORBIDDEN, "{}", answer.2);
    let rpc = framed_event(&answer);
    assert_eq!(rpc["error"]["code"], -32600, "{rpc}");
}
