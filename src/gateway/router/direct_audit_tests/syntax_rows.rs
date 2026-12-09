// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Syntax rows on the direct route (part 3b-2 of the decision fixture table):
//! one call per direct-route site that notes `syntax`, each pinning its
//! answer and its whole decision, and the two guards that refuse before an
//! invocation record exists. Sites are cited by function, not line.

use super::*;
use crate::security::decision_fixture_table::{DecisionRow, Findings, RuleId, assert_row};

/// A syntax row: every site below notes its kind with no rule id.
const fn syntax(name: &'static str) -> DecisionRow {
    DecisionRow {
        name,
        kind: "syntax",
        rule_id: RuleId::Absent("kind-only site: noted with no rule id"),
        grant_id: None,
        findings: Findings::NotRun,
        effect: None,
        decided: "fresh",
    }
}

/// What a refused call answers: status, code and the start of its message,
/// which tells the site apart from a neighbour with the same code.
type Answer = (StatusCode, i64, &'static str);

/// Posts `body` to `alpha` as `caller` and checks the answer against `want`
/// and that nothing reached the backend; returns the answer's body.
async fn refused_answer(fx: &Fixture, body: &str, caller: &Caller, want: Answer) -> Value {
    let (status, answer) = post(fx, "alpha", body, caller).await;
    let message = answer["error"]["message"].as_str().unwrap_or_default();
    assert_eq!(
        (status, answer["error"]["code"].as_i64()),
        (want.0, Some(want.1)),
        "{answer}"
    );
    assert!(message.starts_with(want.2), "the site's message: {answer}");
    assert_eq!(
        fx.calls.load(Ordering::SeqCst),
        0,
        "the backend was sent the call: {answer}"
    );
    answer
}

/// [`refused_answer`], then the one invocation record's decision.
async fn refused_once(fx: &Fixture, body: &str, caller: &Caller, want: Answer) -> Value {
    let answer = refused_answer(fx, body, caller, want).await;
    let all = invocations(fx);
    let [record] = all.as_slice() else {
        panic!("one invocation record: {all:?}; answer {answer}");
    };
    record["decision"].clone()
}

/// A guard: [`refused_answer`], and no invocation record at all.
async fn refused_unrecorded(fx: &Fixture, body: &str, want: Answer) {
    let answer = refused_answer(fx, body, &Caller::Anonymous, want).await;
    let all = invocations(fx);
    assert!(
        all.is_empty(),
        "no invocation record: {all:?}; answer {answer}"
    );
}

/// G1: a body that is not JSON. `read_envelope` refuses it before the
/// audit slot is filled, so `record` has no call to write.
#[tokio::test]
async fn g1_direct_body_not_json_leaves_no_record() {
    let fx = fixture(Setup::default()).await;
    let want = (StatusCode::BAD_REQUEST, -32700, "Invalid JSON:");
    refused_unrecorded(&fx, "{not json", want).await;
}

/// S12: `arguments` that is not an object, refused by
/// `parse_direct_arguments` in the preflight.
#[tokio::test]
async fn s12_direct_arguments_not_an_object() {
    let fx = fixture(Setup::default()).await;
    let body = json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                      "params": {"name": "t", "arguments": 5}});
    // The answer carries the error's `Display`, code first.
    let want = (
        StatusCode::BAD_REQUEST,
        -32602,
        "JSON-RPC error -32602: Invalid 'arguments': expected object",
    );
    let decision = refused_once(&fx, &body.to_string(), &Caller::Anonymous, want).await;
    assert_row(&decision, &syntax("s12_direct_arguments_not_an_object"));
}

/// S5: a `tools/call` naming no tool, refused by `guard_tool_call`.
#[tokio::test]
async fn s5_direct_tools_call_with_no_name() {
    let fx = fixture(Setup::default()).await;
    let want = (
        StatusCode::BAD_REQUEST,
        -32602,
        "tools/call requires params.name",
    );
    let decision = refused_once(&fx, &nameless_tools_call(), &Caller::Anonymous, want).await;
    assert_row(&decision, &syntax("s5_direct_tools_call_with_no_name"));
}

/// S6: a name outside `[A-Za-z0-9_-]`, refused by `validate_tool_name` in
/// `guard_tool_call`.
#[tokio::test]
async fn s6_direct_invalid_tool_name() {
    let fx = fixture(Setup::default()).await;
    let want = (
        StatusCode::FORBIDDEN,
        -32600,
        "Tool name 'read.v2' contains",
    );
    let decision = refused_once(&fx, &tools_call("read.v2"), &Caller::Anonymous, want).await;
    assert_row(&decision, &syntax("s6_direct_invalid_tool_name"));
}

/// S7: JSON with `"method": "tools/call"` (so the audit slot is filled) that
/// is not a JSON-RPC 2.0 request, refused after `parse_request` in
/// `read_envelope`.
#[tokio::test]
async fn s7_direct_not_a_json_rpc_request() {
    let fx = fixture(Setup::default()).await;
    let body = json!({"jsonrpc": "1.0", "id": 5, "method": "tools/call",
                      "params": {"name": "t", "arguments": {}}});
    let want = (StatusCode::BAD_REQUEST, -32600, "Invalid JSON-RPC version");
    let decision = refused_once(&fx, &body.to_string(), &Caller::Anonymous, want).await;
    assert_row(&decision, &syntax("s7_direct_not_a_json_rpc_request"));
}

/// S8: a `_meta` that begins a modern declaration (`clientInfo`) without its
/// required keys: a malformed shape, refused by `direct_refusal` in
/// `read_envelope`.
#[tokio::test]
async fn s8_direct_malformed_request_shape() {
    let fx = fixture(Setup::default()).await;
    let body = json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
        "name": "t", "arguments": {},
        "_meta": {"io.modelcontextprotocol/clientInfo": {"name": "s8", "version": "1"}}}});
    let want = (
        StatusCode::BAD_REQUEST,
        -32602,
        "missing required request metadata:",
    );
    let decision = refused_once(&fx, &body.to_string(), &Caller::Anonymous, want).await;
    assert_row(&decision, &syntax("s8_direct_malformed_request_shape"));
}

/// S9: the gateway's U1 window has sealed; `route` refuses the call when
/// `observe_http` reports the seal.
#[tokio::test]
async fn s9_direct_window_sealed() {
    let fx = fixture(Setup::default()).await;
    fx.state
        .meta_mcp
        .window_seal
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let want = (StatusCode::SERVICE_UNAVAILABLE, -32000, "U1 window sealed");
    let decision = refused_once(&fx, &tools_call("t"), &Caller::Anonymous, want).await;
    assert_row(&decision, &syntax("s9_direct_window_sealed"));
}

/// S10: with `sanitize_input` on, a NUL in the arguments is refused by the
/// sanitize step (`sanitized`, through `refused`).
#[tokio::test]
async fn s10_direct_sanitize_refuses_the_input() {
    let fx = fixture(Setup {
        sanitize: Sanitize::On,
        ..Setup::default()
    })
    .await;
    let body = json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                      "params": {"name": "t", "arguments": {"q": "a\u{0}b"}}});
    // `sanitize_string` refuses a NUL as `Error::Protocol`: -32600.
    let want = (
        StatusCode::BAD_REQUEST,
        -32600,
        "Protocol error: Input contains null bytes",
    );
    let decision = refused_once(&fx, &body.to_string(), &Caller::Anonymous, want).await;
    assert_row(&decision, &syntax("s10_direct_sanitize_refuses_the_input"));
}

/// S14: retry fields the call cannot use (`requestState` not a string),
/// refused in `preflight`.
#[tokio::test]
async fn s14_direct_malformed_retry_fields() {
    let fx = fixture(Setup::default()).await;
    let body = json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                      "params": {"name": "t", "arguments": {}, "requestState": 5}});
    let want = (StatusCode::BAD_REQUEST, -32602, "malformed request fields:");
    let decision = refused_once(&fx, &body.to_string(), &Caller::Anonymous, want).await;
    assert_row(&decision, &syntax("s14_direct_malformed_retry_fields"));
}

/// S11: signing every call (hardened), a direct nonce that is not a string,
/// refused by `take_direct_nonce` in `take_nonces`. Modern era, so the
/// hardened legacy refusal (S8's site) does not answer first.
#[tokio::test]
async fn s11_direct_malformed_signing_nonce() {
    let fx = fixture(Setup {
        extras: &[Extra::Signing, Extra::Hardened],
        ..Setup::default()
    })
    .await;
    let body = super::signing_records::signed(&tools_call("t"), 1, &json!(5));
    let want = (StatusCode::BAD_REQUEST, -32602, "Invalid signing nonce");
    let decision = refused_once(&fx, &body, &Caller::ModernOidc, want).await;
    assert_row(&decision, &syntax("s11_direct_malformed_signing_nonce"));
}

/// S16b: signing every call with a nonce required, a modern direct call
/// that carries none and passes every earlier check: refused by
/// `admit_signing_nonce_stamped`, reached through `admit_nonce`.
#[tokio::test]
async fn s16b_direct_required_nonce_omitted() {
    let fx = fixture(Setup {
        extras: &[Extra::Signing, Extra::Hardened, Extra::NonceRequired],
        ..Setup::default()
    })
    .await;
    let mut call: Value = serde_json::from_str(&super::signing_records::signed(
        &tools_call("t"),
        1,
        &Value::Null,
    ))
    .expect("the call parses");
    if let Some(meta) = call["params"]["_meta"].as_object_mut() {
        meta.remove(crate::gateway::meta_mcp::signing::NONCE_META);
    }
    let want = (
        StatusCode::BAD_REQUEST,
        -32001,
        "Nonce required when message signing is enforced",
    );
    let decision = refused_once(&fx, &call.to_string(), &Caller::ModernOidc, want).await;
    assert_row(&decision, &syntax("s16b_direct_required_nonce_omitted"));
}

/// G2: `tasks/get` is never forwarded on the direct route; `preflight`
/// refuses it, and a method other than `tools/call` fills no audit slot.
#[tokio::test]
async fn g2_direct_task_method_leaves_no_record() {
    let fx = fixture(Setup::default()).await;
    let body = json!({"jsonrpc": "2.0", "id": 5, "method": "tasks/get",
                      "params": {"taskId": "g2"}});
    let want = (
        StatusCode::OK,
        -32601,
        "tasks/get is not served on /mcp/{name}",
    );
    refused_unrecorded(&fx, &body.to_string(), want).await;
}
