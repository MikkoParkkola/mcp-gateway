// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What `events/stream` refuses before any stream exists, in the order it
//! refuses it, and the caps.

use std::sync::Arc;

use serde_json::{Value, json};

use super::stream_test_support::{ACTIVE, Fixture, NAME, Reader, caller, fixture, method};
use super::types::RpcError;
use super::{StreamGate, StreamOpen};

async fn refused(f: &Fixture, params: Value) -> RpcError {
    match f.open_as(caller("alice"), params).await {
        Ok(_) => panic!("opened"),
        Err(refusal) => refusal,
    }
}

/// Open with `Mcp-Param-*` headers.
async fn open_with_headers(
    f: &Fixture,
    params: Value,
    headers: &[(&str, &str)],
) -> Result<super::Opened, RpcError> {
    open_as_with_headers(f, caller("alice"), params, headers).await
}

async fn open_as_with_headers(
    f: &Fixture,
    who: super::rpc::Caller,
    params: Value,
    headers: &[(&str, &str)],
) -> Result<super::Opened, RpcError> {
    let open = StreamOpen {
        id: json!(7),
        params: Some(params),
        param_headers: headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect(),
    };
    let gate = Arc::clone(&f.gate) as Arc<dyn StreamGate>;
    f.hub.open_stream(who, open, gate, f.stop.subscribe()).await
}

// 3.3: a request that is statically wrong names the field.
#[tokio::test(start_paused = true)]
async fn bad_params_are_invalid() {
    let f = fixture();
    for (params, field) in [
        (json!({}), "name"),
        (json!({ "name": 5 }), "name"),
        (json!({ "name": NAME, "arguments": [] }), "arguments"),
        (json!({ "name": NAME, "cursor": 5 }), "cursor"),
        (
            json!({ "name": NAME, "heartbeatMs": "soon" }),
            "heartbeatMs",
        ),
        (json!({ "name": NAME, "heartbeatMs": -1 }), "heartbeatMs"),
        (json!({ "name": NAME, "maxAgeMs": "old" }), "maxAgeMs"),
        (json!({ "name": NAME, "maxAgeMs": -1 }), "maxAgeMs"),
    ] {
        let refusal = refused(&f, params.clone()).await;
        assert_eq!(refusal.code, -32602, "{params}");
        assert_eq!(refusal.data, Some(json!({ "field": field })), "{params}");
    }
    assert_eq!(f.hub.stream_tasks(), 0);
}

// 3.6 and 3.20: a type the caller cannot see and one that does not exist are
// one answer, and neither takes a slot.
#[tokio::test(start_paused = true)]
async fn invisible_and_missing_name_are_one_answer() {
    let f = fixture();
    let free = f.hub.stream_slots_free();
    let missing = refused(&f, json!({ "name": "webhook.nothing" })).await;
    let mut outsider = caller("mallory");
    outsider.visible_backends.clear();
    let hidden = f
        .open_as(outsider, json!({ "name": NAME }))
        .await
        .err()
        .expect("refused");
    assert_eq!(missing, RpcError::not_found());
    assert_eq!(hidden, missing, "indistinguishable");
    assert_eq!(f.hub.stream_slots_free(), free, "no slot was taken");
    // Control: the same name opens for a caller who sees it.
    let opened = f.open_as(caller("alice"), json!({ "name": NAME })).await;
    assert!(opened.is_ok());
}

/// A probe whose `tenant` argument must be mirrored in `Mcp-Param-Tenant`.
fn annotate(f: &Fixture) {
    *f.probe.input_schema.lock() = json!({
        "type": "object",
        "properties": {
            "tenant": { "type": "string", "x-mcp-header": "Tenant" },
            "only": { "type": "string" }
        }
    });
}

/// One case: the params, the headers sent, whether it opens, and what it is.
type HeaderCase<'a> = (&'a Value, &'a [(&'a str, &'a str)], bool, &'a str);

// 3.8 to 3.11: the annotated arguments and the Mcp-Param headers must be
// the same set with the same values.
#[tokio::test(start_paused = true)]
async fn mcp_param_headers_must_equal_the_annotated_arguments() {
    let f = fixture();
    annotate(&f);
    let with_tenant = json!({ "name": NAME, "arguments": {"tenant": "acme"} });
    let without = json!({ "name": NAME, "arguments": {"only": "x"} });
    let tenant = |value| [("Mcp-Param-Tenant", value)];
    let cases: [HeaderCase<'_>; 5] = [
        (&with_tenant, &tenant("acme"), true, "control: they match"),
        (&with_tenant, &tenant("other"), false, "a mismatch"),
        (&with_tenant, &[], false, "a missing header"),
        (
            &without,
            &tenant("acme"),
            false,
            "a header without its argument",
        ),
        (&without, &[], true, "unannotated arguments need no header"),
    ];
    for (params, headers, opens, what) in cases {
        let got = open_with_headers(&f, params.clone(), headers).await;
        match got {
            Ok(_) => assert!(opens, "{what}: opened"),
            Err(refusal) => {
                assert!(!opens, "{what}: {refusal:?}");
                assert_eq!(refusal.code, -32020, "{what}");
            }
        }
    }
}

// 3.7: wrong, missing and surplus Mcp-Param headers change nothing about
// the answer for a type the caller cannot see.
#[tokio::test(start_paused = true)]
async fn hidden_and_missing_names_answer_alike_with_bad_param_headers() {
    let f = fixture();
    annotate(&f);
    for headers in [
        &[][..],
        &[("Mcp-Param-Tenant", "other")][..],
        &[("Mcp-Param-Surplus", "x")][..],
    ] {
        let missing = json!({ "name": "webhook.nothing", "arguments": {"tenant": "acme"} });
        let got = open_with_headers(&f, missing, headers).await.err();
        assert_eq!(got, Some(RpcError::not_found()), "{headers:?}");
        let mut outsider = caller("mallory");
        outsider.visible_backends.clear();
        let hidden = json!({ "name": NAME, "arguments": {"tenant": "acme"} });
        let got = open_as_with_headers(&f, outsider, hidden, headers).await;
        assert_eq!(got.err(), Some(RpcError::not_found()), "{headers:?}");
    }
}

// 3.13: arguments the type's input schema does not name are invalid.
#[tokio::test(start_paused = true)]
async fn arguments_outside_the_input_schema_are_invalid() {
    let f = fixture();
    annotate(&f);
    let refusal = refused(&f, json!({ "name": NAME, "arguments": {"nope": 1} })).await;
    assert_eq!(refusal, RpcError::invalid("arguments"));
}

// 3.17: a first frame the judge withholds is a refusal, not an empty stream.
#[tokio::test(start_paused = true)]
async fn blocked_first_active_is_a_json_refusal() {
    let f = fixture();
    f.gate.block(ACTIVE);
    let refusal = refused(&f, json!({ "name": NAME })).await;
    assert_eq!(refusal.code, -32024);
    assert_eq!(f.hub.stream_tasks(), 0);
    assert_eq!(f.hub.stream_slots_free(), super::stream::MAX_STREAMS);
    f.gate.blocked.lock().clear();
    let opened = f.open_as(caller("alice"), json!({ "name": NAME })).await;
    assert_eq!(method(&Reader::of(opened.expect("opened")).first), ACTIVE);
}
