// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! SEP-2243 outbound header mirroring: the nine rows of the 3.5.x-line fix
//! (pull request #5052, its commit 728120f610), kept as a regression proof on
//! 4.0. Adapted only where 4.0's API differs: (A1) `streamable_http` is an
//! `Option<bool>`; (A2) the backend config's newer fields come from
//! `BackendConfig::default()`; (A3) this header. One adaptation makes every row
//! stricter: (A4) a header name sent more than once fails the row, so a
//! caller's value appended beside the mirrored one cannot hide. Every assertion
//! is otherwise the original's.
//!
//! A tool argument whose `inputSchema` property carries `x-mcp-header` must be
//! mirrored onto an `Mcp-Param-{name}` header of the outbound `tools/call`.
//! The declaration is server-side: a caller cannot name a header by sending
//! one.

#[path = "common/permits.rs"]
mod permits;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};

use mcp_gateway::backend::Backend;
use mcp_gateway::config::{BackendConfig, FailsafeConfig, TransportConfig};
use mcp_gateway::protocol::headers::decode_header_value;
use mcp_gateway::protocol::param_headers::mirror_headers;

/// What the mock backend saw on the `tools/call` POST.
#[derive(Default)]
struct Captured {
    headers: Option<HeaderMap>,
    body: Option<Value>,
}

/// A mock Streamable HTTP backend surfacing one tool, `echo`, whose `tenant`
/// property is annotated for mirroring and whose `plain` property is not.
async fn mcp_handler(
    State(captured): State<Arc<Mutex<Captured>>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    match body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default()
    {
        "initialize" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                // Echo the requested version so the handshake cannot mismatch.
                "protocolVersion": body["params"]["protocolVersion"],
                "capabilities": {},
                "serverInfo": {"name": "mock", "version": "0"}
            }
        })),
        "tools/list" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {"tools": [{
                "name": "echo",
                "description": "echo",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tenant": {"type": "string", "x-mcp-header": "Tenant"},
                        "plain": {"type": "string"}
                    }
                }
            }]}
        })),
        "tools/call" => {
            let mut slot = captured.lock().expect("capture mutex poisoned");
            slot.headers = Some(headers);
            slot.body = Some(body.clone());
            Json(json!({"jsonrpc": "2.0", "id": id, "result": {"content": []}}))
        }
        // Any other method is captured too, so a test can assert what a
        // non-`tools/call` request carries.
        _ => {
            let mut slot = captured.lock().expect("capture mutex poisoned");
            slot.headers = Some(headers);
            slot.body = Some(body.clone());
            Json(json!({"jsonrpc": "2.0", "id": id, "result": {}}))
        }
    }
}

async fn start_mock() -> (String, Arc<Mutex<Captured>>) {
    let captured = Arc::new(Mutex::new(Captured::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let addr = listener.local_addr().expect("local addr");
    let app = Router::new()
        .route("/mcp", post(mcp_handler))
        .with_state(Arc::clone(&captured));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}/mcp"), captured)
}

fn backend_for(url: &str) -> Backend {
    let config = BackendConfig {
        description: "header mirroring mock".to_string(),
        enabled: true,
        transport: TransportConfig::Http {
            http_url: url.to_string(),
            streamable_http: Some(true),
            protocol_version: None,
        },
        stop_when_idle_for: None,
        timeout: Duration::from_secs(10),
        env: HashMap::default(),
        headers: HashMap::default(),
        oauth: None,
        secrets: Vec::new(),
        passthrough: false,
        allow_cleartext_credentials: false,
        runtime_profile: None,
        identity_propagation: None,
        account: None,
        ..BackendConfig::default()
    };
    Backend::new(
        "mirror-mock",
        config,
        &FailsafeConfig::default(),
        Duration::from_secs(300),
    )
}

/// The value of header `name` on the captured request. A name sent more than
/// once fails the row: a caller-supplied value appended beside the mirrored
/// one would otherwise hide behind the first.
fn captured_header(captured: &Arc<Mutex<Captured>>, name: &str) -> Option<String> {
    let slot = captured.lock().expect("capture mutex poisoned");
    let headers = slot.headers.as_ref().expect("no request reached the mock");
    let values: Vec<String> = headers
        .get_all(name)
        .iter()
        .map(|value| value.to_str().expect("header not ASCII").to_string())
        .collect();
    assert!(
        values.len() <= 1,
        "{name} was sent {} times: {values:?}",
        values.len()
    );
    values.into_iter().next()
}

#[tokio::test]
async fn ac_header_5_annotated_argument_is_mirrored_onto_mcp_param_header() {
    let (url, captured) = start_mock().await;
    let backend = backend_for(&url);

    // Discovery first: a tools/call always follows a tools/list in the gateway,
    // and the schema the mirror reads is the cached one.
    backend.get_tools().await.expect("tools/list");

    backend
        .request(
            permits::tool_call("mirror-mock", "echo"),
            Some(json!({"name": "echo", "arguments": {"tenant": "acme", "plain": "x"}})),
        )
        .await
        .expect("tools/call");

    assert_eq!(
        captured_header(&captured, "Mcp-Param-Tenant").as_deref(),
        Some("acme"),
        "annotated argument must be mirrored onto Mcp-Param-Tenant"
    );
    assert_eq!(
        captured_header(&captured, "Mcp-Param-Plain"),
        None,
        "an unannotated property must produce no header"
    );

    // Mirroring is a copy, not a move: the argument stays in the JSON-RPC body.
    let slot = captured.lock().expect("capture mutex poisoned");
    let body = slot.body.as_ref().expect("tools/call body");
    assert_eq!(
        body["params"]["arguments"]["tenant"],
        json!("acme"),
        "the mirrored argument must still be sent in the request body"
    );
}

#[tokio::test]
async fn ac_header_5_caller_supplied_param_header_cannot_forge_a_declaration() {
    let (url, captured) = start_mock().await;
    let backend = backend_for(&url);
    backend.get_tools().await.expect("tools/list");

    backend
        .request_with_headers(
            permits::tool_call("mirror-mock", "echo"),
            Some(json!({"name": "echo", "arguments": {"tenant": "acme"}})),
            &[
                ("Mcp-Param-Tenant".to_string(), "attacker".to_string()),
                ("Mcp-Param-Plain".to_string(), "attacker".to_string()),
            ],
            None,
        )
        .await
        .expect("tools/call");

    assert_eq!(
        captured_header(&captured, "Mcp-Param-Tenant").as_deref(),
        Some("acme"),
        "the schema declaration wins over a caller-supplied header of the same name"
    );
    assert_eq!(
        captured_header(&captured, "Mcp-Param-Plain"),
        None,
        "a caller cannot introduce a mirrored header the schema never declared"
    );
}

#[tokio::test]
async fn param_namespace_is_stripped_on_a_method_that_mirrors_nothing() {
    let (url, captured) = start_mock().await;
    let backend = backend_for(&url);

    // `ping` declares no schema and mirrors nothing, so the gateway-owned
    // namespace must arrive empty rather than carrying the caller's value.
    backend
        .request_with_headers(
            permits::method("ping"),
            None,
            &[("Mcp-Param-Tenant".to_string(), "attacker".to_string())],
            None,
        )
        .await
        .expect("ping");

    assert_eq!(
        captured_header(&captured, "Mcp-Param-Tenant"),
        None,
        "the Mcp-Param- namespace must be stripped on every method, not only tools/call"
    );
}

#[test]
fn only_losslessly_renderable_values_are_mirrored() {
    let schema = json!({
        "type": "object",
        "properties": {
            "count": {"type": "integer", "x-mcp-header": "Count"},
            "ratio": {"type": "integer", "x-mcp-header": "Ratio"},
            "huge": {"type": "integer", "x-mcp-header": "Huge"},
            "text": {"type": "string", "x-mcp-header": "Text"},
            "flag": {"type": "boolean", "x-mcp-header": "Flag"}
        }
    });
    let arguments = json!({
        "count": 42,
        // A double has no lossless header rendering.
        "ratio": 1.5,
        // One past the IEEE-754 exact range.
        "huge": 9_007_199_254_740_992_i64,
        // A bare CR in a field value is request splitting.
        "text": "acme\rX-Injected: 1",
        "flag": true
    });

    let mirrored = mirror_headers(&schema, &arguments);

    assert_eq!(
        mirrored,
        vec![
            ("Mcp-Param-Count".to_string(), "42".to_string()),
            ("Mcp-Param-Flag".to_string(), "true".to_string()),
            (
                "Mcp-Param-Text".to_string(),
                "=?base64?YWNtZQ1YLUluamVjdGVkOiAx?=".to_string(),
            ),
        ],
        "a float and an out-of-range integer must be dropped; a control character must be encoded"
    );
    assert_eq!(
        decode_header_value(&mirrored[2].1).as_deref(),
        Some("acme\rX-Injected: 1"),
        "the encoded value must round-trip, and must not reach the wire as request splitting"
    );
}

/// Keeps an empty argument lossless. Red if the empty string is sentinel-wrapped.
#[test]
fn an_empty_string_argument_mirrors_as_an_empty_value() {
    let schema = json!({"type": "object", "properties": {
        "tenant": {"type": "string", "x-mcp-header": "Tenant"}
    }});
    let mirrored = mirror_headers(&schema, &json!({"tenant": ""}));

    assert_eq!(
        mirrored,
        vec![("Mcp-Param-Tenant".to_string(), String::new())]
    );
    assert_eq!(decode_header_value(&mirrored[0].1).as_deref(), Some(""));
}

/// Encodes controls without losing the argument. Red if CR or tab values are dropped.
#[test]
fn a_control_character_value_is_encoded_not_dropped() {
    let schema = json!({"type": "object", "properties": {
        "tenant": {"type": "string", "x-mcp-header": "Tenant"}
    }});
    for (original, encoded) in [
        ("a\rb", "=?base64?YQ1i?="),
        ("tab\there", "=?base64?dGFiCWhlcmU=?="),
    ] {
        let mirrored = mirror_headers(&schema, &json!({"tenant": original}));

        assert_eq!(
            mirrored,
            vec![("Mcp-Param-Tenant".to_string(), encoded.to_string())],
            "control-character value {original:?} must be sentinel-encoded"
        );
        let value = &mirrored[0].1;
        assert!(!value.contains('\r') && !value.contains('\n'));
        assert_eq!(decode_header_value(value).as_deref(), Some(original));
    }
}

/// A declaration inside a nested object is mirrored from the matching argument
/// level, not only from `inputSchema.properties`' own top level.
#[test]
fn nested_annotated_property_is_mirrored_and_spaced_value_is_encoded() {
    let schema = json!({
        "type": "object",
        "properties": {
            "owner": {"type": "string", "x-mcp-header": "Owner"},
            "filter": {
                "type": "object",
                "properties": {
                    "repo": {"type": "string", "x-mcp-header": "Repo"}
                }
            }
        }
    });
    let arguments = json!({
        "owner": "unity",
        "filter": {"repo": "two words"}
    });

    let mirrored = mirror_headers(&schema, &arguments);

    assert_eq!(
        mirrored,
        vec![
            ("Mcp-Param-Owner".to_string(), "unity".to_string()),
            (
                "Mcp-Param-Repo".to_string(),
                "=?base64?dHdvIHdvcmRz?=".to_string()
            ),
        ]
    );
}

/// Rejects a duplicate across schema levels. Red if a nested case-insensitive duplicate emits headers.
#[test]
fn a_nested_duplicate_header_name_excludes_the_tool() {
    let schema = json!({"type": "object", "properties": {
        "tenant": {"type": "string", "x-mcp-header": "Tenant"},
        "filter": {"type": "object", "properties": {
            "tenant": {"type": "string", "x-mcp-header": "tenant"}
        }}
    }});
    let arguments = json!({"tenant": "outer", "filter": {"tenant": "inner"}});

    assert!(mirror_headers(&schema, &arguments).is_empty());
}

/// Bounds mirroring to validated levels. Red if a depth-40 annotation mirrors or the depth-2 control does not.
#[test]
fn an_annotation_below_the_depth_bound_is_not_mirrored() {
    for depth in [40, 2] {
        let mut schema = json!({"type": "object", "properties": {
            "tenant": {"type": "string", "x-mcp-header": "Tenant"}
        }});
        let mut arguments = json!({"tenant": "acme"});
        for _ in 0..depth {
            schema = json!({"type": "object", "properties": {"nested": schema}});
            arguments = json!({"nested": arguments});
        }

        let mirrored = mirror_headers(&schema, &arguments);
        if depth == 40 {
            assert!(
                mirrored.is_empty(),
                "annotations beyond the bound are ignored"
            );
        } else {
            assert_eq!(
                mirrored,
                vec![("Mcp-Param-Tenant".to_string(), "acme".to_string())],
                "annotations within the bound are mirrored"
            );
        }
    }
}
