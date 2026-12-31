// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What GraphQL, JSON-RPC and form tools really send, read back from a server
//! that answers with the request it got.

use super::*;
use crate::capability::{CapabilityDefinition, parse_capability, validate_output};
use crate::test_fixture_host::{fixture_client, fixture_url, serve_http};
use serde_json::{Value, json};

fn shipped(file: &str) -> CapabilityDefinition {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("capabilities")
        .join(file);
    parse_capability(&std::fs::read_to_string(path).expect("a shipped file")).expect("parses")
}

/// A user's own JSON-RPC tool with these inputs and `extra` config lines.
fn json_rpc(inputs: &str, extra: &str) -> CapabilityDefinition {
    parse_capability(&format!(
        "name: own_tool\ndescription: probe\n\
         schema:\n  input:\n    type: object\n    properties: {inputs}\n\
         providers:\n  primary:\n    service: jsonrpc\n    config:\n\
         \x20     endpoint: https://api.example.com\n      method: probe\n{extra}"
    ))
    .expect("parses")
}

/// The answer of `capability` when its service is `router`.
async fn answer(mut capability: CapabilityDefinition, args: Value, router: Router) -> Value {
    let (address, server) = serve_http(router).await;
    let config = &mut capability
        .providers
        .named
        .get_mut("primary")
        .expect("a primary provider")
        .config;
    if config.uses_endpoint() {
        config.endpoint = fixture_url(address.port());
    } else {
        config.base_url = fixture_url(address.port());
    }
    capability.auth.required = false;
    let mut executor = CapabilityExecutor::new();
    executor.client = fixture_client(crate::test_wait::HANG_BOUND).into();
    let answer = executor.execute(&capability, args).await;
    server.abort();
    answer.expect("the service answers")
}

/// The JSON body `capability` sends for `args`.
async fn sent(capability: CapabilityDefinition, args: Value) -> Value {
    let echo =
        |Json(body): Json<Value>| async move { Json(json!({ "data": body, "result": body })) };
    answer(capability, args, Router::new().route("/", post(echo))).await
}

/// The number is a GraphQL variable: the query itself never changes, and its
/// own default counts when the caller gives none.
#[tokio::test]
async fn the_graphql_example_takes_the_number_of_repositories_as_a_variable() {
    let query = "query($first: Int = 5) { viewer { login name bio repositories(first: $first) \
                 { nodes { name stargazerCount } } } }";
    let example = shipped("examples/github_graphql_viewer.yaml");
    let variables = &example.schema.input["properties"]["variables"];
    assert_eq!(variables["properties"]["first"]["type"], "integer");
    let body = sent(example.clone(), json!({})).await;
    assert_eq!(body, json!({ "query": query }));
    let args = json!({ "variables": { "first": 10 } });
    let body = sent(example, args).await;
    assert_eq!(
        body,
        json!({ "query": query, "variables": { "first": 10 } })
    );
}

/// Only a tool that offers no input leaves `params` out: a server behind
/// another tool may count on the empty object.
#[tokio::test]
async fn a_json_rpc_tool_without_inputs_or_fixed_values_sends_no_params() {
    let one = "{page: {type: integer}}";
    let fixed = "      static_params: {tag: latest}\n";
    for (inputs, extra, args, params) in [
        ("{}", "", json!({}), None),
        (one, "", json!({}), Some(json!({}))),
        (one, "", json!({"page": 2}), Some(json!({"page": 2}))),
        ("{}", fixed, json!({}), Some(json!({"tag": "latest"}))),
    ] {
        let body = sent(json_rpc(inputs, extra), args).await;
        assert_eq!(body["method"], "probe");
        assert_eq!(body.get("params"), params.as_ref(), "{inputs} {extra}");
    }
}

#[tokio::test]
async fn the_json_rpc_example_stops_until_its_address_is_filled_in() {
    let capability = shipped("examples/jsonrpc_eth_block_number.yaml");
    let error = CapabilityExecutor::new()
        .execute(&capability, json!({}))
        .await
        .expect_err("the address is not filled in")
        .to_string();
    for part in ["(jsonrpc_eth_block_number.yaml", "`endpoint`"] {
        assert!(error.contains(part), "names {part}: {error}");
    }
}

/// The caller gets the bare `result`, so that is what the example describes.
#[tokio::test]
async fn the_json_rpc_example_answers_as_it_describes() {
    let example = shipped("examples/jsonrpc_eth_block_number.yaml");
    assert_eq!(example.schema.output["type"], "string");
    let reply = || async { Json(json!({ "jsonrpc": "2.0", "id": "1", "result": "0x4b7" })) };
    let router = Router::new().route("/", post(reply));
    assert_eq!(answer(example, json!({}), router).await, json!("0x4b7"));
}

/// A tool whose path holds `word`, declared as `input`, between other text.
fn path_tool(input: &str) -> CapabilityDefinition {
    parse_capability(&format!(
        "name: own_tool\ndescription: probe\n\
         schema:\n  input:\n    type: object\n    properties: {{word: {input}}}\n\
         providers:\n  primary:\n    service: rest\n    config:\n\
         \x20     base_url: https://api.example.com\n      path: /find/a.{{word}}.b\n"
    ))
    .expect("parses")
}

/// An empty default is how a tool's author says that the path works without
/// the value, as in the ECB's `D..EUR.SP00.A` for every currency.
#[tokio::test]
async fn a_path_value_may_be_empty_when_its_default_is() {
    let echo = |uri: axum::http::Uri| async move { Json(json!({ "path": uri.path() })) };
    for args in [json!({}), json!({ "word": "" })] {
        let tool = path_tool("{type: string, default: ''}");
        let answer = answer(tool, args.clone(), Router::new().fallback(echo)).await;
        assert_eq!(answer, json!({ "path": "/find/a..b" }), "{args}");
    }
}

#[tokio::test]
async fn an_empty_path_value_is_refused_without_an_empty_default() {
    for input in [
        "{type: string}",
        "{type: string, default: null}",
        "{type: string, default: x}",
    ] {
        let refusal = CapabilityExecutor::new()
            .execute(&path_tool(input), json!({ "word": "" }))
            .await
            .expect_err(input)
            .to_string();
        assert!(refusal.contains("{word} is empty"), "{input}: {refusal}");
    }
}

/// The Archive documents `POST /save` with the address in a form field.
#[tokio::test]
async fn wayback_save_sends_the_address_as_a_form_field() {
    let capability = shipped("knowledge/wayback_save.yaml");
    let schema = capability.schema.output.clone();
    let page = "https://example.com/a?b=1&c=2";
    // The answer the Archive documents.
    let example = json!({ "url": page, "job_id": "ac58789b-f3ca-48d0-9ea6-1d1225e98695" });
    let reply = example.clone();
    let save = move |headers: axum::http::HeaderMap, body: String| async move {
        assert_eq!(headers["content-type"], "application/x-www-form-urlencoded");
        let fields: Vec<(String, String)> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(fields, [("url".to_string(), page.to_string())]);
        Json(reply)
    };
    let router = Router::new().route("/save", post(save));
    let answer = answer(capability, json!({ "url": page }), router).await;
    assert_eq!(answer, example);
    for field in ["url", "job_id"] {
        assert_eq!(schema["properties"][field]["type"], "string", "{field}");
    }
    assert!(validate_output(&answer, &schema).is_valid());
}
