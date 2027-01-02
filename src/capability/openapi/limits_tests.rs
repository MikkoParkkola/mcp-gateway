// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an API description may cost: its download, its items, and the copies
//! made while its references are expanded.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::{GeneratedCapability, OpenApiConverter};

const BUDGET: &str = "640 MiB";

fn convert(spec: &str) -> crate::Result<Vec<GeneratedCapability>> {
    OpenApiConverter::new().convert_string(spec)
}

fn spec(paths: &Value, components: &Value) -> String {
    json!({
        "openapi": "3.0.0",
        "servers": [{ "url": "https://api.example.com" }],
        "info": {"title": "t", "version": "1"},
        "paths": paths,
        "components": components,
    })
    .to_string()
}

fn assert_over_budget(outcome: crate::Result<Vec<GeneratedCapability>>, what: &str) {
    let error = outcome.err().map(|e| e.to_string());
    assert!(
        error.as_deref().is_some_and(|e| e.contains(BUDGET)),
        "{what}: {error:?}"
    );
}

/// The parsed input schema of a generated capability.
fn input_schema(capability: &GeneratedCapability) -> Value {
    let parsed: Value = crate::yaml::from_str(&capability.yaml).expect("generated YAML");
    parsed["schema"]["input"].clone()
}

/// A description that is valid but for one list of 800,000 tiny objects.
fn item_bomb() -> String {
    let items = vec![r#"{"":0}"#; 800_000].join(",");
    format!(
        r#"{{"openapi":"3.0.0","info":{{"title":"t","version":"1"}},"paths":{{}},"x-items":[{items}]}}"#
    )
}

#[test]
fn json_made_of_tiny_items_is_refused() {
    let bomb = item_bomb();
    assert_over_budget(convert(&bomb), "as written");
    assert_over_budget(convert(&format!(" \t\r\n{bomb}")), "after blank space");
}

#[test]
fn json_text_full_of_brackets_and_commas_is_only_text() {
    let mut description = "{[,:]}".repeat(500_000);
    description.push_str("\\\"{,");
    let paths = json!({"/a": {"get": {"operationId": "a", "x-note": description}}});
    let made = convert(&spec(&paths, &json!({}))).expect("ordinary text");
    assert_eq!(made.len(), 1);
}

/// 90 references to a schema of 90 references to a schema of 90 more: about
/// 15 KB that would become 729,000 copies.
#[test]
fn references_that_multiply_are_cut_short() {
    let fan = |target: &str| {
        let refs: serde_json::Map<String, Value> = (0..90)
            .map(|n| {
                let reference = format!("#/components/schemas/{target}");
                (format!("p{n}"), json!({"$ref": reference}))
            })
            .collect();
        json!({"type": "object", "properties": refs})
    };
    let body = json!({"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/A"}}}});
    let paths = json!({"/a": {"post": {"operationId": "a", "requestBody": body}}});
    let schemas = json!({"schemas": {"A": fan("B"), "B": fan("C"), "C": fan("D")}});
    let text = spec(&paths, &schemas);
    assert!(text.len() < 20_000, "premise: small, {}", text.len());
    let made = convert(&text).expect("the rest of the document is good");
    let size = made[0].yaml.len();
    assert!(size < 100_000, "{size} bytes");
    let fields = input_schema(&made[0]);
    let fields = fields["properties"].as_object().expect("fields");
    assert_eq!(fields.len(), 90, "each is still named");
}

/// Counted to the end, 12 levels of 90 would take longer than anyone waits.
#[test]
fn a_document_that_would_grow_without_end_is_imported_at_once() {
    let fan = |level: usize| {
        let reference = format!("#/components/schemas/S{}", level + 1);
        let fields: serde_json::Map<String, Value> = (0..90)
            .map(|n| (format!("p{n}"), json!({"$ref": reference})))
            .collect();
        let schema = json!({"type": "object", "properties": fields});
        (format!("S{level}"), schema)
    };
    let mut schemas: serde_json::Map<String, Value> = (0..12).map(fan).collect();
    schemas.insert("S12".to_string(), json!({"type": "string"}));
    let body = json!({"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/S0"}}}});
    let paths = json!({"/a": {"post": {"operationId": "a", "requestBody": body}}});
    let start = std::time::Instant::now();
    let made = convert(&spec(&paths, &json!({"schemas": schemas}))).expect("a tool");
    let took = start.elapsed();
    assert_eq!(made.len(), 1);
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
}

/// Each definition only points to the next one, so none of them adds a level.
#[test]
fn a_long_chain_of_bare_references_is_cut() {
    const LINKS: usize = 100_000;
    let link = |n: usize| {
        let reference = format!("#/components/schemas/S{}", n + 1);
        (format!("S{n}"), json!({"$ref": reference}))
    };
    let mut schemas: serde_json::Map<String, Value> = (0..LINKS).map(link).collect();
    schemas.insert(format!("S{LINKS}"), json!({"type": "string"}));
    let body = json!({"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/S0"}}}});
    let paths = json!({"/a": {"post": {"operationId": "a", "requestBody": body}}});
    let text = spec(&paths, &json!({"schemas": schemas}));
    let converted = OpenApiConverter::new().report_string(&text);
    let converted = converted.expect("the document converts");
    assert_eq!(converted.tools.len(), 1);
    let lines = converted.sign_in.lines("out");
    let start = "1 tool has a shortened input: a";
    assert!(
        lines.iter().any(|line| line.starts_with(start)),
        "{lines:?}"
    );
}

/// A refusal for what a name would do says so, and nothing about size.
#[test]
fn only_a_document_that_costs_too_much_is_said_to_expand() {
    let named = json!([{"name": "env.OTHER_TOKEN", "in": "query"}]);
    let paths = json!({"/a": {"get": {"operationId": "a", "parameters": named}}});
    let refused = convert(&spec(&paths, &json!({})))
        .expect_err("the name is refused")
        .to_string();
    assert!(refused.contains("own secrets"), "{refused}");
    assert!(!refused.contains("Failed to expand"), "{refused}");
}

#[test]
fn a_huge_shared_parameter_is_charged_for_every_operation() {
    let mut paths = serde_json::Map::new();
    for n in 0..200 {
        let operation = json!({"operationId": format!("op{n}"),
            "parameters": [{"$ref": "#/components/parameters/P"}]});
        paths.insert(format!("/{n}"), json!({"get": operation}));
    }
    let shared = json!({"name": "n".repeat(1_000_000), "in": "query"});
    let components = json!({"parameters": {"P": shared}});
    let text = spec(&Value::Object(paths), &components);
    assert_over_budget(convert(&text), "one name, 200 copies");
}

/// 50,000 names, each written twice: comparing every one with all before it
/// would take minutes.
#[test]
fn many_required_names_are_each_kept_once() {
    let names: BTreeSet<String> = (0..50_000).map(|n| format!("n{n}")).collect();
    let twice: Vec<&String> = names.iter().chain(&names).collect();
    let body = json!({"content": {"application/json": {
        "schema": {"type": "object", "required": twice, "properties": {"n0": {}}}}}});
    let paths = json!({"/a": {"post": {"operationId": "a", "requestBody": body}}});
    let made = convert(&spec(&paths, &json!({}))).expect("inside the budget");
    let required = input_schema(&made[0])["required"].clone();
    let required = required.as_array().expect("a list");
    assert_eq!(required.len(), names.len());
    let required: BTreeSet<_> = required.iter().filter_map(Value::as_str).collect();
    assert!(required.iter().eq(&names), "other names are required");
}

/// Text outside a schema is never read, so it is neither copied nor charged.
#[test]
fn a_request_body_description_and_example_never_reach_the_output() {
    let body = json!({"description": "marker-description", "content": {"application/json": {
        "example": "marker-example", "schema": {"type": "object"}}}});
    let paths = json!({"/a": {"post": {"operationId": "a",
        "requestBody": {"$ref": "#/components/requestBodies/B"}}}});
    let made = convert(&spec(&paths, &json!({"requestBodies": {"B": body}}))).expect("converts");
    assert!(!made[0].yaml.contains("marker"), "{}", made[0].yaml);
}

#[test]
fn ordinary_shared_schemas_still_expand_to_the_same_input() {
    let pet = json!({"type": "object", "required": ["name"],
        "properties": {"name": {"type": "string"}, "tags": {"type": "array",
            "items": {"$ref": "#/components/schemas/Tag"}}}});
    let body = json!({"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/Pet"}}}});
    let paths = json!({"/pets/{id}": {"post": {"operationId": "add",
        "parameters": [
            {"$ref": "#/components/parameters/Id"},
            {"name": "X-Trace", "in": "header"}
        ],
        "requestBody": body,
        "responses": {"200": {"description": "ok", "content": {"application/json": {
            "schema": {"$ref": "#/components/schemas/Pet"}}}}}}}});
    let components = json!({
        "parameters": {"Id": {"name": "id", "in": "path", "required": true,
            "description": "The pet", "schema": {"$ref": "#/components/schemas/Tag"}}},
        "schemas": {"Pet": pet, "Tag": {"type": "string", "maxLength": 9}},
    });
    let made = convert(&spec(&paths, &components)).expect("converts");
    assert_eq!(
        input_schema(&made[0]),
        json!({
            "type": "object",
            "properties": {
                "id": {"type": "string", "maxLength": 9, "description": "The pet"},
                "X-Trace": {"type": "string"},
                "name": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string", "maxLength": 9}},
            },
            "required": ["id", "name"],
        })
    );
    let header = "        \"X-Trace\": \"{X-Trace}\"\n";
    assert!(made[0].yaml.contains(header), "{}", made[0].yaml);
}

/// A valid description, one byte over 64 MiB with the spaces after it.
#[tokio::test]
async fn a_download_over_64_mib_is_refused() {
    let over = 64 * 1024 * 1024 + 1;
    let base = crate::test_big_answer::serve(200, over, |_| spec(&json!({}), &json!({}))).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let refused = OpenApiConverter::new()
        .convert_fetched(&client, &format!("{base}/openapi.json"))
        .await
        .expect_err("over the limit");
    assert!(matches!(refused, crate::Error::Config(_)), "{refused:?}");
    crate::test_big_answer::assert_refusal(&refused.to_string(), "64 MiB");
}
