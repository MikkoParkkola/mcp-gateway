// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Real descriptions break the standard in small ways. One odd operation costs
//! that operation; what all operations share still has to be right.

use serde_json::{Value, json};

use super::{GeneratedCapability, OpenApiConverter};

fn convert(document: &Value) -> crate::Result<Vec<GeneratedCapability>> {
    OpenApiConverter::new().convert_string(&document.to_string())
}

/// A description with these paths and nothing else to say.
fn with_paths(paths: &Value) -> Value {
    json!({ "openapi": "3.0.0", "info": { "title": "t" }, "servers": [{ "url": "https://api.example.com" }], "paths": paths })
}

fn names(made: &[GeneratedCapability]) -> Vec<&str> {
    made.iter().map(|tool| tool.name.as_str()).collect()
}

/// The input schema of the only tool `document` gives.
fn only_input(document: &Value) -> Value {
    let made = convert(document).expect("converts");
    assert_eq!(made.len(), 1, "{:?}", names(&made));
    input_of(&made[0])
}

fn input_of(tool: &GeneratedCapability) -> Value {
    let tool: Value = crate::yaml::from_str(&tool.yaml).expect("generated YAML");
    tool["schema"]["input"].clone()
}

fn refusal(document: &Value) -> String {
    convert(document)
        .expect_err("the document is refused")
        .to_string()
}

#[test]
fn parameters_of_the_path_reach_the_tool() {
    let input = only_input(&with_paths(&json!({ "/items/{id}": {
        "summary": "Items",
        "parameters": [
            { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
            { "name": "limit", "in": "query", "schema": { "type": "string" } }
        ],
        "get": { "operationId": "a", "parameters": [
            { "name": "limit", "in": "query", "schema": { "type": "integer" } }
        ] }
    } })));
    assert_eq!(input["required"], json!(["id"]));
    assert_eq!(input["properties"]["id"]["type"], "string");
    assert_eq!(
        input["properties"]["limit"]["type"], "integer",
        "the operation's own parameter counts"
    );
}

#[test]
fn a_fault_in_one_operation_costs_only_that_one() {
    let made = convert(&with_paths(&json!({
        "x-note": "not a path",
        "/a": {
            "get": { "operationId": "good" },
            "post": { "operationId": "bad_list", "parameters": { "name": "q" } },
            "put": { "operationId": "bad_body", "requestBody": "text" },
            "delete": "text"
        },
        "/b": { "get": { "operationId": "bad_entry", "parameters": ["q"] } },
        "/c": { "$ref": "other.yaml#/c" },
        "/d": { "get": { "operationId": "also_good", "tags": "one", "responses": [] } }
    })))
    .expect("the others are read");
    assert_eq!(names(&made), ["also_good", "good"]);
}

/// `~1` is a slash and `%7B` a brace. A reference may lead to another one.
#[test]
fn references_are_followed_wherever_they_point() {
    let input = only_input(&json!({
        "openapi": "3.0.0",
        "servers": [{ "url": "https://api.example.com" }],
        "paths": { "/a": { "$ref": "#/x-shared/~1a%7Bid%7D" } },
        "x-shared": { "/a{id}": { "get": {
            "operationId": "a",
            "parameters": [{ "$ref": "#/components/parameters/First" }]
        } } },
        "components": { "parameters": {
            "First": { "$ref": "#/components/parameters/Second" },
            "Second": { "name": "q", "in": "query", "schema": { "type": "string" } }
        } }
    }));
    assert_eq!(input["properties"]["q"]["type"], "string");
}

#[test]
fn references_that_go_round_end() {
    let made = convert(&json!({
        "openapi": "3.0.0",
        "servers": [{ "url": "https://api.example.com" }],
        "paths": {
            "/a": { "$ref": "#/paths/~1b" },
            "/b": { "$ref": "#/paths/~1a" },
            "/c": { "get": { "operationId": "c",
                "parameters": [{ "$ref": "#/components/parameters/Loop" }] } },
            "/d": { "get": { "operationId": "d" } }
        },
        "components": { "parameters": { "Loop": { "$ref": "#/components/parameters/Loop" } } }
    }))
    .expect("a loop is no reason to refuse");
    assert_eq!(names(&made), ["d"]);
}

/// Without it the address would keep its `{id}`, or the body would be missing.
#[test]
fn a_lost_parameter_or_body_costs_the_operation() {
    let lost = json!({ "$ref": "#/components/nowhere" });
    let made = convert(&with_paths(&json!({
        "/a/{id}": { "get": { "operationId": "own", "parameters": [lost] } },
        "/b/{id}": { "parameters": [lost], "get": { "operationId": "shared" } },
        "/c": { "post": { "operationId": "body", "requestBody": lost } },
        "/d": { "get": { "operationId": "whole" } }
    })))
    .expect("the others are read");
    assert_eq!(names(&made), ["whole"]);
}

/// YAML reads an unquoted version, name or status as a number.
#[test]
fn numbers_where_text_belongs_are_read() {
    let made = OpenApiConverter::new()
        .convert_string(
            "swagger: 2.0\nhost: api.example.com\ninfo:\n  title: 5\n  version: 1.0\npaths:\n  /a:\n    get:\n      \
             operationId: a\n      parameters:\n        - name: 1\n          in: query\n      \
             responses:\n        200:\n          description: ok\n",
        )
        .expect("a number is no reason to refuse");
    assert_eq!(names(&made), ["a"]);
    assert!(input_of(&made[0])["properties"]["1"].is_object());
}

/// Read past, these would send a call to another server or without its key.
#[test]
fn a_fault_that_every_operation_shares_refuses_the_document() {
    let mut document = with_paths(&json!({ "/a": { "get": { "operationId": "a" } } }));
    document["servers"] = json!([{ "address": "https://api.test" }]);
    assert!(refusal(&document).contains("servers"));

    document["servers"] = json!([{ "url": "https://api.test" }]);
    document["components"] = json!({ "securitySchemes": { "key": { "in": "header" } } });
    assert!(refusal(&document).contains("securitySchemes"));

    assert!(refusal(&json!({ "openapi": "3.0.0" })).contains("paths"));
    assert!(refusal(&json!({ "swagger": "1.2", "paths": {} })).contains("Swagger 1"));
}

/// The rule for an operation's own parameter names holds for its path's too.
#[test]
fn a_shared_parameter_name_never_becomes_a_secret_reference() {
    let named = json!([{ "name": "env.OTHER_TOKEN", "in": "query" }]);
    let refusal = refusal(&with_paths(&json!({ "/a": {
        "parameters": named,
        "get": { "operationId": "a" }
    } })));
    assert!(refusal.contains("own secrets"), "{refusal}");
}

#[test]
fn a_large_text_named_by_every_path_is_charged_every_time() {
    let mut paths = serde_json::Map::new();
    for n in 0..400 {
        paths.insert(format!("/{n}"), json!({ "$ref": "#/x-shared" }));
    }
    let mut document = with_paths(&Value::Object(paths));
    document["x-shared"] = json!({ "get": { "operationId": "a", "parameters": [
        { "name": "q", "in": "query", "schema": { "enum": vec![json!({}); 5_000] } }
    ] } });
    let refusal = refusal(&document);
    assert!(refusal.contains("640 MiB"), "{refusal}");
}
