// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! How far the named definitions of a document are written into a tool file.
//! The model sees nothing but that file, so what is left out is unknown to it.

use serde_json::{Map, Value, json};

use super::OpenApiConverter;
use super::report::Converted;

/// The most values one input schema may have, as the importer promises it.
const MOST_NODES: usize = 2000;

/// `a` takes `body`; the document's named definitions are `definitions`.
fn document(swagger: bool, body: &Value, definitions: &Value) -> String {
    let mut document = json!({ "info": { "title": "t", "version": "1" } });
    let operation = if swagger {
        document["swagger"] = json!("2.0");
        document["host"] = json!("api.example.com");
        document["schemes"] = json!(["https"]);
        document["definitions"] = definitions.clone();
        json!({ "operationId": "a", "parameters": [
            { "name": "body", "in": "body", "required": true, "schema": body },
        ] })
    } else {
        document["openapi"] = json!("3.0.0");
        document["servers"] = json!([{ "url": "https://api.example.com" }]);
        document["components"] = json!({ "schemas": definitions });
        json!({ "operationId": "a", "requestBody": {
            "required": true, "content": { "application/json": { "schema": body } },
        } })
    };
    document["paths"] = json!({ "/a": { "post": operation } });
    document.to_string()
}

fn converted(document: &str) -> Converted {
    let converted = OpenApiConverter::new().report_string(document);
    converted.expect("the document converts")
}

/// The input of the first tool, as its file has it.
fn input(document: &str) -> Value {
    let tools = converted(document).tools;
    let file: Value = crate::yaml::from_str(&tools[0].yaml).expect("YAML");
    file["schema"]["input"].clone()
}

fn to(swagger: bool, name: &str) -> Value {
    let place = if swagger {
        "definitions"
    } else {
        "components/schemas"
    };
    json!({ "$ref": format!("#/{place}/{name}") })
}

/// `C0` needs `next`, a `C1`, and so on; the last of `links` needs `value`.
fn chain(swagger: bool, links: usize) -> Map<String, Value> {
    let link = |n: usize| {
        let (field, schema) = if n + 1 == links {
            ("value", json!({ "type": "string" }))
        } else {
            ("next", to(swagger, &format!("C{}", n + 1)))
        };
        let schema = json!({
            "type": "object", "required": [field], "properties": { field: schema },
        });
        (format!("C{n}"), schema)
    };
    (0..links).map(link).collect()
}

/// The end of a [`chain`] inside `schema`, its first link.
fn end_of(schema: &Value, links: usize) -> &Value {
    let mut link = schema;
    for _ in 1..links {
        link = &link["properties"]["next"];
    }
    &link["properties"]["value"]
}

fn nodes(value: &Value) -> usize {
    1 + match value {
        Value::Object(map) => map.values().map(nodes).sum(),
        Value::Array(items) => items.iter().map(nodes).sum(),
        _ => 0_usize,
    }
}

/// 50 parts of 20 fields each: more than one tool may have. Every part is
/// required, but only inside `many`, which the caller can leave out.
fn too_much() -> Map<String, Value> {
    let fields = |count: usize, name: &str| -> Map<String, Value> {
        let field = |n| (format!("p{n}"), to(false, name));
        (0..count).map(field).collect()
    };
    let parts: Vec<_> = (0..50).map(|n| format!("p{n}")).collect();
    let mut all = Map::new();
    let many = json!({ "type": "object", "required": parts, "properties": fields(50, "Part") });
    all.insert("Many".to_string(), many);
    let part = json!({
        "type": "object", "description": "One part", "properties": fields(20, "Leaf"),
    });
    all.insert("Part".to_string(), part);
    let leaf = json!({ "type": "string", "description": "One leaf" });
    all.insert("Leaf".to_string(), leaf);
    all
}

#[test]
fn every_reference_is_followed() {
    let mut wrong = Vec::new();
    for swagger in [false, true] {
        for links in [3, 10, 30] {
            let definitions = Value::Object(chain(swagger, links));
            let input = input(&document(swagger, &to(swagger, "C0"), &definitions));
            if end_of(&input, links) != &json!({ "type": "string" }) {
                wrong.push(format!("{links} links, Swagger 2: {swagger}: {input}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_definition_inside_itself_ends_there() {
    let node = json!({ "type": "object", "description": "A node", "properties": {
        "value": { "type": "string" },
        "child": to(false, "Node"),
        "others": { "type": "array", "items": to(false, "Node") },
    } });
    let input = input(&document(
        false,
        &to(false, "Node"),
        &json!({ "Node": node }),
    ));
    let any = json!({ "type": "object", "description": "A node" });
    assert_eq!(input["properties"]["value"]["type"], "string");
    assert_eq!(input["properties"]["child"], any);
    assert_eq!(input["properties"]["others"]["items"], any);
}

/// What the caller must give is worth more than what can be left out.
#[test]
fn a_large_input_keeps_its_required_fields() {
    let mut definitions = too_much();
    definitions.extend(chain(false, 6));
    let body = json!({ "type": "object", "required": ["must"], "properties": {
        "must": to(false, "C0"), "many": to(false, "Many"),
    } });
    let text = document(false, &body, &Value::Object(definitions));
    let input = input(&text);

    let size = nodes(&input);
    assert!(size <= MOST_NODES, "{size} values");
    let must = &input["properties"]["must"];
    assert_eq!(end_of(must, 6), &json!({ "type": "string" }), "{must}");
    // All 50 are cut at the same place, and each still says what it is.
    let many = input["properties"]["many"]["properties"].as_object();
    let many = many.expect("the parts have names");
    assert_eq!(many.len(), 50);
    let any = json!({ "type": "object", "description": "One part" });
    assert!(many.values().all(|part| part == &any), "{many:?}");

    let once = &converted(&text).tools[0].yaml;
    assert_eq!(once, &converted(&text).tools[0].yaml, "two imports differ");
}

#[test]
fn a_definition_with_a_slash_in_its_name_is_found() {
    let deep = json!({ "type": "object", "properties": { "deep": { "type": "string" } } });
    let found = converted(&document(
        false,
        &to(false, "A~1B~0C"),
        &json!({ "A/B~C": deep }),
    ));
    let file = &found.tools[0].yaml;
    assert!(file.contains("deep"), "{file}");
}

/// Some documents point at one field of a definition, even of the one around it.
#[test]
fn a_reference_into_a_definition_is_followed() {
    let outer = json!({ "type": "object", "properties": {
        "id": { "type": "string", "maxLength": 7 },
        "same": to(false, "Outer/properties/id"),
    } });
    let input = input(&document(
        false,
        &to(false, "Outer"),
        &json!({ "Outer": outer }),
    ));
    assert_eq!(input["properties"]["same"]["maxLength"], 7, "{input}");
}

/// Each field is looked up among the required names: one after the other, this
/// would be 700 million comparisons for every size that is tried.
#[test]
fn many_required_names_cost_no_time() {
    let fields = (0..1_800).map(|n| (format!("f{n}"), json!({})));
    let fields: Map<String, Value> = fields.collect();
    let names: Vec<_> = (0..400_000).map(|n| format!("n{n}")).collect();
    let wide = json!({ "type": "object", "properties": fields, "required": names });
    let body = json!({
        "type": "object", "required": ["wide"], "properties": { "wide": wide },
    });
    let start = std::time::Instant::now();
    converted(&document(false, &body, &json!({})));
    let took = start.elapsed();
    assert!(took < std::time::Duration::from_secs(20), "{took:?}");
}

/// Such a name leads nowhere once the file stands alone.
#[test]
fn no_tool_file_names_a_definition() {
    let field = |schema: Value| json!({ "type": "object", "properties": { "x": schema } });
    let itself = json!({ "Many": { "type": "object", "properties": { "x": to(false, "Many") } } });
    let mut wrong = Vec::new();
    for (row, body, definitions) in [
        ("too large", to(false, "Many"), Value::Object(too_much())),
        ("inside itself", to(false, "Many"), itself),
        (
            "a reference for a description",
            to(false, "Many"),
            json!({ "Many": {
                "type": "object",
                "description": { "$ref": "#/x" },
                "properties": { "x": to(false, "Many") },
            } }),
        ),
        ("unknown", field(to(false, "Nowhere")), json!({})),
        (
            "in another file",
            field(json!({ "$ref": "other.json#/X" })),
            json!({}),
        ),
        ("no text", field(json!({ "$ref": 5 })), json!({})),
    ] {
        let mut document: Value =
            serde_json::from_str(&document(false, &body, &definitions)).expect("JSON");
        let answer = json!({ "type": "array", "items": to(false, "Many") });
        document["paths"]["/a"]["post"]["responses"] =
            json!({ "200": { "content": { "application/json": { "schema": answer } } } });
        let converted = converted(&document.to_string());
        let file = &converted.tools[0].yaml;
        let lines = converted.sign_in.lines("out");
        let said = lines
            .iter()
            .any(|line| line.starts_with("1 tool has a shortened input: a"));
        if file.contains("$ref") || !said {
            wrong.push(format!("{row}: {lines:?}\n{file:.600}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_import_says_which_inputs_are_shortened() {
    let one = document(false, &to(false, "Many"), &Value::Object(too_much()));
    let mut all: Value = serde_json::from_str(&one).expect("JSON");
    let operation = all["paths"]["/a"]["post"].clone();
    for n in 1..=6 {
        let mut operation = operation.clone();
        operation["operationId"] = json!(format!("b{n}"));
        all["paths"][format!("/b{n}")] = json!({ "post": operation });
    }
    all["paths"]["/whole"] = json!({ "get": { "operationId": "whole" } });
    let lines = converted(&all.to_string()).sign_in.lines("out");
    let start = "7 tools have a shortened input: a, b1, b2, b3, b4 and 2 more";
    assert!(
        lines.iter().any(|line| line.starts_with(start)),
        "{lines:?}"
    );
}
