// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! CAP-006: which `{name}` of a tool file the loader knows.

use super::*;

/// Whether a file with these inputs, and the fixed value `fixed`, may name
/// `{name}` in the path, the query, a header and the body.
fn known(inputs: &[&str], name: &str) -> [bool; 4] {
    let place = format!("{{{name}}}");
    ["path", "params", "headers", "body"].map(|field| {
        let mut config = json!({
            "base_url": "https://api.example.com",
            "path": "/v1",
            "method": "POST",
            "static_params": { "fixed": "1" },
        });
        config[field] = match field {
            "path" => json!(format!("/v1/{place}")),
            _ => json!({ "x-a": place }),
        };
        let properties: serde_json::Map<_, _> = inputs
            .iter()
            .map(|input| (input.to_string(), json!({ "type": "string" })))
            .collect();
        let file = json!({
            "name": "a",
            "description": "Reads one endpoint.",
            "schema": { "input": { "type": "object", "properties": properties } },
            "providers": { "primary": { "config": config } },
        });
        let cap: CapabilityDefinition = serde_json::from_value(file).expect("parses");
        let issues = validate_capability_definition(&cap, None);
        !issues
            .iter()
            .any(|issue| issue.code == "CAP-006" && issue.message.contains(&place))
    })
}

#[test]
fn a_name_is_known_when_it_is_exactly_an_input_or_a_fixed_value() {
    let mut wrong = Vec::new();
    let rows: [(&[&str], &str); 4] = [
        (&["page.size"], "page.size"),
        (&["ids[]"], "ids[]"),
        (&["page", "page.size"], "page.size"),
        (&[], "fixed"),
    ];
    for (inputs, name) in rows {
        let places = known(inputs, name);
        if places != [true; 4] {
            wrong.push(format!("{name} with {inputs:?}: {places:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Guard: a field of an input is known as before, and nothing else is.
#[test]
fn a_name_that_is_neither_stays_refused() {
    assert_eq!(known(&["page"], "page.size"), [true; 4]);
    assert_eq!(known(&["page.size"], "page.sise"), [false; 4]);
    assert_eq!(known(&["page.size"], "page"), [false; 4]);
    assert_eq!(known(&["page"], "other"), [false; 4]);
}
