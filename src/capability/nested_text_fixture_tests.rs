// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Test fixture: one schema per place an agent reads text below the top level,
//! for the rows on tool files and those on connected servers.

use serde_json::{Value, json};

/// Each place's name, and an object schema with `text` there.
pub(crate) fn nested_places(text: &str) -> Vec<(&'static str, Value)> {
    let object = |properties: Value| json!({ "type": "object", "properties": properties });
    let under = |schema: Value| object(json!({ "q": schema }));
    let described = json!({ "description": text });
    vec![
        ("property", under(described.clone())),
        ("nested property", under(under(described.clone()))),
        ("list item", under(json!({ "items": described }))),
        ("anyOf", under(json!({ "anyOf": [described] }))),
        ("oneOf", under(json!({ "oneOf": [described] }))),
        ("allOf", under(json!({ "allOf": [described] }))),
        ("title", under(json!({ "title": text }))),
        ("enum", under(json!({ "enum": ["a", text] }))),
        ("default", under(json!({ "default": text }))),
        ("example", under(json!({ "examples": [text] }))),
        (
            "property name",
            object(json!({ text: { "type": "string" } })),
        ),
        (
            "definition",
            json!({ "type": "object", "properties": {}, "$defs": { "d": described } }),
        ),
    ]
}
