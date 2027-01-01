// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an address asks of the input schema, and the output schema of one
//! operation, its copy charged to the description's [`Meter`].

use std::collections::HashMap;

use serde_json::Value;

use super::model::OpenApiResponse;
use super::sanitize::strip_tags;
use crate::yaml::{Error, Meter};

/// Makes sure that a call fills every input `address` names. An empty default
/// goes: it would let a call leave that piece of the address empty, and so reach
/// another path with the operator's key; only a tool file's own author may allow
/// that. An input without a default is then required, whatever the document
/// says: left out, its `{name}` would be sent as text.
pub(super) fn require_address_inputs(input_schema: &mut Value, address: &str) {
    let Some(Value::Object(properties)) = input_schema.get_mut("properties") else {
        return;
    };
    let mut without_default = Vec::new();
    for (name, property) in properties {
        if let Value::Object(property) = property
            && address.contains(&format!("{{{name}}}"))
        {
            if property.get("default").is_some_and(|default| default == "") {
                property.remove("default");
            }
            if !property.contains_key("default") {
                without_default.push(Value::String(name.clone()));
            }
        }
    }
    if without_default.is_empty() {
        return;
    }
    let required = &mut input_schema["required"];
    if !required.is_array() {
        *required = Value::Array(Vec::new());
    }
    if let Value::Array(required) = required {
        without_default.retain(|name| !required.contains(name));
        required.append(&mut without_default);
    }
}

/// The schema of a good answer, or `None` where it is not known: a client may
/// refuse an answer that does not fit what the tool declares. One with a
/// reference counts as unknown, because the tool file lacks what it names.
pub(super) fn build_output_schema(
    responses: &HashMap<String, OpenApiResponse>,
    spent: &mut Meter,
) -> Result<Option<Value>, Error> {
    // Beside a good answer of its own, `default` describes the errors.
    let names_a_good_one = responses.keys().any(|status| status.starts_with('2'));
    let response = responses
        .get("200")
        .or_else(|| responses.get("201"))
        .or_else(|| responses.get("default").filter(|_| !names_a_good_one));

    if let Some(resp) = response
        && let Some(ref content) = resp.content
        && let Some(media) = content.get("application/json")
        && let Some(ref schema) = media.schema
        && !has_reference(schema)
    {
        spent.charge_tree(schema)?;
        let mut schema = schema.clone();
        strip_tags(&mut schema);
        return Ok(Some(schema));
    }
    Ok(None)
}

fn has_reference(schema: &Value) -> bool {
    match schema {
        Value::Object(map) => map.contains_key("$ref") || map.values().any(has_reference),
        Value::Array(items) => items.iter().any(has_reference),
        _ => false,
    }
}
