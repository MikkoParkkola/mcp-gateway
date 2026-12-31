// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The input and output schema of one operation, each copy charged to the
//! description's [`Meter`] before it is made.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::model::{OpenApiComponents, OpenApiParameter, OpenApiRequestBody, OpenApiResponse};
use super::refs::resolve_schema_refs;
use super::sanitize::sanitize_description;
use crate::yaml::{Error, Meter};

/// What one parameter costs in an operation beside its text and its schema:
/// an object with three values, as [`Meter`] counts them.
const PARAMETER_COST: u64 = 800 + 3 * 96;

/// Build input schema from parameters and request body
pub(super) fn build_input_schema(
    params: &[&OpenApiParameter],
    body: Option<&OpenApiRequestBody>,
    components: &OpenApiComponents,
    spent: &mut Meter,
) -> Result<Value, Error> {
    let mut properties = serde_json::Map::new();
    let mut required = Vec::new();

    // Add parameters
    for param in params {
        if param.name.is_empty() {
            continue;
        }
        // Its name and description are copied into every operation.
        spent.charge(PARAMETER_COST)?;
        spent.charge_text(param.name.len())?;
        spent.charge_text(param.description.as_deref().map_or(0, str::len))?;
        let schema = match &param.schema {
            Some(schema) => resolve_schema_refs(schema, components, spent)?,
            None => serde_json::json!({"type": "string"}),
        };
        let mut prop = match schema {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };

        if let Some(ref desc) = param.description {
            let sanitized = sanitize_description(desc);
            if !sanitized.is_empty() {
                prop.insert("description".to_string(), Value::String(sanitized));
            }
        }

        properties.insert(param.name.clone(), Value::Object(prop));

        if param.required {
            required.push(Value::String(param.name.clone()));
        }
    }

    // Add request body properties (simplified — assumes object type).
    // Prefer application/json, then form, then the media type whose name
    // sorts first (the content map has no order of its own).
    if let Some(body) = body {
        let media = body
            .content
            .get("application/json")
            .or_else(|| body.content.get("application/x-www-form-urlencoded"))
            .or_else(|| {
                body.content
                    .iter()
                    .min_by_key(|(name, _)| *name)
                    .map(|(_, m)| m)
            });
        if let Some(media) = media
            && let Some(ref raw_schema) = media.schema
        {
            // Moved out of the expanded copy, which is charged, not copied again.
            let mut schema = resolve_schema_refs(raw_schema, components, spent)?;
            if let Some(Value::Object(props)) = schema.get_mut("properties").map(Value::take) {
                for (k, v) in props {
                    properties.entry(k).or_insert(v);
                }
            }
            if let Some(Value::Array(names)) = schema.get_mut("required").map(Value::take) {
                required.extend(names);
            }
        }
    }

    // Each name once, where it came first. The set borrows the names: a copy
    // of them would not be charged.
    let first: Vec<bool> = {
        let mut seen = HashSet::new();
        required.iter().map(|name| seen.insert(name)).collect()
    };
    let mut first = first.into_iter();
    required.retain(|_| first.next().unwrap_or(true));

    let mut schema = serde_json::Map::new();
    schema.insert("type".to_string(), Value::from("object"));
    schema.insert("properties".to_string(), Value::Object(properties));
    if !required.is_empty() {
        schema.insert("required".to_string(), Value::Array(required));
    }
    Ok(Value::Object(schema))
}

/// Removes an empty default from every input that `address` names. It would let
/// a call leave that piece of the address empty, and so reach another path with
/// the operator's key; only a tool file's own author may allow that.
pub(super) fn drop_empty_address_defaults(input_schema: &mut Value, address: &str) {
    let Some(Value::Object(properties)) = input_schema.get_mut("properties") else {
        return;
    };
    for (name, property) in properties {
        if let Value::Object(property) = property
            && property.get("default").is_some_and(|default| default == "")
            && address.contains(&format!("{{{name}}}"))
        {
            property.remove("default");
        }
    }
}

/// Build output schema from responses
pub(super) fn build_output_schema(
    responses: &HashMap<String, OpenApiResponse>,
    spent: &mut Meter,
) -> Result<Value, Error> {
    // Look for 200 or 2xx response
    let response = responses
        .get("200")
        .or_else(|| responses.get("201"))
        .or_else(|| responses.get("default"));

    if let Some(resp) = response
        && let Some(ref content) = resp.content
        && let Some(media) = content.get("application/json")
        && let Some(ref schema) = media.schema
    {
        spent.charge_tree(schema)?;
        return Ok(schema.clone());
    }

    // Default: any object
    Ok(serde_json::json!({"type": "object"}))
}
