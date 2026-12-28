// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `OpenAPI` `$ref` resolution against the components section.
//!
//! Single responsibility: dereference parameter, request-body, and schema
//! `$ref` pointers into inline definitions.

use serde_json::Value;
use tracing::warn;

use super::model::{OpenApiComponents, OpenApiParameter, OpenApiRequestBody};
use crate::yaml::{Error, Meter};

/// Resolve a parameter `$ref` against `components.parameters`. Non-ref
/// parameters are returned unchanged. Refs that cannot be resolved are
/// dropped (with a warning) so they do not end up in the generated schema
/// with an empty name.
pub(crate) fn resolve_parameter<'a>(
    param: &'a OpenApiParameter,
    components: &'a OpenApiComponents,
) -> Option<&'a OpenApiParameter> {
    if let Some(ref reference) = param.reference {
        let key = reference.trim_start_matches("#/components/parameters/");
        let resolved = components.parameters.get(key);
        if resolved.is_none() {
            warn!(reference = %reference, "Unresolved parameter $ref");
        }
        resolved
    } else if param.name.is_empty() {
        None
    } else {
        Some(param)
    }
}

/// Resolve a request body `$ref` against `components.requestBodies`.
pub(crate) fn resolve_request_body<'a>(
    body: &'a OpenApiRequestBody,
    components: &'a OpenApiComponents,
) -> Option<&'a OpenApiRequestBody> {
    let Some(ref reference) = body.reference else {
        return Some(body);
    };
    let key = reference.trim_start_matches("#/components/requestBodies/");
    let resolved = components.request_bodies.get(key);
    if resolved.is_none() {
        warn!(reference = %reference, "Unresolved requestBody $ref");
    }
    resolved
}

/// Recursively resolve `$ref` pointers inside a JSON Schema against
/// `components.schemas`.
///
/// Only `#/components/schemas/<Name>` references are followed; unknown or
/// external refs are left in place (they become a no-op at YAML emission
/// time).  Recursion is bounded to 8 levels to prevent cycles.
///
/// Every node is charged to `spent` before it is copied: the levels alone do
/// not bound how many references each one holds.
pub(crate) fn resolve_schema_refs(
    value: &Value,
    components: &OpenApiComponents,
    spent: &mut Meter,
) -> Result<Value, Error> {
    resolve_schema_refs_inner(value, components, 0, spent)
}

fn resolve_schema_refs_inner(
    value: &Value,
    components: &OpenApiComponents,
    depth: u8,
    spent: &mut Meter,
) -> Result<Value, Error> {
    const MAX_DEPTH: u8 = 8;
    if depth >= MAX_DEPTH {
        spent.charge_tree(value)?;
        return Ok(value.clone());
    }
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get("$ref")
                && let Some(key) = reference.strip_prefix("#/components/schemas/")
                && let Some(target) = components.schemas.get(key)
            {
                return resolve_schema_refs_inner(target, components, depth + 1, spent);
            }
            spent.charge_node(value)?;
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let v = resolve_schema_refs_inner(v, components, depth + 1, spent)?;
                out.insert(k.clone(), v);
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            spent.charge_node(value)?;
            let copied: Result<_, _> = items
                .iter()
                .map(|i| resolve_schema_refs_inner(i, components, depth + 1, spent))
                .collect();
            copied.map(Value::Array)
        }
        _ => {
            spent.charge_node(value)?;
            Ok(value.clone())
        }
    }
}
