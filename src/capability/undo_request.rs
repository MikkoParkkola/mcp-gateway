// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A capability's undo-only requests (ADR-033): the read before a write, and
//! the call that takes it back, where no listed capability makes them.
//!
//! Each replaces fields of the definition's own request, and runs under the
//! definition's own name, credential, host, limits and pin. It is never
//! listed and cannot be named by a caller.

use serde_json::{Map, Value};

use super::CapabilityDefinition;
use super::definition::{ProcessConfig, RestConfig};
use crate::{Error, Result};

/// What an undo-only request may replace. The host, the headers and the
/// command stay the definition's own.
const REST_KEYS: &[&str] = &[
    "body",
    "method",
    "param_map",
    "params",
    "path",
    "path_selector",
    "response_format",
    "response_path",
    "static_params",
];
const CLI_KEYS: &[&str] = &["args"];

/// What is wrong with the definition's `undo` block, if anything.
pub(super) fn problem(capability: &CapabilityDefinition) -> Option<String> {
    let block = capability.undo.as_ref()?;
    if let Some(problem) = block.problems().into_iter().next() {
        return Some(problem);
    }
    block.requests.iter().find_map(|(name, changes)| {
        replaced(capability.clone(), changes)
            .err()
            .map(|why| format!("requests.{name}: {why}"))
    })
}

/// `capability` as its undo-only request `name`.
///
/// # Errors
/// It declares no such request, or one that does not fit.
pub(super) fn as_request(
    capability: CapabilityDefinition,
    name: &str,
) -> Result<CapabilityDefinition> {
    let changes = capability
        .undo
        .as_ref()
        .and_then(|block| block.requests.get(name))
        .cloned()
        .ok_or_else(|| {
            Error::Config(format!(
                "capability '{}' declares no undo request '{name}'",
                capability.name
            ))
        })?;
    replaced(capability, &changes)
        .map_err(|why| Error::Config(format!("undo request '{name}': {why}")))
}

fn replaced(
    mut capability: CapabilityDefinition,
    changes: &Map<String, Value>,
) -> std::result::Result<CapabilityDefinition, String> {
    // Read while the definition is still the one its pin covers: the block is
    // part of the pinned file, so what it builds is covered too.
    let pinned = capability.providers.pinned.is_some()
        && capability.fingerprint() == capability.providers.pinned;
    let process = capability.providers.process.get("primary").cloned();
    match process {
        Some(ProcessConfig::Cli(config)) => {
            let merged = merged(&config, changes, CLI_KEYS)?;
            capability
                .providers
                .process
                .insert("primary".to_owned(), ProcessConfig::Cli(merged));
        }
        Some(ProcessConfig::Mcp(_)) => {
            return Err("a local MCP server's capability takes no undo requests".to_owned());
        }
        None => {
            let provider = capability
                .providers
                .named
                .get_mut("primary")
                .ok_or("the capability has no primary provider")?;
            provider.config = merged::<RestConfig>(&provider.config, changes, REST_KEYS)?;
        }
    }
    capability.providers.fallback.clear();
    // The arguments come from a checked rule, not from the tool's caller, and
    // the answer is read by the planner, not shown to a model.
    capability.schema.input = takes_anything(&capability);
    capability.schema.output = Value::Null;
    capability.transform = crate::transform::TransformConfig::default();
    capability.response_transform = crate::transform::TransformConfig::default();
    capability.projection = None;
    capability.cache = super::CacheConfig::default();
    if pinned {
        capability.providers.pinned = capability.fingerprint();
    }
    Ok(capability)
}

/// An input schema that names every placeholder of the request and lets each
/// be null: a field that was empty is put back by sending null, which a REST
/// body carries only for a property that admits it.
fn takes_anything(capability: &CapabilityDefinition) -> Value {
    let mut properties = Map::new();
    if let Some(body) = capability
        .primary_provider()
        .and_then(|provider| provider.config.body.as_ref())
    {
        let text = body.to_string();
        for part in text.split('{').skip(1) {
            let name: String = part
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if part[name.len()..].starts_with('}') {
                properties.insert(
                    name,
                    serde_json::json!({"type": ["null", "string", "number", "boolean", "array", "object"]}),
                );
            }
        }
    }
    serde_json::json!({"type": "object", "properties": properties})
}

/// `config` with `changes` laid over it: null removes, everything else
/// replaces.
fn merged<T: serde::Serialize + serde::de::DeserializeOwned>(
    config: &T,
    changes: &Map<String, Value>,
    allowed: &[&str],
) -> std::result::Result<T, String> {
    let mut value = serde_json::to_value(config).map_err(|e| e.to_string())?;
    let fields = value.as_object_mut().ok_or("the request has no fields")?;
    for (key, change) in changes {
        if !allowed.contains(&key.as_str()) {
            return Err(format!(
                "`{key}` cannot be replaced; only {} can",
                allowed.join(", ")
            ));
        }
        if change.is_null() {
            fields.remove(key);
        } else {
            fields.insert(key.clone(), change.clone());
        }
    }
    serde_json::from_value(value).map_err(|e| e.to_string())
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "undo_request_tests.rs"]
mod tests;
