// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The way back proposed for each imported write (ADR-033), written into its
//! capability file for its owner to read and change. Derived from the
//! document alone, so it is unproven until one undo has been verified.

use std::collections::HashMap;

use serde_json::Value;
use tracing::warn;

use super::GeneratedCapability;

/// Append an `undo:` block to every generated write. `made` pairs each
/// capability with its path and method as the document writes them.
pub(super) fn append(document: &Value, made: &mut [(&str, &str, GeneratedCapability)]) {
    let mut tools: HashMap<(String, &str), &str> = HashMap::new();
    let mut names: HashMap<&str, usize> = HashMap::new();
    for (path, method, capability) in made.iter() {
        tools.insert((method.to_ascii_lowercase(), path), &capability.name);
        *names.entry(&capability.name).or_default() += 1;
    }
    // Two operations under one name: only one of them is kept, and which is
    // not known here.
    let tool = |method: &str, path: &str| {
        tools
            .get(&(method.to_owned(), path))
            .filter(|name| names.get(**name) == Some(&1))
            .map(|name| (*name).to_owned())
    };
    let blocks: HashMap<(String, String), String> = gateway_undo::openapi::propose(document, &tool)
        .into_iter()
        .filter_map(|proposal| {
            let mut wrapped = serde_json::Map::new();
            wrapped.insert(
                "undo".to_owned(),
                serde_json::to_value(&proposal.block).ok()?,
            );
            match crate::yaml::to_string(&wrapped) {
                Ok(text) => Some(((proposal.method, proposal.path), text)),
                Err(e) => {
                    warn!(path = %proposal.path, error = %e, "No way back written");
                    None
                }
            }
        })
        .collect();
    for (path, method, capability) in made {
        if let Some(block) = blocks.get(&(method.to_ascii_lowercase(), (*path).to_owned())) {
            capability.yaml.push_str(
                "\n# How a call is taken back, read from the OpenAPI document and not proven.\n",
            );
            capability.yaml.push_str(block);
        }
    }
}
