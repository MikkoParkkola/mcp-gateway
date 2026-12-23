// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Capture-type inputs: a request that hands an outside service an address to
//! fetch says so per property, and the tool description is built from that.

use serde_json::Value;

use super::CapabilityDefinition;

/// Schema key on an input property naming what the request has the service
/// do with the address it holds.
pub(crate) const MARKER_KEY: &str = "service_loads_address";

/// The three answers a marked property can give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceLoads {
    /// This request does not have the service fetch the address. Delivery to
    /// a registered address is the callback check's question, not this one.
    NotAsked,
    /// The service fetches the address (a media file, say).
    Load,
    /// The service fetches the page and may run it, as a capture does.
    LoadAndRun,
}

/// Reads one property's marker: `Ok(None)` when it has none, `Err` for
/// anything but the three exact words. Nothing else parses the key.
pub(crate) fn service_loads(property: &Value) -> Result<Option<ServiceLoads>, String> {
    let Some(raw) = property.get(MARKER_KEY) else {
        return Ok(None);
    };
    match raw.as_str() {
        Some("not_asked") => Ok(Some(ServiceLoads::NotAsked)),
        Some("load") => Ok(Some(ServiceLoads::Load)),
        Some("load_and_run") => Ok(Some(ServiceLoads::LoadAndRun)),
        _ => Err(format!(
            "{MARKER_KEY} must be not_asked, load or load_and_run, found {raw}"
        )),
    }
}

/// The input's top-level properties, in name order.
fn properties(input: &Value) -> Vec<(&String, &Value)> {
    let mut out: Vec<_> = input
        .get("properties")
        .and_then(Value::as_object)
        .map(|map| map.iter().collect())
        .unwrap_or_default();
    out.sort_by(|a, b| a.0.cmp(b.0));
    out
}

/// Whether a schema's `type` is, or includes, `name`.
fn has_type(schema: &Value, name: &str) -> bool {
    match schema.get("type") {
        Some(Value::String(t)) => t == name,
        Some(Value::Array(ts)) => ts.iter().any(|t| t == name),
        _ => false,
    }
}

// The walk's address-shape prompt (`name_tokens` down to
// `unanswered_address_properties`) is run only by the walk's rows, so it
// builds only for tests.

/// The name split at `_`, `-` and each lower-to-upper case change.
#[cfg(test)]
fn name_tokens(name: &str) -> Vec<String> {
    let mut tokens = vec![String::new()];
    let mut prev_lower = false;
    for c in name.chars() {
        if c == '_' || c == '-' {
            tokens.push(String::new());
            prev_lower = false;
            continue;
        }
        if c.is_uppercase() && prev_lower {
            tokens.push(String::new());
        }
        prev_lower = c.is_lowercase();
        if let Some(last) = tokens.last_mut() {
            last.push(c);
        }
    }
    tokens
}

/// The walk's prompt, never proof: a string (or string array) property whose
/// name, format or examples look like an address. A differently named input
/// or an address inside free text is not found.
#[cfg(test)]
fn looks_like_address(name: &str, schema: &Value) -> bool {
    const ADDRESS_TOKENS: [&str; 7] = ["url", "uri", "urls", "uris", "link", "links", "href"];
    let stringy = has_type(schema, "string")
        || (has_type(schema, "array")
            && schema.get("items").is_some_and(|i| has_type(i, "string")));
    if !stringy {
        return false;
    }
    let named = name_tokens(name)
        .iter()
        .any(|t| ADDRESS_TOKENS.contains(&t.to_ascii_lowercase().as_str()));
    let shown = ["description", "examples"].iter().any(|key| {
        schema.get(*key).is_some_and(|v| {
            let text = v.to_string();
            text.contains("http://") || text.contains("https://")
        })
    });
    named || shown || schema.get("format").is_some_and(|f| f == "uri")
}

/// Names of the input properties the walk's prompt lists, in name order.
#[cfg(test)]
pub(crate) fn address_properties(input: &Value) -> Vec<String> {
    properties(input)
        .into_iter()
        .filter(|(name, schema)| looks_like_address(name, schema))
        .map(|(name, _)| name.clone())
        .collect()
}

/// Properties of `def` that owe a valid marker and lack one: every listed
/// address-shaped property, and any property carrying the key at all.
#[cfg(test)]
pub(crate) fn unanswered_address_properties(def: &CapabilityDefinition) -> Vec<String> {
    properties(&def.schema.input)
        .into_iter()
        .filter(|(name, schema)| {
            let owes = schema.get(MARKER_KEY).is_some() || looks_like_address(name, schema);
            owes && !matches!(service_loads(schema), Ok(Some(_)))
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// The inventory for whoever owns an egress policy: every property the
/// request has the service fetch, from the markers alone, in name order. An
/// invalid marker counts as `LoadAndRun`, the stronger answer.
pub(crate) fn loaded_addresses(def: &CapabilityDefinition) -> Vec<(String, ServiceLoads)> {
    properties(&def.schema.input)
        .into_iter()
        .filter_map(|(name, schema)| match service_loads(schema) {
            Ok(None | Some(ServiceLoads::NotAsked)) => None,
            Ok(Some(loads)) => Some((name.clone(), loads)),
            Err(_) => Some((name.clone(), ServiceLoads::LoadAndRun)),
        })
        .collect()
}

/// The sentence for one fetched property.
fn sentence(def: &CapabilityDefinition, property: &str, loads: ServiceLoads) -> String {
    let schema = &def.schema.input["properties"][property];
    let which = if has_type(schema, "array") {
        "each"
    } else {
        "the"
    };
    let runs = if loads == ServiceLoads::LoadAndRun {
        ", and the service may run what it loads"
    } else {
        ""
    };
    format!(
        "This request asks the service to load {which} address in `{property}` from its own network{runs}."
    )
}

/// `def.description` with one sentence per fetched property, each on its own
/// line straight after the first sentence: search L0 shows only the first
/// line, and L1 clips the first paragraph, so the purpose stays the one-line
/// answer and the sentences sit early enough to survive the clip.
pub(super) fn described(def: &CapabilityDefinition) -> String {
    let text = def.description.as_str();
    let loads = loaded_addresses(def);
    if loads.is_empty() {
        return text.to_owned();
    }
    let paragraph = text.find("\n\n").unwrap_or(text.len());
    // The first sentence ends at a `.` followed by whitespace or the end of
    // the first paragraph; a line break inside it does not end it.
    let cut = text[..paragraph]
        .char_indices()
        .find(|&(i, c)| {
            c == '.'
                && text[i + 1..paragraph]
                    .chars()
                    .next()
                    .is_none_or(char::is_whitespace)
        })
        .map_or(paragraph, |(i, _)| i + 1);
    let mut out = text[..cut].to_owned();
    for (property, how) in loads {
        out.push('\n');
        out.push_str(&sentence(def, &property, how));
    }
    let rest = &text[cut..];
    if rest.is_empty() || rest.starts_with('\n') {
        out.push_str(rest);
    } else {
        // The rest of the first line moves to a line of its own.
        out.push('\n');
        out.push_str(rest.trim_start_matches([' ', '\t']));
    }
    out
}
