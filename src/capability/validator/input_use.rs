// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether a request carries the inputs its capability declares.
//!
//! Everything here is a warning: the capability still loads and answers, but
//! something the caller gave, or the service sent, is lost on the way.

use std::collections::{HashMap, HashSet};

use serde_json::Value;

use super::Issue;
use super::checks::is_filled;
use crate::capability::{CapabilityDefinition, ProviderConfig, RestConfig};
use crate::validator::schema_helpers;

/// CAP-013: every declared input is sent, or chooses what is sent, unless
/// there is [`nothing_to_lose`].
/// CAP-006, for a REST body: each placeholder names an input.
/// CAP-014: an answer asked for as plain text is read as text.
pub(super) fn check_input_use(cap: &CapabilityDefinition, issues: &mut Vec<Issue>) {
    let inputs = schema_helpers::input_property_names(&cap.schema.input);
    for (name, provider) in &cap.providers.named {
        let mut used = HashSet::new();
        let config = if let Some(process) = cap.providers.process.get(name) {
            serde_json::to_value(process)
        } else {
            let config = &provider.config;
            if let Some(body) = &config.body {
                check_body(body, name, &inputs, &config.static_params, issues);
            }
            check_text_answer(config, name, issues);
            if sends_every_input(provider) {
                continue;
            }
            if let Some(graphql) = provider.protocol_config().as_graphql() {
                // All a GraphQL call sends of its inputs (`build_body`).
                used.extend(["query", "variables"].map(str::to_owned));
                serde_json::to_value((&graphql.query, &graphql.headers))
            } else {
                used.extend(config.param_map.keys().cloned());
                serde_json::to_value(config)
            }
        };
        collect_used(&config.unwrap_or_default(), &mut used);
        let mut unsent: Vec<_> = inputs
            .difference(&used)
            .filter(|input| !nothing_to_lose(&cap.schema.input["properties"][input.as_str()]))
            .collect();
        unsent.sort();
        for input in unsent {
            issues.push(
                Issue::warning(
                    "CAP-013",
                    format!(
                        "input '{input}' is never sent, so what a caller gives is ignored. Use \
                         {{{input}}} in providers.{name}, or remove it from schema.input.properties"
                    ),
                )
                .with_field("schema.input"),
            );
        }
    }
}

/// Whether leaving this input out of the request loses nothing the caller
/// chose: the schema marks it `deprecated` (kept so that old calls still
/// pass), or allows one value only.
fn nothing_to_lose(property: &Value) -> bool {
    property["deprecated"] == Value::Bool(true)
        || property["enum"].as_array().is_some_and(|v| v.len() == 1)
}

/// JSON-RPC sends all inputs, and so does a REST request with a body method and
/// no body template (`attach_request_body`).
fn sends_every_input(provider: &ProviderConfig) -> bool {
    let method = provider.config.method.to_ascii_uppercase();
    match provider.service.as_str() {
        "jsonrpc" => true,
        "graphql" => false,
        _ => provider.config.body.is_none() && matches!(method.as_str(), "POST" | "PUT" | "PATCH"),
    }
}

/// The inputs named by the values anywhere in a provider's config. Keys are
/// never filled. Five keys hold bare input names instead: `each`, `if`,
/// `param` and `requires` of a command or tool call, `parameter` of a path
/// selector.
fn collect_used(node: &Value, used: &mut HashSet<String>) {
    match node {
        Value::String(text) => used.extend(names_in(text)),
        Value::Array(items) => items.iter().for_each(|item| collect_used(item, used)),
        Value::Object(map) => {
            for (key, value) in map {
                match (key.as_str(), value) {
                    ("each" | "if" | "param" | "parameter", Value::String(name)) => {
                        used.insert(name.clone());
                    }
                    ("requires", Value::Array(names)) => {
                        used.extend(names.iter().filter_map(Value::as_str).map(str::to_owned));
                    }
                    _ => {}
                }
                collect_used(value, used);
            }
        }
        _ => {}
    }
}

fn check_body(
    node: &Value,
    provider: &str,
    inputs: &HashSet<String>,
    fixed: &HashMap<String, Value>,
    issues: &mut Vec<Issue>,
) {
    match node {
        Value::String(text) => {
            for name in names_in(text) {
                if is_name(&name) && !is_filled(&name, inputs, fixed) {
                    issues.push(Issue::warning(
                        "CAP-006",
                        format!(
                            "providers.{provider}.body: placeholder '{{{name}}}' has no matching \
                             entry in schema.input.properties, so it is never filled"
                        ),
                    ));
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                check_body(item, provider, inputs, fixed, issues);
            }
        }
        Value::Object(map) => {
            for (key, value) in map {
                if names_in(key).iter().any(|name| is_name(name)) {
                    issues.push(Issue::warning(
                        "CAP-006",
                        format!(
                            "providers.{provider}.body: key '{key}' is sent as written; only \
                             values are filled"
                        ),
                    ));
                }
                check_body(value, provider, inputs, fixed, issues);
            }
        }
        _ => {}
    }
}

fn check_text_answer(config: &RestConfig, provider: &str, issues: &mut Vec<Issue>) {
    let asks_for_text = config.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("accept") && value.to_ascii_lowercase().starts_with("text/plain")
    });
    if asks_for_text && config.response_format.is_empty() {
        issues.push(Issue::warning(
            "CAP-014",
            format!(
                "providers.{provider}: asks for text/plain, but the answer is read as JSON and \
                 fails. Set response_format: text"
            ),
        ));
    }
}

/// What stands between braces in `text`, found as the executor finds it.
fn names_in(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let _ = crate::secrets::fill_placeholders(text, |name| {
        names.push(name.to_owned());
        Ok(None)
    });
    names
}

/// Braces around anything but a name, as in a query or a code example, are
/// text. A name with a `|default` is a mistake to report: no default is read.
fn is_name(placeholder: &str) -> bool {
    let bare = placeholder.split('|').next().unwrap_or_default();
    !bare.is_empty()
        && bare
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}
