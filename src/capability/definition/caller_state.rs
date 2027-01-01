// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Caller-addressed external-state detection.

use serde_json::{Map, Value};

use super::{CapabilityDefinition, ProviderConfig};
use crate::config::InputSchemaEnforcement;
use crate::trust::closed_keys;

/// `true` when this capability hands a caller-chosen destination to a third
/// party that will later call it.
///
/// Such a call creates persistent state outside this gateway, addressed by the
/// caller and authorised by the operator's credential — an out-of-band channel
/// that needs no readable response. `linear_create_webhook` is the shape:
/// a URL parameter, posted to Linear, which then delivers events to it.
///
/// Derived from the definition rather than a hand-kept list, so a capability
/// added later inherits the rule instead of needing to be remembered. The
/// ticket that filed this recorded a hand count of six URL-taking capabilities;
/// the count was wrong, which is the argument for deriving it.
#[must_use]
pub fn creates_caller_addressed_external_state(def: &CapabilityDefinition) -> bool {
    // Not an HTTP method test: a capability backed by a CLI has no method, and
    // `gws_gmail_watch` — which registers a Pub/Sub topic — is exactly that. A
    // read-only capability cannot register anything, so that flag is the
    // transport-independent question, with the method as a fallback where the
    // flag was left at its default.
    // An explicit `read_only: true` settles it. The previous form OR'd the
    // provider method in, so a capability that declared itself read-only but
    // reached its API with POST — which plenty do — was treated as mutating,
    // and an unauthenticated laptop client lost a tool it should have.
    if def.metadata.read_only {
        return false;
    }
    // An explicit declaration wins over EVERY inference below, which is why it
    // is read here rather than further down. Name inference is a fallback, not
    // the contract: `gws_gmail_watch` registers a Pub/Sub topic, whose
    // destination is not a URL and whose name is not "webhook", and inference
    // alone missed it. Read after the inference short-circuits — as it was
    // until MIK-7262 — the declaration lost to the very heuristics it exists to
    // overrule: a GET-reached or `properties`-less definition returned `false`
    // before anyone looked at what its author said.
    // It stays BELOW `read_only` deliberately: that flag is also an author
    // declaration, and the older one. Two explicit declarations in conflict
    // resolve to read-only rather than silently reversing the ruling above.
    if let Some(declared) = def.metadata.registers_external_callback {
        return declared;
    }
    let mutating = def
        .providers
        .named
        .values()
        .chain(def.providers.fallback.iter())
        .any(sends_data)
        // A CLI- or MCP-backed capability has no HTTP method; not being
        // read-only is what makes it mutating there.
        || def
            .providers
            .named
            .values()
            .any(|p| matches!(p.service.as_str(), "cli" | "mcp"));
    if !mutating {
        return false;
    }
    // Narrow deliberately. "Mutating, and takes a URL" is too broad: archiving a
    // page or attaching a link posts a URL as DATA, and blocking those behind
    // admin would take ordinary tools away from the single-user client for no
    // security gain. What matters is REGISTERING an address the third party
    // will later deliver to.
    let name = def.name.to_ascii_lowercase();
    let registers_a_callback = [
        "webhook",
        "subscribe",
        "subscription",
        "callback",
        "watch",
        "notify",
    ]
    .iter()
    .any(|k| name.contains(k));
    if !registers_a_callback {
        return false;
    }

    let mut providers = def.providers.named.values().chain(&def.providers.fallback);
    let input = &def.schema.input;
    (takes_unnamed_fields(input) && providers.any(sends_unnamed_inputs))
        || takes_a_destination(input)
}

/// GraphQL and JSON-RPC send with POST, whatever the file's `method` says.
fn sends_data(provider: &ProviderConfig) -> bool {
    has_own_protocol(provider)
        || matches!(
            provider.config.method.to_ascii_uppercase().as_str(),
            "POST" | "PUT" | "PATCH"
        )
}

fn has_own_protocol(provider: &ProviderConfig) -> bool {
    matches!(provider.service.as_str(), "graphql" | "jsonrpc")
}

/// Whether an input that the file does not declare is sent all the same. One
/// that only a placeholder names is not seen here; the loader warns about it
/// when it stands in a `body:`.
fn sends_unnamed_inputs(provider: &ProviderConfig) -> bool {
    has_own_protocol(provider) || (sends_data(provider) && provider.config.body.is_none())
}

/// Whether any input, also one inside another, is or can hold a destination.
/// APIs often keep it one level down, as in `config: {url: ...}`. Looks at each
/// schema inside this one and keeps its own list, so depth costs no stack.
fn takes_a_destination(input: &Value) -> bool {
    // With each: whether it says by itself which fields it takes. The caller
    // has asked that of the whole input.
    let mut left = vec![(input, false)];
    while let Some((schema, by_itself)) = left.pop() {
        if by_itself && takes_unnamed_fields(schema) {
            return true;
        }
        let Value::Object(map) = schema else {
            continue;
        };
        if takes_any_item(map) || map.get("format").and_then(Value::as_str) == Some("uri") {
            return true;
        }
        for (key, value) in map {
            match (key.as_str(), value) {
                ("properties", Value::Object(fields)) => {
                    if fields.keys().any(|name| names_one(name)) {
                        return true;
                    }
                    left.extend(fields.values().map(|field| (field, true)));
                }
                ("patternProperties" | "$defs" | "definitions", Value::Object(parts)) => {
                    left.extend(parts.values().map(|part| (part, true)));
                }
                // `items` is one schema for all, or a list with one for each.
                ("prefixItems" | "items", Value::Array(parts)) => {
                    left.extend(parts.iter().map(|part| (part, true)));
                }
                ("items" | "additionalItems", part) => left.push((part, true)),
                // These are rules about the whole object and were looked at
                // with it; only a choice with a type stands for itself.
                ("anyOf" | "oneOf", Value::Array(parts)) => {
                    let parts = parts.iter();
                    left.extend(parts.map(|part| (part, part.get("type").is_some())));
                }
                ("allOf", Value::Array(parts)) => {
                    left.extend(parts.iter().map(|part| (part, false)));
                }
                ("additionalProperties", part) => left.push((part, false)),
                // A target in a definition is looked at there.
                ("$ref", Value::String(target)) if !is_a_definition(target) => return true,
                // The check of a call takes any value in a field of a listed
                // object.
                ("enum", Value::Array(listed)) if listed.iter().any(has_a_field) => return true,
                ("const", listed) if has_a_field(listed) => return true,
                // Whatever else holds a schema could hold any field.
                (key, Value::Object(_) | Value::Array(_)) if !holds_no_schema(key) => return true,
                _ => {}
            }
        }
    }
    false
}

fn has_a_field(value: &Value) -> bool {
    value.as_object().is_some_and(|fields| !fields.is_empty())
}

/// Whether a `$ref` names one whole definition. An escaped name counts as
/// another place: unescaped it can lead into a part that nobody looks at.
fn is_a_definition(target: &str) -> bool {
    ["#/$defs/", "#/definitions/"]
        .iter()
        .filter_map(|place| target.strip_prefix(place))
        .any(|name| !name.contains(['/', '%']))
}

/// Whether `keyword` can have an object or a list as its value, and that says
/// nothing about fields.
fn holds_no_schema(keyword: &str) -> bool {
    const NONE: [&str; 11] = [
        "type",
        "required",
        "dependentRequired",
        "enum",
        "const",
        "default",
        "example",
        "examples",
        "xml",
        "discriminator",
        "externalDocs",
    ];
    NONE.contains(&keyword) || keyword.starts_with("x-")
}

/// Whether `schema` says that it is a `wanted`; `None` when it gives no type.
fn says_it_is(schema: &Map<String, Value>, wanted: &str) -> Option<bool> {
    Some(match schema.get("type")? {
        Value::Array(kinds) => kinds.iter().any(|kind| kind == wanted),
        kind => kind == wanted,
    })
}

/// Whether this is a list that does not say of what: it can hold an object with
/// any fields.
fn takes_any_item(schema: &Map<String, Value>) -> bool {
    // A list of schemas, one for each item, leaves the ones after them open.
    let leaves_open = match schema.get("items") {
        None => true,
        Some(items) => items.is_array() && !schema.contains_key("additionalItems"),
    };
    // One that only says what its first items are is a list as well.
    let first = schema.contains_key("prefixItems") || schema.contains_key("items");
    says_it_is(schema, "array").unwrap_or(first) && leaves_open
}

/// Whether the caller can put fields into this input that the schema does not
/// name, `url` among them. The check of a call's inputs is asked itself, so
/// that the two cannot differ.
fn takes_unnamed_fields(schema: &Value) -> bool {
    let Value::Object(map) = schema else {
        // Without a schema everything is taken, and `false` takes nothing.
        return *schema != Value::Bool(false);
    };
    if says_it_is(map, "object") == Some(false) {
        return false;
    }
    // These take some names or some values only, and the field tried below need
    // not be one of them.
    let others = map.get("additionalProperties");
    let forms = map.get("patternProperties").and_then(Value::as_object);
    if others.is_some_and(|others| *others != Value::Bool(false))
        || forms.is_some_and(|forms| !forms.is_empty())
    {
        return true;
    }
    let call = serde_json::json!({ "a field no schema names": "" });
    closed_keys::undeclared_keys(&call, schema, InputSchemaEnforcement::Closed).is_empty()
}

/// Whether an input of this name takes a destination.
fn names_one(name: &str) -> bool {
    // Not only URLs. A Pub/Sub topic, a queue name or an address is just as
    // much a caller-chosen destination that a third party will deliver to.
    const ANYWHERE: [&str; 8] = [
        "callback",
        "webhook",
        "destination",
        "endpoint",
        "address",
        "topic",
        "queue",
        "channel",
    ];
    let lower = name.to_ascii_lowercase();
    if ANYWHERE.iter().any(|word| lower.contains(word)) {
        return true;
    }
    // Other words contain these letters, `hourly` and `security` for example,
    // so only the start and the end of a word count.
    let mut spaced = String::with_capacity(name.len() + 4);
    let mut after_small = false;
    for letter in name.chars() {
        if after_small && letter.is_ascii_uppercase() {
            spaced.push(' ');
        }
        after_small = letter.is_ascii_lowercase() || letter.is_ascii_digit();
        spaced.push(letter.to_ascii_lowercase());
    }
    spaced
        .split(|letter: char| !letter.is_alphanumeric())
        .map(|word| word.strip_suffix('s').unwrap_or(word))
        .any(|word| {
            ["url", "uri"]
                .iter()
                .any(|short| word.starts_with(short) || word.ends_with(short))
        })
}
