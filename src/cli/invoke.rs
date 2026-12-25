// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Direct tool invocation for the `mcp-gateway tool invoke` command.
//!
//! Loads capabilities from the configured directory, resolves the requested
//! tool, and executes it via [`CapabilityExecutor`].  JSON arguments may be
//! supplied on the command line or piped through stdin.
//!
//! # Design
//!
//! This module deliberately reuses [`CapabilityLoader`] and
//! [`CapabilityExecutor`] from the gateway core — no duplication of dispatch
//! logic.  The only CLI-specific code is argument parsing (JSON merge) and
//! exit-code mapping.

use std::io::{self, IsTerminal, Read};
use std::sync::Arc;

use serde_json::Value;

use crate::capability::{
    CapabilityDefinition, CapabilityExecutionContext, CapabilityExecutor, CapabilityLoader,
};
use crate::registry::RegistryEntry;
use crate::{Error, Result};

// ── public entry-point types ──────────────────────────────────────────────────

/// Resolved tool catalogue: capability definitions indexed for fast lookup.
pub struct ToolCatalogue {
    capabilities: Vec<CapabilityDefinition>,
}

impl ToolCatalogue {
    /// Load the capabilities of `capability_dirs`, in order, as the gateway
    /// does: a directory that cannot be read is warned about and skipped,
    /// and a later definition of a name replaces an earlier one (MIK-8044).
    /// Non-YAML files are skipped. A caller that needs a missing directory to
    /// be an error checks it first.
    ///
    /// # Errors
    ///
    /// None today; the `Result` stays for the loader's own signature.
    pub async fn load(capability_dirs: &[&str]) -> Result<Self> {
        let loaded = CapabilityLoader::load_directories(capability_dirs).await?;
        let mut at: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
        let mut capabilities: Vec<CapabilityDefinition> = Vec::new();
        for cap in loaded {
            if let Some(&i) = at.get(&cap.name) {
                capabilities[i] = cap;
            } else {
                at.insert(cap.name.clone(), capabilities.len());
                capabilities.push(cap);
            }
        }
        Ok(Self { capabilities })
    }

    /// Return all capability definitions.
    #[must_use]
    pub fn all(&self) -> &[CapabilityDefinition] {
        &self.capabilities
    }

    /// Find a capability by exact name.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&CapabilityDefinition> {
        self.capabilities.iter().find(|c| c.name == name)
    }

    /// List `(name, description, requires_key)` triples for display.
    #[must_use]
    pub fn list_entries(&self) -> Vec<(String, String, bool)> {
        self.capabilities
            .iter()
            .map(|c| (c.name.clone(), c.description.clone(), c.auth.required))
            .collect()
    }

    /// Count of loaded capabilities.
    #[must_use]
    pub fn len(&self) -> usize {
        self.capabilities.len()
    }

    /// Whether the catalogue is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }
}

// ── argument resolution ───────────────────────────────────────────────────────

/// Resolve tool arguments from the CLI and/or stdin.
///
/// Priority (later wins):
/// 1. JSON piped on stdin (when stdin is not a TTY)
/// 2. `--args` / positional JSON string on the command line
/// 3. Individual `key=value` pairs from `kv_args`
///
/// A `key=value` value is text, so `kv_schema` (the tool's input schema) types
/// it as a gateway call would: `count=007` against an integer is `7`, and
/// `zip=007` against a string stays `"007"`. The JSON layers are the caller's
/// own typing and are never touched. `None` keeps the guess `key=value`
/// always made: JSON scalars parse, anything else is a string (MIK-7943).
///
/// # Errors
///
/// Returns a parse error if any JSON source is malformed.
pub fn resolve_args(
    args_json: Option<&str>,
    kv_args: &[String],
    read_stdin: bool,
    kv_schema: Option<&Value>,
) -> Result<Value> {
    let mut merged = Value::Object(serde_json::Map::new());

    // Layer 1: stdin JSON
    if read_stdin && !io::stdin().is_terminal() {
        let mut buf = String::new();
        io::stdin()
            .lock()
            .read_to_string(&mut buf)
            .map_err(|e| Error::Config(format!("Failed to read stdin: {e}")))?;
        let buf = buf.trim();
        if !buf.is_empty() {
            let stdin_val: Value = serde_json::from_str(buf)
                .map_err(|e| Error::Config(format!("Invalid JSON from stdin: {e}")))?;
            merge_json(&mut merged, stdin_val);
        }
    }

    // Layer 2: --args JSON blob
    if let Some(json_str) = args_json {
        let val: Value = serde_json::from_str(json_str)
            .map_err(|e| Error::Config(format!("Invalid JSON args: {e}")))?;
        merge_json(&mut merged, val);
    }

    // Layer 3: key=value pairs
    for kv in kv_args {
        let (k, v) = parse_kv(kv, kv_schema)?;
        if let Value::Object(ref mut map) = merged {
            map.insert(k, v);
        }
    }

    Ok(merged)
}

/// Execute a tool by name with the given arguments.
///
/// # Errors
///
/// - `Error::Config` if the tool name is not found in the catalogue.
/// - Propagates execution errors from the capability executor.
pub async fn execute_tool(
    catalogue: &ToolCatalogue,
    tool_name: &str,
    args: Value,
) -> Result<Value> {
    execute_tool_with_context(
        catalogue,
        tool_name,
        args,
        CapabilityExecutionContext::default(),
    )
    .await
}

/// Execute a tool by name with request-scoped execution metadata.
///
/// # Errors
///
/// - `Error::Config` if the tool name is not found in the catalogue.
/// - Propagates execution errors from the capability executor.
pub async fn execute_tool_with_context(
    catalogue: &ToolCatalogue,
    tool_name: &str,
    args: Value,
    context: CapabilityExecutionContext,
) -> Result<Value> {
    let cap = catalogue
        .find(tool_name)
        .ok_or_else(|| Error::Config(format!("Tool not found: '{tool_name}'")))?;

    // The schema check a gateway call gets, before anything is sent
    // (MIK-7943). The arguments go on as given: a coerced copy could turn a
    // numeric path selector into a string, which the gateway refuses and
    // `build_url` refuses here.
    let verdict = crate::capability::validate_arguments(&args, &cap.schema.input);
    if !verdict.is_valid() {
        return Err(Error::Config(verdict.format_error(&cap.schema.input)));
    }
    let executor = Arc::new(CapabilityExecutor::new());
    // The person at this command line runs their own capability (ADR-036).
    let permit = crate::gateway::permits::for_local_operator(&cap.name)?;
    executor
        .execute_permitted(&permit, cap, args, context)
        .await
}

/// Build registry entries from the catalogue (for completion / listing).
#[must_use]
pub fn catalogue_to_registry_entries(catalogue: &ToolCatalogue) -> Vec<RegistryEntry> {
    catalogue
        .all()
        .iter()
        .map(|c| RegistryEntry {
            name: c.name.clone(),
            description: c.description.clone(),
            path: String::new(),
            tags: c.metadata.tags.clone(),
            requires_key: c.auth.required,
        })
        .collect()
}

// ── JSON helpers ──────────────────────────────────────────────────────────────

/// Merge `src` into `dst` (shallow — top-level keys of objects are merged).
fn merge_json(dst: &mut Value, src: Value) {
    match (dst, src) {
        (Value::Object(d), Value::Object(s)) => {
            for (k, v) in s {
                d.insert(k, v);
            }
        }
        (dst, src) => *dst = src,
    }
}

/// Parse a `key=value` string into a JSON key+value pair.
///
/// Values that look like JSON scalars (numbers, booleans, `null`, quoted
/// strings, arrays, objects) are parsed as JSON.  Everything else is treated
/// as a plain string.
fn parse_kv(kv: &str, kv_schema: Option<&Value>) -> Result<(String, Value)> {
    let eq = kv
        .find('=')
        .ok_or_else(|| Error::Config(format!("Expected key=value, got: {kv}")))?;
    let key = kv[..eq].to_string();
    let raw = &kv[eq + 1..];
    let value = typed_kv(&key, raw, kv_schema);
    Ok((key, value))
}

/// The value of `key=raw`, typed by the property `kv_schema` declares for
/// `key`, through the same coercion a gateway call gets. A key the schema does
/// not declare, `null`, and text the declared type cannot take (an object or
/// array written as JSON, a value outside an `enum`) keep the scalar guess,
/// and the schema check reports what is still wrong.
fn typed_kv(key: &str, raw: &str, kv_schema: Option<&Value>) -> Value {
    let guessed = try_parse_scalar(raw);
    let Some(property) = kv_schema
        .and_then(|schema| schema.get("properties"))
        .and_then(|properties| properties.get(key))
    else {
        return guessed;
    };
    if guessed.is_null() {
        return guessed;
    }
    let mut properties = serde_json::Map::new();
    properties.insert(key.to_string(), property.clone());
    let probe = serde_json::json!({ "type": "object", "properties": properties });
    let mut text = serde_json::Map::new();
    text.insert(key.to_string(), Value::String(raw.to_string()));
    let verdict = crate::capability::validate_arguments(&Value::Object(text), &probe);
    match verdict.coerced.get(key) {
        Some(typed) if verdict.is_valid() => typed.clone(),
        _ => guessed,
    }
}

/// Attempt to parse `raw` as a JSON scalar; fall back to plain string.
fn try_parse_scalar(raw: &str) -> Value {
    // Numeric, boolean, null, array or object — delegate to serde_json
    if raw.starts_with('{')
        || raw.starts_with('[')
        || raw == "true"
        || raw == "false"
        || raw == "null"
    {
        return serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()));
    }
    // Pure number?
    if let Ok(v) = serde_json::from_str::<Value>(raw)
        && v.is_number()
    {
        return v;
    }
    Value::String(raw.to_string())
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(tp1)]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // ── parse_kv ─────────────────────────────────────────────────────────────

    #[test]
    fn parse_kv_plain_string_value() {
        // GIVEN: a key=value pair with a plain string
        let (k, v) = parse_kv("query=rust async", None).unwrap();
        // THEN: key is extracted and value is a string
        assert_eq!(k, "query");
        assert_eq!(v, json!("rust async"));
    }

    #[test]
    fn parse_kv_integer_value() {
        let (k, v) = parse_kv("limit=10", None).unwrap();
        assert_eq!(k, "limit");
        assert_eq!(v, json!(10));
    }

    #[test]
    fn parse_kv_boolean_true() {
        let (k, v) = parse_kv("verbose=true", None).unwrap();
        assert_eq!(v, json!(true));
        drop(k);
    }

    #[test]
    fn parse_kv_boolean_false() {
        let (k, v) = parse_kv("debug=false", None).unwrap();
        assert_eq!(v, json!(false));
        drop(k);
    }

    #[test]
    fn parse_kv_null_value() {
        let (k, v) = parse_kv("token=null", None).unwrap();
        assert_eq!(v, json!(null));
        drop(k);
    }

    #[test]
    fn parse_kv_missing_equals_is_error() {
        // GIVEN: a string with no '='
        let result = parse_kv("badarg", None);
        // THEN: returns an error
        assert!(result.is_err());
    }

    #[test]
    fn parse_kv_value_with_equals_in_value() {
        // GIVEN: a value that contains '='
        let (k, v) = parse_kv("url=https://example.com?a=1", None).unwrap();
        assert_eq!(k, "url");
        assert_eq!(v, json!("https://example.com?a=1"));
    }

    // ── merge_json ────────────────────────────────────────────────────────────

    #[test]
    fn merge_json_merges_object_keys() {
        let mut dst = json!({"a": 1});
        merge_json(&mut dst, json!({"b": 2}));
        assert_eq!(dst, json!({"a": 1, "b": 2}));
    }

    #[test]
    fn merge_json_later_key_wins() {
        let mut dst = json!({"a": 1});
        merge_json(&mut dst, json!({"a": 99}));
        assert_eq!(dst["a"], json!(99));
    }

    #[test]
    fn merge_json_non_object_src_replaces_dst() {
        let mut dst = json!({"a": 1});
        merge_json(&mut dst, json!([1, 2, 3]));
        assert_eq!(dst, json!([1, 2, 3]));
    }

    // ── resolve_args ─────────────────────────────────────────────────────────

    #[test]
    fn resolve_args_json_blob_parsed() {
        let result = resolve_args(Some(r#"{"q": "test"}"#), &[], false, None).unwrap();
        assert_eq!(result["q"], json!("test"));
    }

    #[test]
    fn resolve_args_kv_overrides_json_blob() {
        // GIVEN: --args JSON and a kv override
        let result = resolve_args(
            Some(r#"{"limit": 5}"#),
            &["limit=20".to_string()],
            false,
            None,
        )
        .unwrap();
        assert_eq!(result["limit"], json!(20));
    }

    #[test]
    fn resolve_args_invalid_json_returns_error() {
        let result = resolve_args(Some("not-json"), &[], false, None);
        assert!(result.is_err());
    }

    #[test]
    fn resolve_args_empty_produces_empty_object() {
        let result = resolve_args(None, &[], false, None).unwrap();
        assert!(result.as_object().is_some_and(serde_json::Map::is_empty));
    }

    // ── try_parse_scalar ─────────────────────────────────────────────────────

    #[test]
    fn try_parse_scalar_json_array() {
        let v = try_parse_scalar("[1,2,3]");
        assert_eq!(v, json!([1, 2, 3]));
    }

    #[test]
    fn try_parse_scalar_json_object() {
        let v = try_parse_scalar(r#"{"x":1}"#);
        assert_eq!(v, json!({"x": 1}));
    }

    #[test]
    fn try_parse_scalar_plain_string_stays_string() {
        let v = try_parse_scalar("hello world");
        assert_eq!(v, json!("hello world"));
    }

    // ── ToolCatalogue ─────────────────────────────────────────────────────────

    #[test]
    fn catalogue_find_returns_none_for_unknown_name() {
        let cat = ToolCatalogue {
            capabilities: vec![],
        };
        assert!(cat.find("nonexistent").is_none());
    }

    #[test]
    fn catalogue_is_empty_on_empty_vec() {
        let cat = ToolCatalogue {
            capabilities: vec![],
        };
        assert!(cat.is_empty());
        assert_eq!(cat.len(), 0);
    }

    /// MIK-7943 finding 3: a direct CLI call is held to the capability's
    /// schema, as a gateway call is, before anything is sent.
    #[tokio::test]
    async fn a_cli_call_that_breaks_the_schema_is_refused_before_it_is_sent() {
        let cap = crate::capability::parse_capability(
            "
name: schema_probe
description: probe
schema:
  input:
    type: object
    properties:
      id:
        type: string
    required: [id]
providers:
  primary:
    service: rest
    config:
      base_url: https://schema-probe.invalid
      path: /items/{id}
      method: GET
",
        )
        .expect("parses");
        let cat = ToolCatalogue {
            capabilities: vec![cap],
        };
        let error = execute_tool_with_context(
            &cat,
            "schema_probe",
            json!({}),
            CapabilityExecutionContext::default(),
        )
        .await
        .expect_err("a missing required parameter")
        .to_string();
        assert!(error.contains("required parameter is missing"), "{error}");
    }

    /// A numeric path selector is refused, as a gateway call refuses it: the
    /// schema check's coercion to a string does not reach the request.
    #[tokio::test]
    async fn a_cli_call_with_a_numeric_path_selector_is_refused() {
        let cap = crate::capability::parse_capability(
            "
name: selector_probe
description: probe
schema:
  input:
    type: object
    properties:
      kind:
        type: string
        enum: [\"1\"]
providers:
  primary:
    service: rest
    config:
      base_url: https://selector-probe.invalid
      path_selector:
        parameter: kind
        default: \"1\"
        paths:
          \"1\": /one
      method: GET
",
        )
        .expect("parses");
        let cat = ToolCatalogue {
            capabilities: vec![cap],
        };
        let error = execute_tool_with_context(
            &cat,
            "selector_probe",
            json!({ "kind": 1 }),
            CapabilityExecutionContext::default(),
        )
        .await
        .expect_err("a numeric selector")
        .to_string();
        assert!(error.contains("must be a string"), "{error}");
    }

    fn kv_schema() -> Value {
        json!({
            "type": "object",
            "properties": {
                "count": { "type": "integer" },
                "flag": { "type": "boolean" },
                "zip": { "type": "string" }
            }
        })
    }

    /// The CLI's argument path for one tool's schema.
    fn resolve_for(schema: &Value, args_json: Option<&str>, kv: &[&str]) -> Value {
        let kv: Vec<String> = kv.iter().map(|s| (*s).to_string()).collect();
        resolve_args(args_json, &kv, false, Some(schema)).unwrap()
    }

    /// MIK-7943: `key=value` text is typed by the schema, as a gateway call
    /// coerces it, and only as the schema says: a string stays as written.
    #[test]
    fn key_value_text_is_typed_by_the_tool_schema() {
        let schema = kv_schema();
        let resolved = resolve_for(&schema, None, &["count=007", "flag=TRUE", "zip=007"]);
        assert_eq!(
            resolved,
            json!({ "count": 7, "flag": true, "zip": "007" }),
            "count=007 is 7, flag=TRUE is true, zip=007 stays \"007\""
        );
    }

    /// Text the declared type cannot take keeps the old scalar guess: `7.5` is
    /// no integer, so it goes out as the number 7.5 (and the schema check then
    /// refuses it), not as the string the failed check left behind.
    #[test]
    fn key_value_text_the_schema_refuses_keeps_the_scalar_guess() {
        let schema = kv_schema();
        let resolved = resolve_for(&schema, None, &["count=7.5"]);
        assert_eq!(resolved, json!({ "count": 7.5 }));
    }

    /// Typed JSON is the caller's own typing: `"007"` for an integer goes out
    /// as written, and the schema check still lets it through, as it does today.
    #[test]
    fn typed_json_arguments_go_out_as_written() {
        let schema = kv_schema();
        let resolved = resolve_for(&schema, Some(r#"{"count":"007"}"#), &[]);
        assert_eq!(resolved, json!({ "count": "007" }));
        let verdict = crate::capability::validate_arguments(&resolved, &schema);
        assert!(verdict.is_valid(), "{:?}", verdict.violations);
    }
}
