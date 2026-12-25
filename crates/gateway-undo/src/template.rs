// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Filling a rule's templates from what is known about a call.
//!
//! `"{before.title}"` alone keeps the value's own type; inside longer text it
//! is written as text. `{path|default}` gives a default (JSON, else text) for
//! a missing or null value, and `{path|omit}` leaves an object field out.
//! `{"$without": [a, b]}` is list a less list b, `{"$both": [a, b]}` what is
//! in each, and `{"$with": [a, b]}` list a and what only list b has.

use serde_json::{Map, Value};

use crate::value;

/// The named values a template may read.
#[derive(Default, Clone)]
pub struct Known {
    values: Map<String, Value>,
}

impl Known {
    /// Nothing known yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add `value` under `name`.
    #[must_use]
    pub fn with(mut self, name: &str, value: &Value) -> Self {
        self.values.insert(name.to_owned(), value.clone());
        self
    }

    fn read(&self, path: &str) -> Option<Value> {
        let (name, rest) = match path.find(['.', '[']) {
            Some(i) if path.as_bytes()[i] == b'.' => (&path[..i], &path[i + 1..]),
            Some(i) => (&path[..i], &path[i..]),
            None => (path, ""),
        };
        value::at(self.values.get(name)?, rest)
    }
}

/// A template named a value that is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing(pub String);

impl std::fmt::Display for Missing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "`{}` is not known", self.0)
    }
}

/// What filling one template gave.
enum Filled {
    Value(Value),
    Omit,
}

/// Fill `template` from `known`.
pub fn fill(template: &Value, known: &Known) -> Result<Value, Missing> {
    match fill_one(template, known)? {
        Filled::Value(value) => Ok(value),
        Filled::Omit => Ok(Value::Null),
    }
}

/// Fill a map of templates, leaving out the omitted fields.
pub fn fill_map(
    template: &Map<String, Value>,
    known: &Known,
) -> Result<Map<String, Value>, Missing> {
    let mut out = Map::new();
    for (key, item) in template {
        if let Filled::Value(value) = fill_one(item, known)? {
            out.insert(key.clone(), value);
        }
    }
    Ok(out)
}

fn fill_one(template: &Value, known: &Known) -> Result<Filled, Missing> {
    match template {
        Value::String(text) => fill_text(text, known),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if let Filled::Value(value) = fill_one(item, known)? {
                    out.push(value);
                }
            }
            Ok(Filled::Value(Value::Array(out)))
        }
        Value::Object(map) => {
            if let Some(value) = set_operation(map, known)? {
                return Ok(Filled::Value(value));
            }
            fill_map(map, known).map(|m| Filled::Value(Value::Object(m)))
        }
        other => Ok(Filled::Value(other.clone())),
    }
}

fn set_operation(map: &Map<String, Value>, known: &Known) -> Result<Option<Value>, Missing> {
    if map.len() != 1 {
        return Ok(None);
    }
    let (Some((name, operands)), true) = (map.iter().next(), true) else {
        return Ok(None);
    };
    if !matches!(name.as_str(), "$both" | "$without" | "$with") {
        return Ok(None);
    }
    let Some([a, b]) = operands.as_array().map(Vec::as_slice) else {
        return Err(Missing(format!("two lists for {name}")));
    };
    let list = |template: &Value| -> Result<Vec<Value>, Missing> {
        Ok(match fill(template, known)? {
            Value::Array(items) => items,
            Value::Null => Vec::new(),
            single => vec![single],
        })
    };
    let (a, b) = (list(a)?, list(b)?);
    let holds = |items: &[Value], item: &Value| items.iter().any(|i| value::same(i, item, false));
    let only_b: Vec<Value> = b.iter().filter(|i| !holds(&a, i)).cloned().collect();
    Ok(Some(Value::Array(match name.as_str() {
        "$with" => a.into_iter().chain(only_b).collect(),
        "$both" => a.into_iter().filter(|i| holds(&b, i)).collect(),
        _ => a.into_iter().filter(|i| !holds(&b, i)).collect(),
    })))
}

fn fill_text(text: &str, known: &Known) -> Result<Filled, Missing> {
    if let Some(whole) = whole_placeholder(text) {
        return placeholder(whole, known);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 1..];
        let Some(end) = tail.find('}') else {
            out.push('{');
            rest = tail;
            continue;
        };
        if !is_path(&tail[..end]) {
            out.push('{');
            rest = tail;
            continue;
        }
        match placeholder(&tail[..end], known)? {
            Filled::Value(Value::String(s)) => out.push_str(&s),
            Filled::Value(Value::Null) | Filled::Omit => {}
            Filled::Value(other) => out.push_str(&other.to_string()),
        }
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok(Filled::Value(Value::String(out)))
}

fn whole_placeholder(text: &str) -> Option<&str> {
    let inner = text.strip_prefix('{')?.strip_suffix('}')?;
    (!inner.contains(['{', '}']) && is_path(inner)).then_some(inner)
}

/// `args.x`, `before.labels[].id`, `item.id|0`: starts with a known root.
fn is_path(text: &str) -> bool {
    let path = text.split('|').next().unwrap_or("");
    let root = path.split(['.', '[']).next().unwrap_or("");
    ROOTS.contains(&root)
}

/// The values a rule's template may name.
pub const ROOTS: &[&str] = &["args", "before", "after", "now", "item", "result", "found"];

fn placeholder(text: &str, known: &Known) -> Result<Filled, Missing> {
    let (path, default) = match text.split_once('|') {
        Some((path, default)) => (path.trim(), Some(default.trim())),
        None => (text.trim(), None),
    };
    match (known.read(path), default) {
        (Some(value), None) => Ok(Filled::Value(value)),
        (Some(value), Some(_)) if !value.is_null() => Ok(Filled::Value(value)),
        (_, Some("omit")) => Ok(Filled::Omit),
        (_, Some(default)) => Ok(Filled::Value(
            serde_json::from_str(default).unwrap_or_else(|_| Value::String(default.to_owned())),
        )),
        (None, None) => Err(Missing(path.to_owned())),
    }
}

/// Every `root.path` a template names, defaults dropped.
pub fn names(template: &Value) -> Vec<String> {
    let mut out = Vec::new();
    collect(template, &mut out);
    out
}

fn collect(template: &Value, out: &mut Vec<String>) {
    match template {
        Value::String(text) => {
            let mut rest = text.as_str();
            while let Some(start) = rest.find('{') {
                rest = &rest[start + 1..];
                if let Some(end) = rest.find('}')
                    && is_path(&rest[..end])
                {
                    let path = rest[..end].split('|').next().unwrap_or("").trim();
                    out.push(path.to_owned());
                    rest = &rest[end + 1..];
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
        Value::Object(map) => map.values().for_each(|item| collect(item, out)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn known() -> Known {
        Known::new()
            .with(
                "args",
                &json!({"id": 7, "add": ["x", "y"], "raw": "{args.id}"}),
            )
            .with(
                "before",
                &json!({"labels": [{"id": "x"}, {"id": "z"}], "none": null}),
            )
    }

    #[test]
    fn a_whole_placeholder_keeps_its_type_and_text_is_written() {
        assert_eq!(fill(&json!("{args.id}"), &known()), Ok(json!(7)));
        assert_eq!(fill(&json!("n-{args.id}"), &known()), Ok(json!("n-7")));
        assert_eq!(
            fill(&json!("{before.labels[].id}"), &known()),
            Ok(json!(["x", "z"]))
        );
        // Filled values are data: never filled again.
        assert_eq!(fill(&json!("{args.raw}"), &known()), Ok(json!("{args.id}")));
        // Braces that name no root are text.
        assert_eq!(fill(&json!("{a: 1}"), &known()), Ok(json!("{a: 1}")));
    }

    #[test]
    fn a_missing_value_is_an_error_unless_it_has_a_default() {
        assert_eq!(
            fill(&json!("{args.nope}"), &known()),
            Err(Missing("args.nope".into()))
        );
        assert_eq!(fill(&json!("{before.none|0}"), &known()), Ok(json!(0)));
        assert_eq!(
            fill(&json!({"a": "{args.nope|omit}", "b": 1}), &known()),
            Ok(json!({"b": 1}))
        );
    }

    #[test]
    fn label_sets_subtract_and_intersect() {
        let out = fill(
            &json!({"remove": {"$without": ["{args.add}", "{before.labels[].id}"]},
                    "keep": {"$both": ["{args.add}", "{before.labels[].id}"]},
                    "all": {"$with": ["{args.add}", ["y", "z"]]}}),
            &known(),
        );
        assert_eq!(
            out,
            Ok(json!({"remove": ["y"], "keep": ["x"], "all": ["x", "y", "z"]}))
        );
    }

    #[test]
    fn names_lists_what_a_template_reads() {
        assert_eq!(
            names(&json!({"a": "{args.id|0}", "b": ["x{item.n}"]})),
            ["args.id", "item.n"]
        );
    }
}
