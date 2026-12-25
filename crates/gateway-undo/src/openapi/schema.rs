// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What an `OpenAPI` document says one operation takes and answers.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

/// Fields that name a thing inside an item.
const NAMES: [&str; 6] = ["id", "login", "username", "name", "key", "slug"];
pub(super) struct Op {
    pub(super) tool: Option<String>,
    /// Path parameters, in the order of the path.
    pub(super) names: Vec<String>,
    /// Whether the last of them is text rather than a number.
    pub(super) by_name: bool,
    /// Body fields and their schemas.
    pub(super) body: BTreeMap<String, Value>,
    pub(super) required: Vec<String>,
    /// Query and header parameters.
    pub(super) query: Vec<String>,
    /// Query and header parameters that must be given.
    pub(super) must: Vec<String>,
    /// What a successful answer holds.
    pub(super) answer: Value,
}

pub(super) fn read_op(
    spec: &Value,
    path: &str,
    op: &Value,
    shared: &Value,
    tool: Option<String>,
) -> Op {
    let names: Vec<String> = path
        .split('/')
        .filter_map(|part| part.strip_prefix('{')?.strip_suffix('}').map(str::to_owned))
        .collect();
    let mut out = Op {
        tool,
        names,
        by_name: false,
        body: BTreeMap::new(),
        required: Vec::new(),
        query: Vec::new(),
        must: Vec::new(),
        answer: Value::Null,
    };
    let own = op
        .get("parameters")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let mut body = None;
    for param in shared.as_array().into_iter().flatten().chain(own) {
        let param = follow(spec, param);
        let name = param
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let must = param.get("required") == Some(&json!(true));
        match param.get("in").and_then(Value::as_str) {
            Some("body") => body = param.get("schema").cloned(),
            Some("formData") => {
                if must {
                    out.required.push(name.clone());
                }
                out.body.insert(name, param);
            }
            Some("path") if out.names.last() == Some(&name) => {
                let schema = param.get("schema").map(|s| follow(spec, s));
                out.by_name = kind(schema.as_ref().unwrap_or(&param)) == "string";
            }
            Some("query" | "header") if !name.is_empty() => {
                if must {
                    out.must.push(name.clone());
                }
                out.query.push(name);
            }
            _ => {}
        }
    }
    if let Some(request) = op.get("requestBody") {
        body = media(&follow(spec, request)).cloned();
    }
    if let Some(body) = body {
        let schema = shape(spec, &body, Look::Whole);
        for (name, field) in schema
            .get("properties")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            out.body.insert(name.clone(), field.clone());
        }
        out.required.extend(
            schema
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|r| r.as_str().map(str::to_owned)),
        );
    }
    if let Some(responses) = op.get("responses").and_then(Value::as_object)
        && let Some(good) = ["200", "201", "202", "2XX", "default"]
            .iter()
            .find_map(|s| responses.get(*s))
    {
        let good = follow(spec, good);
        if let Some(schema) = good.get("schema").or_else(|| media(&good)) {
            out.answer = shape(spec, schema, Look::Whole);
        }
    }
    out
}

pub(super) fn media(holder: &Value) -> Option<&Value> {
    let content = holder.get("content")?.as_object()?;
    content
        .get("application/json")
        .or_else(|| {
            content
                .iter()
                .find(|(k, _)| k.contains("json"))
                .map(|(_, v)| v)
        })
        .or_else(|| content.get("application/x-www-form-urlencoded"))?
        .get("schema")
}

/// `$ref` one step after another, within the document only.
pub(super) fn follow(spec: &Value, value: &Value) -> Value {
    let mut value = value;
    for _ in 0..8 {
        let Some(at) = value
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|r| r.strip_prefix('#'))
        else {
            break;
        };
        let Some(next) = spec.pointer(at) else { break };
        value = next;
    }
    value.clone()
}

/// Whether a field of this shape may be sent as null. An empty list is sent as
/// a list, so a list counts too.
pub(super) fn may_be_null(field: &Value) -> bool {
    let yes = Some(&Value::Bool(true));
    field.get("nullable") == yes
        || field.get("x-nullable") == yes
        || match field.get("type") {
            Some(Value::Array(types)) => types.iter().any(|t| t == "null" || t == "array"),
            Some(one) => one == "null" || one == "array",
            None => false,
        }
}

/// A schema with its own references followed and its parts put together. What
/// its fields refer to is left as written.
pub(super) fn flat(spec: &Value, schema: &Value, hops: usize) -> Map<String, Value> {
    let Value::Object(mut out) = follow(spec, schema) else {
        return Map::new();
    };
    if hops == 0 {
        return out;
    }
    for joined in ["allOf", "anyOf", "oneOf"] {
        let Some(Value::Array(parts)) = out.remove(joined) else {
            continue;
        };
        // Of alternatives only a nullable one is understood.
        let all = parts.len();
        let parts: Vec<Value> = parts
            .into_iter()
            .filter(|p| p.get("type") != Some(&json!("null")))
            .collect();
        if parts.len() < all {
            out.insert("nullable".to_owned(), Value::Bool(true));
        }
        if joined != "allOf" && parts.len() != 1 {
            continue;
        }
        for part in parts {
            for (key, value) in flat(spec, &part, hops - 1) {
                match (key.as_str(), out.get_mut(&key), value) {
                    ("properties", Some(Value::Object(mine)), Value::Object(theirs)) => {
                        mine.extend(theirs);
                    }
                    ("required", Some(Value::Array(mine)), Value::Array(theirs)) => {
                        mine.extend(theirs);
                    }
                    (_, None, value) => {
                        out.insert(key, value);
                    }
                    _ => {}
                }
            }
        }
    }
    out
}

/// How much of a schema is looked at.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Look {
    /// The item, or a page of items: every field.
    Whole,
    /// One entry of a listing: its fields' kinds.
    Entry,
    /// A field of the item: only what may name it.
    Field,
    /// The kind.
    Kind,
}

/// The parts of a schema that are read here, and no more: a document may
/// refer to itself, and an answer may hold the whole API.
pub(super) fn shape(spec: &Value, schema: &Value, look: Look) -> Value {
    let flat = flat(spec, schema, 6);
    let mut out = Map::new();
    for key in ["type", "enum", "required", "writeOnly"] {
        if let Some(value) = flat.get(key) {
            out.insert(key.to_owned(), value.clone());
        }
    }
    let fields = flat.get("properties").and_then(Value::as_object);
    if look == Look::Kind {
        if fields.is_some() {
            out.insert("type".into(), json!("object"));
        }
        return Value::Object(out);
    }
    let page = fields.is_some_and(|f| !f.contains_key("id"));
    if let Some(fields) = fields {
        let fields = fields
            .iter()
            .filter(|(name, _)| look != Look::Field || NAMES.contains(&name.as_str()))
            .map(|(name, field)| {
                let field = match look {
                    Look::Whole => shape(spec, field, if page { Look::Entry } else { Look::Field }),
                    _ => shape(spec, field, Look::Kind),
                };
                (name.clone(), field)
            })
            .collect();
        out.insert("properties".into(), Value::Object(fields));
    }
    if let Some(items) = flat.get("items") {
        let look = match look {
            Look::Whole | Look::Entry => Look::Entry,
            _ => Look::Field,
        };
        out.insert("items".into(), shape(spec, items, look));
    }
    Value::Object(out)
}

pub(super) fn property<'a>(schema: &'a Value, name: &str) -> Option<&'a Value> {
    schema.get("properties")?.get(name)
}

pub(super) fn kind(schema: &Value) -> &str {
    match schema.get("type") {
        Some(Value::String(t)) => t,
        Some(Value::Array(any)) => any
            .iter()
            .filter_map(Value::as_str)
            .find(|t| *t != "null")
            .unwrap_or(""),
        _ if schema.get("properties").is_some() => "object",
        _ if schema.get("enum").is_some() => "string",
        _ => "",
    }
}

pub(super) fn states(schema: &Value) -> Vec<String> {
    let state = property(schema, "state");
    let named = state.and_then(|s| s.get("enum")).and_then(Value::as_array);
    match named {
        Some(any) => any
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        // An open text field is tried; what it holds is read back.
        None if state.is_some_and(|s| kind(s) == "string") => vec!["closed".to_owned()],
        None => Vec::new(),
    }
}

/// Where the item shows the field a call sends, and in which form: a list of
/// ids is often shown as a list of things with ids.
pub(super) fn shown_as(field: &str, sent: &Value, item: &Value) -> Option<String> {
    let shown = property(item, field)?;
    if sent.get("writeOnly") == Some(&json!(true)) || shown.get("writeOnly") == Some(&json!(true)) {
        return None;
    }
    let (sent_kind, shown_kind) = (kind(sent), kind(shown));
    let part = |sent: &Value, shown: &Value| -> Option<&'static str> {
        let names: &[&'static str] = match kind(sent) {
            "integer" | "number" => &["id"],
            "string" => &NAMES,
            _ => return None,
        };
        names
            .iter()
            .find(|n| property(shown, n).is_some_and(|p| same_kind(kind(p), kind(sent))))
            .copied()
    };
    match (sent_kind, shown_kind) {
        ("array", "array") => {
            let (sent, shown) = (sent.get("items")?, shown.get("items")?);
            if kind(shown) == "object" && kind(sent) != "object" {
                return part(sent, shown).map(|p| format!("{field}[].{p}"));
            }
            same_kind(kind(sent), kind(shown)).then(|| field.to_owned())
        }
        (_, "object") if sent_kind != "object" => part(sent, shown).map(|p| format!("{field}.{p}")),
        _ => same_kind(sent_kind, shown_kind).then(|| field.to_owned()),
    }
}

pub(super) fn same_kind(a: &str, b: &str) -> bool {
    a == b
        || a.is_empty()
        || b.is_empty()
        || matches!((a, b), ("integer", "number") | ("number", "integer"))
}

/// What one of `many` may be called: branch of branches, entry of entries.
fn one_of(many: &str) -> Vec<String> {
    [("s", ""), ("es", ""), ("ies", "y")]
        .iter()
        .filter_map(|(end, one)| Some(format!("{}{one}", many.strip_suffix(end)?)))
        .chain([many.to_owned()])
        .collect()
}

/// The field of an answer that holds what a path parameter names.
pub(super) fn id_field(
    param: &str,
    by_name: bool,
    collection: &str,
    answer: &Value,
) -> Option<String> {
    let flat = |s: &str| {
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let fields = answer.get("properties")?.as_object()?;
    let wanted = flat(param);
    if let Some(field) = fields.keys().find(|f| flat(f) == wanted) {
        return Some(field.clone());
    }
    // `pet_id` of a pet is its `id`; `issue_number` its `number`.
    let last = param
        .rsplit(['_', '-'])
        .next()
        .unwrap_or(param)
        .to_ascii_lowercase();
    let nouns = one_of(&flat(collection.rsplit('/').next().unwrap_or("")));
    let tail = if wanted.ends_with("id") {
        "id"
    } else {
        last.as_str()
    };
    let mut tries = vec![tail];
    if param == "index" {
        tries = vec!["number", "iid", "index"];
    } else if nouns.contains(&wanted) {
        tries = if by_name {
            vec!["name", "slug", "key", "id"]
        } else {
            vec!["id"]
        };
    }
    tries
        .iter()
        .find(|t| fields.contains_key(**t))
        .map(|t| (*t).to_owned())
}

/// Where a listing's entries are, and what one looks like.
pub(super) fn entries(answer: &Value) -> Option<(String, Value)> {
    if kind(answer) == "array" {
        return Some((String::new(), answer.get("items")?.clone()));
    }
    let mut lists = answer
        .get("properties")?
        .as_object()?
        .iter()
        .filter(|(_, v)| kind(v) == "array" && v.get("items").is_some_and(|i| kind(i) == "object"));
    let (name, list) = lists.next()?;
    // Two lists: which holds the entries is a guess, so it is not made. An
    // item with a list inside looks the same as a page, so only an answer
    // that is little more than the list counts.
    let page = answer["properties"]
        .as_object()
        .is_some_and(|p| !p.contains_key("id"));
    (lists.next().is_none() && page).then(|| (name.clone(), list["items"].clone()))
}
