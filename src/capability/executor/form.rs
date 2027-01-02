// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Named fields: how a list or an object becomes the flat names and texts of a
//! form (`application/x-www-form-urlencoded`), an upload or a query.

use std::collections::HashMap;

use serde_json::Value;

use crate::capability::definition::FieldStyle;
use crate::{Error, Result};

/// The media type a tool file names in `body_content_type`.
pub(super) const FORM: &str = "application/x-www-form-urlencoded";

/// `body` as form text, each field in its style. `template` is what `body` was
/// filled from (see [`given`]).
pub(super) fn encode(
    body: &Value,
    template: &Value,
    styles: &HashMap<String, FieldStyle>,
) -> Result<String> {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for (field, name, value) in given(body, template, styles)? {
        let style = styles.get(name).copied().unwrap_or_default();
        form.extend_pairs(written(field, name, value, style)?);
    }
    Ok(form.finish())
}

/// The fields of `body` the caller gave, each as what a refusal calls it, its
/// name and its value. A top-level null was not given.
///
/// `template` is what `body` was filled from. A refusal names a field only when
/// the tool file does, there or in `styles`: any other name can hold what was
/// filled in.
pub(super) fn given<'a>(
    body: &'a Value,
    template: &Value,
    styles: &HashMap<String, FieldStyle>,
) -> Result<Vec<(&'a str, &'a str, &'a Value)>> {
    let Value::Object(fields) = body else {
        return Err(refused("body", "it has no named fields"));
    };
    fields
        .iter()
        .filter(|(_, value)| !value.is_null())
        .map(|(name, value)| {
            if template.get(name).is_some() || styles.contains_key(name) {
                return Ok((name.as_str(), name.as_str(), value));
            }
            check_filled_name("body", name)?;
            Ok(("body", name.as_str(), value))
        })
        .collect()
}

/// A bracket in a filled-in name would make the service read another field, and
/// an empty name would make it read a list item.
fn check_filled_name(field: &str, name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(refused(field, "a name inside it is empty"));
    }
    if name.contains(['[', ']']) {
        return Err(refused(field, "a name inside it has a square bracket"));
    }
    Ok(())
}

/// One field as the names and texts that carry it; `field` is what a refusal
/// names. What `style` cannot write is refused, so the service never receives
/// half of what the caller asked for.
pub(super) fn written(
    field: &str,
    name: &str,
    value: &Value,
    style: FieldStyle,
) -> Result<Vec<(String, String)>> {
    let mut fields = Vec::new();
    match (style, value) {
        (FieldStyle::File, _) => {
            return Err(refused(
                field,
                "only an upload (`body_content_type: multipart/form-data`) carries a file",
            ));
        }
        (FieldStyle::Json, _) => fields.push((name.to_string(), value.to_string())),
        (FieldStyle::Repeat, Value::Array(items)) => {
            let entries = entries(field, items)?.into_iter();
            fields.extend(entries.map(|entry| (name.to_string(), entry)));
        }
        (FieldStyle::Commas, Value::Array(items)) => {
            let entries = entries(field, items)?;
            if entries.iter().any(|entry| entry.contains(',')) {
                return Err(refused(field, "an entry has a comma and would read as two"));
            }
            fields.push((name.to_string(), entries.join(",")));
        }
        (FieldStyle::Repeat | FieldStyle::Commas, Value::Object(_)) => {
            return Err(refused(field, "its style cannot write an object"));
        }
        _ => append(&mut fields, field, name, value)?,
    }
    Ok(fields)
}

/// The entries of a list of plain values.
fn entries(field: &str, items: &[Value]) -> Result<Vec<String>> {
    if items.is_empty() {
        return Err(refused(field, "it holds an empty list"));
    }
    items
        .iter()
        .map(|item| match item {
            Value::String(text) => Ok(text.clone()),
            Value::Number(_) | Value::Bool(_) => Ok(item.to_string()),
            _ => Err(refused(field, "an entry is not a plain value")),
        })
        .collect()
}

/// Append `value` under `name` in the bracket names Stripe documents:
/// `a[b]=1`, `list[]=x`, and `list[0][b]=1` for a list of objects.
fn append(
    fields: &mut Vec<(String, String)>,
    field: &str,
    name: &str,
    value: &Value,
) -> Result<()> {
    match value {
        Value::String(text) => fields.push((name.to_string(), text.clone())),
        Value::Number(_) | Value::Bool(_) => fields.push((name.to_string(), value.to_string())),
        Value::Null => return Err(refused(field, "it holds a null")),
        Value::Array(items) if items.is_empty() => {
            return Err(refused(field, "it holds an empty list"));
        }
        Value::Object(map) if map.is_empty() => {
            return Err(refused(field, "it holds an empty object"));
        }
        Value::Object(map) => {
            for (key, value) in map {
                check_filled_name(field, key)?;
                append(fields, field, &format!("{name}[{key}]"), value)?;
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                match item {
                    Value::Array(_) => {
                        return Err(refused(field, "it holds a list inside a list"));
                    }
                    Value::Object(_) => append(fields, field, &format!("{name}[{index}]"), item)?,
                    _ => append(fields, field, &format!("{name}[]"), item)?,
                }
            }
        }
    }
    Ok(())
}

pub(super) fn refused(field: &str, why: &str) -> Error {
    Error::Config(format!("'{field}' cannot be sent in a form: {why}"))
}
