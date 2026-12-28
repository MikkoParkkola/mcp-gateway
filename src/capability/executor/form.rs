// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A request body sent as an HTML form (`application/x-www-form-urlencoded`).

use serde_json::Value;

use crate::{Error, Result};

/// The media type a tool file names in `body_content_type`.
pub(super) const FORM: &str = "application/x-www-form-urlencoded";

/// `body` as form text. A form is flat, so nested values use the bracket names
/// Stripe documents: `a[b]=1`, `list[]=x`, and `list[0][b]=1` for a list of
/// objects. A top-level null was not given. What has no such form is refused,
/// so the service never receives half of what the caller asked for.
pub(super) fn encode(body: &Value) -> Result<String> {
    let Value::Object(fields) = body else {
        return Err(refused("body", "it has no named fields"));
    };
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in fields.iter().filter(|(_, value)| !value.is_null()) {
        append(&mut form, name, value)?;
    }
    Ok(form.finish())
}

fn append(
    form: &mut url::form_urlencoded::Serializer<'_, String>,
    name: &str,
    value: &Value,
) -> Result<()> {
    match value {
        Value::String(text) => {
            form.append_pair(name, text);
        }
        Value::Number(_) | Value::Bool(_) => {
            form.append_pair(name, &value.to_string());
        }
        Value::Null => return Err(refused(name, "it is null")),
        Value::Array(items) if items.is_empty() => return Err(refused(name, "the list is empty")),
        Value::Object(map) if map.is_empty() => return Err(refused(name, "the object is empty")),
        Value::Object(map) => {
            for (key, value) in map {
                append(form, &format!("{name}[{key}]"), value)?;
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                match item {
                    Value::Array(_) => return Err(refused(name, "it is a list inside a list")),
                    Value::Object(_) => append(form, &format!("{name}[{index}]"), item)?,
                    _ => append(form, &format!("{name}[]"), item)?,
                }
            }
        }
    }
    Ok(())
}

fn refused(name: &str, why: &str) -> Error {
    Error::Config(format!("'{name}' cannot be sent in a form: {why}"))
}
