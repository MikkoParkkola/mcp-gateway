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
///
/// `template` is what `body` was filled from. The message names a field only
/// when it stands there: any other name can hold what was filled in.
pub(super) fn encode(body: &Value, template: &Value) -> Result<String> {
    let Value::Object(fields) = body else {
        return Err(refused("body", "it has no named fields"));
    };
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in fields.iter().filter(|(_, value)| !value.is_null()) {
        let field = if template.get(name).is_some() {
            name
        } else {
            check_filled_name("body", name)?;
            "body"
        };
        append(&mut form, field, name, value)?;
    }
    Ok(form.finish())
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

/// Append `value` under `name`; `field` is what a refusal names.
fn append(
    form: &mut url::form_urlencoded::Serializer<'_, String>,
    field: &str,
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
                append(form, field, &format!("{name}[{key}]"), value)?;
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                match item {
                    Value::Array(_) => {
                        return Err(refused(field, "it holds a list inside a list"));
                    }
                    Value::Object(_) => append(form, field, &format!("{name}[{index}]"), item)?,
                    _ => append(form, field, &format!("{name}[]"), item)?,
                }
            }
        }
    }
    Ok(())
}

fn refused(field: &str, why: &str) -> Error {
    Error::Config(format!("'{field}' cannot be sent in a form: {why}"))
}
