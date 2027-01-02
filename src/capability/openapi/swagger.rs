// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Swagger 2 has the body, its fields and the types of all values among the
//! parameters. Here they become what an `OpenAPI` 3 document has, so that the
//! converter knows one form only.

use std::collections::HashMap;

use serde_json::{Map, Value, json};

use super::model::{Encoding, OpenApiMediaType, OpenApiParameter, OpenApiRequestBody};
use crate::yaml::{Error, Meter};

const FORM: &str = "application/x-www-form-urlencoded";
const UPLOAD: &str = "multipart/form-data";

/// What says where a value goes, not what it is.
const NOT_THE_TYPE: [&str; 6] = [
    "name",
    "in",
    "required",
    "description",
    "collectionFormat",
    "allowEmptyValue",
];

/// Gives `parameter` the schema that Swagger 2 writes into `raw` itself.
pub(super) fn read_type(
    raw: &Value,
    parameter: &mut OpenApiParameter,
    spent: &mut Meter,
) -> Result<(), Error> {
    let Some(fields) = raw.as_object().filter(|raw| raw.contains_key("type")) else {
        return Ok(());
    };
    if parameter.schema.is_some() {
        return Ok(());
    }
    spent.charge_tree(raw)?;
    let mut schema: Map<String, Value> = fields
        .iter()
        .filter(|(key, _)| !NOT_THE_TYPE.contains(&key.as_str()) && !key.starts_with("x-"))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    if schema["type"] == "file" {
        schema.insert("type".to_string(), json!("string"));
        schema.insert("format".to_string(), json!("binary"));
    }
    if schema["type"] == "array" && parameter.collection_format.is_none() {
        parameter.collection_format = Some(json!("csv"));
    }
    parameter.schema = Some(Value::Object(schema));
    Ok(())
}

/// Takes the body, or the form fields, out of `parameters`. The error says why
/// the operation can have no tool.
pub(super) fn take_body(
    document: &Value,
    operation: &Value,
    parameters: &mut Vec<OpenApiParameter>,
) -> Result<Option<OpenApiRequestBody>, &'static str> {
    let (mut fields, others): (Vec<_>, Vec<_>) = std::mem::take(parameters)
        .into_iter()
        .partition(|p| matches!(p.location.as_str(), "body" | "formData"));
    *parameters = others;
    if fields.is_empty() {
        return Ok(None);
    }
    let consumes = operation
        .get("consumes")
        .or_else(|| document.get("consumes"));
    let named = || {
        let list = consumes.and_then(Value::as_array).into_iter().flatten();
        list.filter_map(Value::as_str)
    };
    if let Some(at) = fields.iter().position(|p| p.location == "body") {
        // The standard allows one body, or form fields, never more.
        if fields.len() > 1 {
            return Err("it has more than one body, or a body and form fields");
        }
        let whole = fields.swap_remove(at);
        let json = named().find(|media| media.contains("json"));
        let media = json.or_else(|| named().next());
        let content = OpenApiMediaType {
            schema: whole.schema,
            encoding: HashMap::new(),
        };
        let media = media.unwrap_or("application/json");
        return Ok(Some(body(media, content, whole.required)));
    }
    let mut properties = Map::new();
    let mut required = Vec::new();
    let mut encoding = HashMap::new();
    let mut file = false;
    for field in fields {
        let mut schema = field.schema.unwrap_or_else(|| json!({ "type": "string" }));
        file |= schema["format"] == "binary";
        if let (Some(text), Value::Object(schema)) = (field.description, &mut schema) {
            schema.insert("description".to_string(), Value::String(text));
        }
        if field.required {
            required.push(Value::String(field.name.clone()));
        }
        if let Some(format) = field.collection_format {
            encoding.insert(
                field.name.clone(),
                Encoding {
                    collection_format: Some(format),
                    ..Encoding::default()
                },
            );
        }
        properties.insert(field.name, schema);
    }
    let upload = file || (named().any(|m| m == UPLOAD) && !named().any(|m| m == FORM));
    let needed = !required.is_empty();
    let content = OpenApiMediaType {
        schema: Some(json!({ "type": "object", "properties": properties, "required": required })),
        encoding,
    };
    let media = if upload { UPLOAD } else { FORM };
    Ok(Some(body(media, content, needed)))
}

fn body(media: &str, content: OpenApiMediaType, required: bool) -> OpenApiRequestBody {
    OpenApiRequestBody {
        required,
        content: HashMap::from([(media.to_string(), content)]),
    }
}
