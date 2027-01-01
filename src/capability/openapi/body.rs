// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the body of one operation is made of: fields that each become an
//! input, or one value that the caller gives as a whole.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use super::inputs::Fault;
use super::model::{Encoding, OpenApiComponents, OpenApiMediaType, OpenApiRequestBody};
use super::refs::resolve_schema_refs;
use crate::capability::definition::FieldStyle;
use crate::yaml::Meter;

const STYLE: &str = "a list in it is written in a way that is not supported";
const NO_TEXT: &str = "its body is in a format the gateway cannot write";
const LOOSE_FILE: &str = "it uploads a file, and its body has no fixed fields";

/// The types a body can be sent in, the first one preferred.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Media {
    Json,
    /// Another type made of JSON, such as `application/merge-patch+json`.
    NamedJson,
    Form,
    Upload,
    /// Sent as the text the caller gives.
    Text,
}

impl Media {
    fn of(name: &str) -> Self {
        let kind = name.split(';').next().unwrap_or_default().trim();
        match kind.to_ascii_lowercase().as_str() {
            "application/json" | "application/*" | "*/*" => Self::Json,
            "application/x-www-form-urlencoded" => Self::Form,
            "multipart/form-data" => Self::Upload,
            kind if kind.ends_with("json") => Self::NamedJson,
            _ => Self::Text,
        }
    }
}

pub(super) struct Body {
    /// The type to name in the file. JSON is what a file without one sends.
    pub(super) content_type: Option<String>,
    /// Whether its fields are written in styles, as those of the query are.
    pub(super) styled: bool,
    pub(super) shape: Shape,
}

pub(super) enum Shape {
    Fields(Vec<Field>),
    /// One value of this schema.
    Whole(Value),
}

pub(super) struct Field {
    pub(super) name: String,
    pub(super) schema: Value,
    pub(super) required: bool,
    pub(super) style: Option<FieldStyle>,
}

/// The body in the type that can be sent best, or `None` when it names none.
pub(super) fn read(
    body: &OpenApiRequestBody,
    components: &OpenApiComponents,
    spent: &mut Meter,
    shortened: &mut bool,
) -> Result<Option<Body>, Fault> {
    // The map has no order of its own.
    let types = body.content.iter().map(|(name, content)| {
        let media = Media::of(name);
        (media, name, content)
    });
    // `application/json` before `application/*`: JSON is sent for both, and the
    // two may have different schemas.
    let first = types.min_by_key(|(media, name, _)| (*media, name.contains('*'), *name));
    let Some((media, name, content)) = first else {
        return Ok(None);
    };
    if media != Media::Json && name.contains('*') {
        return Err(Fault::Skip(NO_TEXT));
    }
    let mut schema = match &content.schema {
        Some(schema) => resolve_schema_refs(schema, components, spent, shortened)?,
        None => Value::Object(Map::new()),
    };
    drop_answer_fields(&mut schema);
    let shape = match media {
        Media::Text if !is_text(name, &schema) => return Err(Fault::Skip(NO_TEXT)),
        Media::Text => Shape::Whole(schema),
        _ => shape(schema, media, content, spent)?,
    };
    // Only a field can say that its text is a file to be decoded.
    if let Shape::Whole(whole) = &shape
        && media == Media::Upload
        && holds_file(whole)
    {
        return Err(Fault::Skip(LOOSE_FILE));
    }
    if media != Media::Json {
        spent.charge_text(name.len())?;
    }
    Ok(Some(Body {
        content_type: (media != Media::Json).then(|| name.clone()),
        styled: matches!(media, Media::Form | Media::Upload),
        shape,
    }))
}

fn shape(
    mut schema: Value,
    media: Media,
    content: &OpenApiMediaType,
    spent: &mut Meter,
) -> Result<Shape, Fault> {
    let (mut own, mut other) = (HashSet::new(), HashSet::new());
    own_names(&schema, &mut own);
    other_names(&schema, &mut other);
    // As fields, a name that only one of several forms has would be lost.
    if own.is_empty() || !other.is_subset(&own) {
        return Ok(Shape::Whole(schema));
    }

    let (mut properties, mut required) = (Map::new(), Vec::new());
    take_fields(&mut schema, &mut properties, &mut required);
    // A required name that no part describes is still a field to be sent.
    for name in &required {
        if !properties.contains_key(name) {
            spent.charge_text(name.len())?;
            properties.insert(name.clone(), Value::Object(Map::new()));
        }
    }
    let required: HashSet<String> = required.into_iter().collect();
    let mut fields = Vec::with_capacity(properties.len());
    for (name, schema) in properties {
        fields.push(Field {
            style: style_of_field(media, &schema, content.encoding.get(&name))?,
            required: required.contains(&name),
            name,
            schema,
        });
    }
    Ok(Shape::Fields(fields))
}

fn list<'a>(schema: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    schema
        .get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The fields that `schema` has in any case.
fn own_names<'a>(schema: &'a Value, names: &mut HashSet<&'a str>) {
    if let Some(Value::Object(properties)) = schema.get("properties") {
        names.extend(properties.keys().map(String::as_str));
    }
    for part in list(schema, "allOf") {
        own_names(part, names);
    }
}

/// The fields that `schema` asks for, described or not.
fn required_names<'a>(schema: &'a Value, names: &mut HashSet<&'a str>) {
    names.extend(list(schema, "required").filter_map(Value::as_str));
    for part in list(schema, "allOf") {
        required_names(part, names);
    }
}

/// The fields of the forms that `schema` lets the caller choose from.
fn other_names<'a>(schema: &'a Value, names: &mut HashSet<&'a str>) {
    for form in list(schema, "oneOf").chain(list(schema, "anyOf")) {
        own_names(form, names);
        // Planted fault 4: what only one form asks for is lost.
        required_names(&Value::Null, names);
        other_names(form, names);
    }
    for part in list(schema, "allOf") {
        other_names(part, names);
    }
}

/// Takes out the fields that only an answer has, at every level: some services
/// refuse a request that holds one.
fn drop_answer_fields(schema: &mut Value) {
    fn find(schema: &Value, names: &mut HashSet<String>) {
        let fields = schema.get("properties").and_then(Value::as_object);
        let fields = fields.into_iter().flatten();
        let answers = fields.filter(|(_, field)| field.get("readOnly") == Some(&Value::Bool(true)));
        names.extend(answers.map(|(name, _)| name.clone()));
        for part in list(schema, "allOf") {
            find(part, names);
        }
    }
    fn remove(schema: &mut Value, names: &HashSet<String>) {
        let Value::Object(map) = schema else {
            return;
        };
        for (key, value) in map {
            match (key.as_str(), value) {
                ("properties", Value::Object(fields)) => {
                    fields.retain(|name, _| !names.contains(name));
                    fields.values_mut().for_each(drop_answer_fields);
                }
                ("required", Value::Array(all)) => {
                    all.retain(|name| name.as_str().is_none_or(|name| !names.contains(name)));
                }
                ("allOf", Value::Array(parts)) => {
                    for part in parts {
                        remove(part, names);
                    }
                }
                ("oneOf" | "anyOf", Value::Array(forms)) => {
                    forms.iter_mut().for_each(drop_answer_fields);
                }
                ("items" | "additionalProperties", part) => drop_answer_fields(part),
                _ => {}
            }
        }
    }
    let mut names = HashSet::new();
    find(schema, &mut names);
    remove(schema, &names);
}

/// Moves the fields out of the expanded copy, which is charged already. Where
/// two parts describe one field, the first one counts.
fn take_fields(schema: &mut Value, fields: &mut Map<String, Value>, required: &mut Vec<String>) {
    if let Some(Value::Object(properties)) = schema.get_mut("properties").map(Value::take) {
        for (name, property) in properties {
            fields.entry(name).or_insert(property);
        }
    }
    if let Some(Value::Array(names)) = schema.get_mut("required").map(Value::take) {
        required.extend(names.into_iter().filter_map(|name| match name {
            Value::String(name) => Some(name),
            _ => None,
        }));
    }
    if let Some(Value::Array(parts)) = schema.get_mut("allOf") {
        for part in parts {
            take_fields(part, fields, required);
        }
    }
}

fn is_a(schema: &Value, kind: &str) -> bool {
    match schema.get("type") {
        Some(Value::String(named)) => named == kind,
        Some(Value::Array(kinds)) => kinds.iter().any(|named| named == kind),
        _ => false,
    }
}

fn is_file(schema: &Value) -> bool {
    schema
        .get("format")
        .is_some_and(|format| format == "binary")
        || schema
            .get("contentMediaType")
            .is_some_and(|media| media == "application/octet-stream")
}

fn holds_file(value: &Value) -> bool {
    is_file(value)
        || match value {
            Value::Object(map) => map.values().any(holds_file),
            Value::Array(items) => items.iter().any(holds_file),
            _ => false,
        }
}

/// Whether the text a caller gives can be a body of the type `name`. What the
/// document describes as an object would go out as JSON, and a file as base64.
/// A type nobody here knows is sent when its schema says that it is text.
fn is_text(name: &str, schema: &Value) -> bool {
    let described = ["properties", "allOf", "oneOf", "anyOf", "items"];
    let known = name.to_ascii_lowercase().starts_with("text/");
    let single = match schema.get("type") {
        Some(_) if known => !is_a(schema, "object") && !is_a(schema, "array"),
        Some(_) => is_a(schema, "string"),
        None => known,
    };
    let bytes = is_file(schema) || schema.get("format").is_some_and(|format| format == "byte");
    single && !bytes && described.iter().all(|key| schema.get(key).is_none())
}

/// Whether the gateway can write a parameter of this kind: in the query a list,
/// and an object with a style of its own, elsewhere a single value only.
pub(super) fn can_be_sent(
    in_query: bool,
    schema: &Value,
    written: Option<&Value>,
    style: Option<FieldStyle>,
) -> bool {
    let object = is_a(schema, "object") || schema.get("properties").is_some();
    if in_query {
        return !object || style.is_some();
    }
    let marked = written.is_some_and(|style| style == "matrix" || style == "label");
    !object && !is_a(schema, "array") && !marked
}

fn style_of_field(
    media: Media,
    schema: &Value,
    encoding: Option<&Encoding>,
) -> Result<Option<FieldStyle>, Fault> {
    if !matches!(media, Media::Form | Media::Upload) {
        return Ok(None);
    }
    if media == Media::Upload {
        if is_file(schema) {
            return Ok(Some(FieldStyle::File));
        }
        // One field carries one file.
        if schema.get("items").is_some_and(is_file) {
            return Err(Fault::Skip("it uploads several files in one field"));
        }
    }
    let written = encoding.cloned().unwrap_or_default();
    let style = style_of(&written, schema, Some(FieldStyle::Repeat))?;
    // The standard's own way for an object in an upload is JSON.
    let json = media == Media::Upload && style.is_none() && is_a(schema, "object");
    Ok(if json { Some(FieldStyle::Json) } else { style })
}

/// How a list or an object is written, `None` for what a file without a style
/// does. `repeated` is what it takes to write each entry of a list by itself.
pub(super) fn style_of(
    written: &Encoding,
    schema: &Value,
    repeated: Option<FieldStyle>,
) -> Result<Option<FieldStyle>, Fault> {
    let is_list = is_a(schema, "array");
    if !is_list && !is_a(schema, "object") {
        return Ok(None);
    }
    if let Some(format) = &written.collection_format {
        return match format.as_str() {
            Some("csv") => Ok(Some(FieldStyle::Commas)),
            Some("multi") => Ok(repeated),
            _ => Err(Fault::Skip(STYLE)),
        };
    }
    match written.style.as_ref().and_then(Value::as_str) {
        Some("deepObject") => Ok(Some(FieldStyle::Brackets)),
        Some("spaceDelimited" | "tabDelimited" | "pipeDelimited") => Err(Fault::Skip(STYLE)),
        _ if !is_list => Ok(None),
        _ if written.explode == Some(Value::Bool(false)) => Ok(Some(FieldStyle::Commas)),
        _ => Ok(repeated),
    }
}

/// Each field's style by name. The file has one list for the query and the
/// body, so one name cannot be written in two ways.
#[derive(Default)]
pub(super) struct Styles(HashMap<String, Option<FieldStyle>>);

impl Styles {
    pub(super) fn add(&mut self, name: &str, style: Option<FieldStyle>) -> Result<(), Fault> {
        let known = self.0.entry(name.to_string()).or_insert(style);
        if *known == style {
            Ok(())
        } else {
            Err(Fault::Skip(STYLE))
        }
    }

    /// What the file has to say, in the order of the names.
    pub(super) fn named(self) -> Vec<(String, FieldStyle)> {
        let mut named: Vec<_> = self
            .0
            .into_iter()
            .filter_map(|(name, style)| Some((name, style?)))
            .collect();
        named.sort_by(|(a, _), (b, _)| a.cmp(b));
        named
    }
}
