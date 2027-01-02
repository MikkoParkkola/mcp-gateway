// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The inputs of one operation, and where in the request each value goes.

use std::collections::{HashMap, HashSet};

use reqwest::header::HeaderName;
use serde_json::{Map, Value};

use super::body::{self, Shape, Styles};
use super::convert::over_budget;
use super::model::{
    Encoding, OpenApiComponents, OpenApiOperation, OpenApiParameter, OpenApiRequestBody,
};
use super::refs::resolve_schema_refs;
use super::sanitize::{refuse_secret_name, sanitize_description, strip_tags, template_of};
use super::schemas::require_address_inputs;
use super::sign_in::Carried;
use crate::Error;
use crate::capability::definition::FieldStyle;
use crate::yaml::{Error as OverBudget, Meter};

/// What one input costs in an operation beside its text and its schema: an
/// object with three values, as [`Meter`] counts them.
const INPUT_COST: u64 = 800 + 3 * 96;

/// The standard says that these are no parameters: the body, the answer and the
/// sign-in decide them. `Host` is ours: the document fixes the server, and a
/// caller's value could name another one.
const NOT_PARAMETERS: [&str; 4] = ["Accept", "Content-Type", "Authorization", "Host"];

const NO_BODY: &str = "it needs a body, and the gateway sends no body with this method";
const NO_PLACE: &str = "a parameter of it is written in a way that is not supported";

/// Why an operation gives no tool.
pub(super) enum Fault {
    /// The others are imported.
    Skip(&'static str),
    /// The whole document is refused.
    Refuse(Error),
}

impl From<OverBudget> for Fault {
    fn from(error: OverBudget) -> Self {
        Self::Refuse(over_budget(&error))
    }
}

impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Refuse(error)
    }
}

/// In the order that decides who keeps a name that several places have.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Place {
    /// Also a place nobody knows: it is filled only where the address names it.
    Path,
    Query,
    Header,
    Cookie,
    Body,
}

impl Place {
    fn of(parameter: &OpenApiParameter) -> Self {
        match parameter.location.to_ascii_lowercase().as_str() {
            "query" => Self::Query,
            "header" => Self::Header,
            "cookie" => Self::Cookie,
            _ => Self::Path,
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Body => "body",
        }
    }
}

/// One value of the request.
struct Item {
    place: Place,
    /// As the service reads it.
    name: String,
    schema: Value,
    required: bool,
    /// Whether a value with one choice may be sent without asking.
    may_be_fixed: bool,
    style: Option<FieldStyle>,
}

/// The inputs, and for each place the names in it with their templates.
#[derive(Default)]
pub(super) struct Inputs {
    pub(super) schema: Value,
    pub(super) query: Vec<(String, String)>,
    pub(super) headers: Vec<(String, String)>,
    /// What the document leaves no choice about, by the name in the templates.
    pub(super) fixed: Vec<(String, Value)>,
    pub(super) styles: Vec<(String, FieldStyle)>,
    pub(super) body: Option<Template>,
    pub(super) body_type: Option<String>,
    /// A definition is left out, so the caller is not told everything.
    pub(super) shortened: bool,
    /// The document lists a `Host` header, which the caller may not fill.
    pub(super) without_host: bool,
}

pub(super) enum Template {
    Fields(Vec<(String, String)>),
    Whole(String),
}

/// What a body adds beside its items.
#[derive(Default)]
struct BodyKind {
    declared: bool,
    /// It is one value.
    whole: bool,
    /// Its fields are written in styles.
    styled: bool,
}

/// The inputs of the operation `method` `path` at `base_url`.
pub(super) fn gather(
    operation: &OpenApiOperation,
    components: &OpenApiComponents,
    auth: &Carried,
    (base_url, path, method): (&str, &str, &str),
    spent: &mut Meter,
) -> Result<Inputs, Fault> {
    let address = &format!("{base_url}{path}");
    let is = |named: &str| method.eq_ignore_ascii_case(named);
    let deletes = is("DELETE");
    // Without a `body:` in the file, these send every input as the body.
    let sends_all = is("POST") || is("PUT") || is("PATCH");
    let mut inputs = Inputs {
        without_host: operation.parameters.iter().any(|param| {
            Place::of(param) == Place::Header && param.name.eq_ignore_ascii_case("host")
        }),
        ..Inputs::default()
    };
    let mut items = parameters(operation, components, auth, spent, &mut inputs.shortened)?;
    let declared = operation.request_body.as_ref();
    let kind = match declared {
        Some(declared) if sends_all || deletes => {
            add_body(declared, components, &mut inputs, &mut items, spent)?
        }
        Some(declared) if declared.required => return Err(Fault::Skip(NO_BODY)),
        // Listed, its fields would be inputs that are never sent.
        _ => BodyKind::default(),
    };
    // Stable, so each place keeps the order of the document.
    items.sort_by_key(|item| item.place);

    for item in &items {
        refuse_secret_name(&item.name, path)?;
    }
    let names = input_names(&items, address);
    let mut styles = Styles::default();
    let (mut properties, mut required) = (Map::new(), Vec::new());
    let (mut cookies, mut fields) = (Vec::new(), Vec::new());
    for (mut item, input) in items.into_iter().zip(names) {
        refuse_secret_name(&input, path)?;
        let template = template_of(&input);
        let in_address = address.contains(&template);
        if item.place == Place::Path && !in_address {
            // No place in the request: nothing would be sent for it.
            continue;
        }
        let fixed = (item.may_be_fixed && (item.required || in_address))
            .then(|| take_only_choice(&mut item.schema))
            .flatten();
        match item.place {
            Place::Path => {}
            Place::Query => {
                styles.add(&item.name, item.style)?;
                inputs.query.push((item.name, template));
            }
            Place::Header => inputs.headers.push((item.name, template)),
            Place::Cookie => cookies.push(format!("{}={template}", item.name)),
            Place::Body => {
                if kind.styled && !kind.whole {
                    styles.add(&item.name, item.style)?;
                }
                fields.push((item.name, template));
            }
        }
        if let Some(value) = fixed {
            inputs.fixed.push((input, value));
            continue;
        }
        if item.required {
            required.push(Value::String(input.clone()));
        }
        drop_wrong_default(&mut item.schema);
        if item.place == Place::Body {
            strip_tags(&mut item.schema);
            if item.style == Some(FieldStyle::File) {
                ask_for_base64(&mut item.schema);
            }
        }
        properties.insert(input, item.schema);
    }
    inputs.styles = styles.named();
    add_cookies(&mut inputs.headers, auth, cookies);

    if kind.declared || sends_all {
        if !kind.declared {
            inputs.body_type = Some("none".to_string());
        }
        // Without a template every input would go into the body.
        inputs.body = Some(if kind.whole || !kind.declared {
            let whole = fields.pop().map(|(_, template)| template);
            Template::Whole(whole.unwrap_or_default())
        } else {
            Template::Fields(fields)
        });
    }
    inputs.schema = schema_of(properties, required);
    require_address_inputs(&mut inputs.schema, address);
    Ok(inputs)
}

fn add_body(
    declared: &OpenApiRequestBody,
    components: &OpenApiComponents,
    inputs: &mut Inputs,
    items: &mut Vec<Item>,
    spent: &mut Meter,
) -> Result<BodyKind, Fault> {
    let mut kind = BodyKind::default();
    let Some(body) = body::read(declared, components, spent, &mut inputs.shortened)? else {
        return Ok(kind);
    };
    kind.declared = true;
    kind.styled = body.styled;
    inputs.body_type = body.content_type;
    match body.shape {
        Shape::Fields(fields) => {
            for field in fields {
                spent.charge(INPUT_COST)?;
                spent.charge_text(field.name.len())?;
                items.push(Item {
                    place: Place::Body,
                    name: field.name,
                    schema: field.schema,
                    required: field.required,
                    // An optional body is the caller's to send or not.
                    may_be_fixed: declared.required,
                    style: field.style,
                });
            }
        }
        Shape::Whole(schema) => {
            kind.whole = true;
            items.push(Item {
                place: Place::Body,
                name: "body".to_string(),
                schema,
                required: declared.required,
                may_be_fixed: false,
                style: None,
            });
        }
    }
    Ok(kind)
}

/// The gateway sends a default when the caller says nothing, so one that the
/// document's own type forbids would spoil the call.
fn drop_wrong_default(schema: &mut Value) {
    let Some(schema) = schema.as_object_mut() else {
        return;
    };
    let Some(default) = schema.get("default") else {
        return;
    };
    let is = |kind: &str| match kind {
        "string" => default.is_string(),
        "boolean" => default.is_boolean(),
        "integer" => default.as_f64().is_some_and(|number| number.fract() == 0.0),
        "number" => default.is_number(),
        "array" => default.is_array(),
        "object" => default.is_object(),
        "null" => default.is_null(),
        _ => true,
    };
    let fits = match schema.get("type") {
        Some(Value::String(kind)) => {
            is(kind) || (default.is_null() && schema.get("nullable") == Some(&Value::Bool(true)))
        }
        Some(Value::Array(kinds)) => kinds.iter().filter_map(Value::as_str).any(is),
        _ => true,
    };
    if !fits {
        schema.remove("default");
    }
}

/// An upload decodes its input, and only the tool can tell the caller so.
fn ask_for_base64(schema: &mut Value) {
    // The check for hidden instructions refuses "upload" and the like up to 20
    // characters before "base64", and the document's own text comes first.
    const ASK: &str = "The content of the file, base64-encoded.";
    let Some(schema) = schema.as_object_mut() else {
        return;
    };
    schema.remove("format");
    schema.insert("contentEncoding".to_string(), Value::from("base64"));
    let said = schema.get("description").and_then(Value::as_str);
    let text = match said.map(str::trim).filter(|said| !said.is_empty()) {
        Some(said) if said.ends_with('.') => format!("{said} {ASK}"),
        Some(said) => format!("{said}. {ASK}"),
        None => ASK.to_string(),
    };
    schema.insert("description".to_string(), Value::String(text));
}

fn schema_of(properties: Map<String, Value>, required: Vec<Value>) -> Value {
    let mut schema = Map::new();
    schema.insert("type".to_string(), Value::from("object"));
    schema.insert("properties".to_string(), Value::Object(properties));
    if !required.is_empty() {
        schema.insert("required".to_string(), Value::Array(required));
    }
    Value::Object(schema)
}

/// The parameters that are the caller's to fill, or fixed.
fn parameters(
    operation: &OpenApiOperation,
    components: &OpenApiComponents,
    auth: &Carried,
    spent: &mut Meter,
    shortened: &mut bool,
) -> Result<Vec<Item>, Fault> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let listed = operation.parameters.iter();
    for param in listed.filter(|param| !param.name.is_empty()) {
        let place = Place::of(param);
        let name = param.name.as_str();
        // What the document lists as a parameter although it is the key's place
        // is not the caller's to fill.
        let not_the_callers = match place {
            Place::Header => {
                let mut reserved = NOT_PARAMETERS.iter();
                reserved.any(|reserved| name.eq_ignore_ascii_case(reserved))
                    || auth.has_header(name)
            }
            Place::Query => auth.has_query(name),
            Place::Cookie => has_cookie(auth, name),
            Place::Path | Place::Body => false,
        };
        if name.is_empty() || not_the_callers || !seen.insert((place, name)) {
            continue;
        }
        // The same letters are allowed as in a header's name. Any other could
        // add a second cookie, or be read as a reference.
        if place == Place::Cookie && HeaderName::from_bytes(name.as_bytes()).is_err() {
            return Err(Fault::Skip("the name of one of its cookies cannot be sent"));
        }
        // Its name and description are copied into every operation.
        spent.charge(INPUT_COST)?;
        spent.charge_text(name.len())?;
        spent.charge_text(param.description.as_deref().map_or(0, str::len))?;
        let mut schema = match &param.schema {
            Some(schema) => resolve_schema_refs(schema, components, spent, shortened)?,
            None => serde_json::json!({"type": "string"}),
        };
        let in_query = place == Place::Query;
        let style = if in_query {
            let written = Encoding {
                style: param.style.clone(),
                explode: param.explode.clone(),
                collection_format: param.collection_format.clone(),
            };
            body::style_of(&written, &schema, None)?
        } else {
            None
        };
        if !body::can_be_sent(in_query, &schema, param.style.as_ref(), style) {
            return Err(Fault::Skip(NO_PLACE));
        }
        // Before the parameter's own text is added, which is cleaned by itself:
        // a second pass would hide what the first one puts together.
        strip_tags(&mut schema);
        let mut schema = match schema {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        if let Some(description) = &param.description {
            let description = sanitize_description(description);
            if !description.is_empty() {
                schema.insert("description".to_string(), Value::String(description));
            }
        }
        items.push(Item {
            place,
            name: name.to_string(),
            schema: Value::Object(schema),
            required: param.required,
            may_be_fixed: true,
            style,
        });
    }
    Ok(items)
}

/// The name of each item's input: its own where it can be, and else one that no
/// input and no name of the document has.
fn input_names(items: &[Item], address: &str) -> Vec<String> {
    let real: HashSet<&str> = items.iter().map(|item| item.name.as_str()).collect();
    let mut taken: HashSet<String> = HashSet::new();
    let mut tried: HashMap<String, usize> = HashMap::new();
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        // The address already names it, and stays as it is.
        let plain = if address.contains(&template_of(&item.name)) {
            item.name.clone()
        } else {
            readable(&item.name)
        };
        let is_own = plain == item.name;
        let name = if !taken.contains(&plain) && (is_own || !real.contains(plain.as_str())) {
            plain
        } else {
            let base = format!("{plain}_{}", item.place.word());
            let count = tried.entry(base.clone()).or_default();
            loop {
                *count += 1;
                let next = match *count {
                    1 => base.clone(),
                    count => format!("{base}_{count}"),
                };
                if !taken.contains(&next) && !real.contains(next.as_str()) {
                    break next;
                }
            }
        };
        taken.insert(name.clone());
        names.push(name);
    }
    names
}

/// `name` without what would keep the gateway from reading `{name}` as one.
fn readable(name: &str) -> String {
    let unreadable = |c: char| c.is_whitespace() || c.is_control() || matches!(c, '{' | '}');
    let name = name.replace(unreadable, "_");
    match name.strip_prefix('"') {
        Some(rest) => format!("_{rest}"),
        None if name.is_empty() => "_".to_string(),
        None => name,
    }
}

/// The one value that `schema` allows, taken out of it. A null counts as not
/// given, so it stays the caller's to give.
fn take_only_choice(schema: &mut Value) -> Option<Value> {
    let choice = match (schema.get("enum"), schema.get("const")) {
        (Some(Value::Array(values)), _) if values.len() == 1 => &mut schema["enum"][0],
        (None, Some(_)) => &mut schema["const"],
        _ => return None,
    };
    (!choice.is_null()).then(|| choice.take())
}

/// Whether a key goes into the cookie `name`.
fn has_cookie(auth: &Carried, name: &str) -> bool {
    let lines = auth.headers.iter().filter(|(header, _)| is_cookie(header));
    let mut cookies = lines.flat_map(|(_, line)| line.split("; "));
    cookies.any(|cookie| cookie.split('=').next() == Some(name))
}

fn is_cookie(header: &str) -> bool {
    header.eq_ignore_ascii_case("cookie")
}

/// One line for all: a request with two lets the service choose.
fn add_cookies(headers: &mut Vec<(String, String)>, auth: &Carried, cookies: Vec<String>) {
    if cookies.is_empty() {
        headers.extend(auth.headers.iter().cloned());
        return;
    }
    // A `Cookie` header that the document lists beside them is part of the line.
    let all = std::mem::take(headers).into_iter();
    let (listed, others): (Vec<_>, Vec<_>) = all.partition(|(name, _)| is_cookie(name));
    *headers = others;
    let mut line = cookies;
    line.extend(listed.into_iter().map(|(_, template)| template));
    for (name, text) in &auth.headers {
        if is_cookie(name) {
            line.insert(0, text.clone());
        } else {
            headers.push((name.clone(), text.clone()));
        }
    }
    headers.push(("Cookie".to_string(), line.join("; ")));
}
