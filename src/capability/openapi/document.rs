// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Reads an API description operation by operation.
//!
//! Real documents break the standard in small ways, so a fault in one operation
//! costs that operation, and the report says so. A fault in what every operation shares,
//! the server list or a sign-in, still refuses the document: read past it, a
//! call could go to another server or without its key.

use std::collections::{BTreeMap, HashSet};

use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::warn;

use super::convert::{OpenApiConverter, over_budget};
use super::model::{
    OpenApiComponents, OpenApiOperation, OpenApiParameter, OpenApiRequestBody, OpenApiSpec, text,
};
use super::report::NotImported;
use super::{servers, swagger};
use crate::trust::resolve_ref;
use crate::yaml::{Error as OverBudget, Meter};
use crate::{Error, Result};

/// Most references followed from one to the next. A longer chain is a loop.
const MAX_LINKS: usize = 32;

const UNDECLARED: &str = "its path has a name that no parameter declares";

/// Why an operation gave no tool.
enum Fault {
    /// Its own text is at fault: the others are still read.
    Skip(&'static str),
    /// The document as a whole costs too much.
    OverBudget(OverBudget),
}

impl From<OverBudget> for Fault {
    fn from(error: OverBudget) -> Self {
        Self::OverBudget(error)
    }
}

/// The parts of `document` a conversion needs, with path, parameter and body
/// references followed. A text that several operations share is charged to
/// `spent` for each of them before it is copied: a reference can name one large
/// text from every path. What only one operation holds is copied once.
pub(super) fn read(
    mut document: Value,
    spent: &mut Meter,
    not_imported: &mut NotImported,
) -> Result<OpenApiSpec> {
    let paths = document
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("it has no `paths`"))?;
    let openapi = document.get("openapi").and_then(text);
    let swagger = document.get("swagger").and_then(text);
    if swagger.as_deref().is_some_and(|v| v.starts_with("1.")) {
        return Err(refused(
            "Swagger 1 is not supported; convert the document to OpenAPI 3 first",
        ));
    }

    let mut operations = BTreeMap::new();
    let mut unread = Vec::new();
    for (path, item) in paths {
        if path.starts_with("x-") {
            continue;
        }
        let referenced = item.get("$ref").is_some();
        let Some(item) = follow(&document, item).and_then(Value::as_object) else {
            warn!(path = ?path, "Skipped a path: it is not a path item, or its reference leads nowhere");
            not_imported.skip_path(path);
            continue;
        };
        let shared = item.get("parameters");
        let servers = item.get("servers");
        let mut methods = BTreeMap::new();
        for (method, operation) in item {
            if !OpenApiConverter::is_http_method(method) {
                continue;
            }
            for copied in [shared, referenced.then_some(operation)]
                .into_iter()
                .flatten()
            {
                spent.charge_tree(copied).map_err(|e| over_budget(&e))?;
            }
            let read = read_operation(&document, shared, operation, spent).and_then(|mut read| {
                if has_undeclared_name(path, &read.parameters) {
                    return Err(Fault::Skip(UNDECLARED));
                }
                let lists = [operation.get("servers"), servers];
                read.server = servers::nearest(lists).map_err(Fault::Skip)?;
                if let Some(own) = &read.server {
                    spent.charge_text(own.size())?;
                }
                Ok(read)
            });
            match read {
                Ok(operation) => {
                    methods.insert(method.clone(), operation);
                }
                Err(Fault::Skip(why)) => {
                    not_imported.skip(why, method, path);
                    let id = operation.get("operationId").and_then(text);
                    unread.push((path.clone(), method.clone(), id));
                }
                Err(Fault::OverBudget(error)) => return Err(over_budget(&error)),
            }
        }
        operations.insert(path.clone(), methods);
    }

    let server = if swagger.is_some() {
        servers::swagger(&document).map(Some)
    } else {
        document.get("servers").map_or(Ok(None), servers::choose)
    };
    // Read past it, a call could go to another server. An address that is read
    // but of no use matters only to an operation that needs it.
    if let Err(why @ servers::UNREADABLE) = server {
        return Err(refused(why));
    }
    // Read past it, every tool could go out without its key.
    let security = read_or_default(document.get("security"))
        .ok_or_else(|| refused("its `security` cannot be read"))?;
    let schemes = if swagger.is_some() {
        "/securityDefinitions"
    } else {
        "/components/securitySchemes"
    };
    Ok(OpenApiSpec {
        openapi,
        swagger,
        title: document
            .pointer("/info/title")
            .and_then(text)
            .unwrap_or_default(),
        // The first only where the two differ.
        service: ["/info/x-aws-signingName", "/info/x-serviceName"]
            .iter()
            .find_map(|field| document.pointer(field).and_then(text)),
        server,
        security,
        paths: operations,
        components: Some(read_components(&mut document, schemes)?),
        unread,
    })
}

/// The schemas, and the sign-ins at `sign_ins`. Parameters and bodies are
/// already in place.
fn read_components(document: &mut Value, sign_ins: &str) -> Result<OpenApiComponents> {
    let mut components = OpenApiComponents::default();
    if let Some(Value::Object(declared)) = document.pointer(sign_ins) {
        for (name, scheme) in declared {
            let scheme = follow(document, scheme).and_then(read_as).ok_or_else(|| {
                let field = sign_ins.rsplit('/').next().unwrap_or(sign_ins);
                refused(&format!("one of its `{field}` cannot be read"))
            })?;
            components.security_schemes.insert(name.clone(), scheme);
        }
    }
    // Last, because it takes them out: the schemas are most of a large document,
    // and a copy would count against what it may cost.
    let place = if document.get("swagger").is_some() {
        "/definitions"
    } else {
        "/components/schemas"
    };
    let schemas = document.pointer_mut(place).map(Value::take);
    if let Some(Value::Object(schemas)) = schemas {
        components.schemas = schemas.into_iter().collect();
    }
    Ok(components)
}

/// One operation, with the parameters of its path in front of its own.
///
/// A parameter or body whose reference leads nowhere skips the operation: it may
/// be required, or have a place in the address, and a call without it is wrong.
fn read_operation(
    document: &Value,
    shared: Option<&Value>,
    operation: &Value,
    spent: &mut Meter,
) -> std::result::Result<OpenApiOperation, Fault> {
    if !operation.is_object() {
        return Err(Fault::Skip("it is not an object"));
    }
    let own = read_parameters(document, operation.get("parameters"), spent)?;
    let mut parameters = read_parameters(document, shared, spent)?;
    // An operation's own parameter replaces the path's one of the same name
    // and place.
    let replaced: HashSet<_> = own.iter().map(|p| (&p.name, &p.location)).collect();
    parameters.retain(|p| !replaced.contains(&(&p.name, &p.location)));
    drop(replaced);
    parameters.extend(own);

    let mut request_body = swagger::take_body(document, operation, &mut parameters);
    if let Some(raw) = operation.get("requestBody").filter(|raw| !raw.is_null()) {
        let body = follow(document, raw).ok_or(Fault::Skip(
            "the reference of its request body leads nowhere",
        ))?;
        if !std::ptr::eq(raw, body) {
            spent.charge_tree(body)?;
        }
        let body: Option<OpenApiRequestBody> = read_followed(body);
        request_body = Some(body.ok_or(Fault::Skip("its request body cannot be read"))?);
    }

    let field = |name: &str| operation.get(name).and_then(text);
    Ok(OpenApiOperation {
        operation_id: field("operationId"),
        summary: field("summary"),
        description: field("description"),
        parameters,
        request_body,
        // Only described to the caller, so a fault here costs no call.
        responses: read_or_default(operation.get("responses")).unwrap_or_default(),
        security: read_or_default(operation.get("security"))
            .ok_or(Fault::Skip("its `security` cannot be read"))?,
        server: None,
    })
}

/// Whether `path` holds a `{name}` that no parameter has, wherever it is sent.
/// The address would keep it, and the loader refuses such a tool.
fn has_undeclared_name(path: &str, parameters: &[OpenApiParameter]) -> bool {
    let mut names = path
        .split('{')
        .skip(1)
        .filter_map(|rest| rest.split_once('}'));
    names.any(|(name, _)| !parameters.iter().any(|p| p.name == name))
}

fn read_parameters(
    document: &Value,
    list: Option<&Value>,
    spent: &mut Meter,
) -> std::result::Result<Vec<OpenApiParameter>, Fault> {
    let items = match list {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(Fault::Skip("its `parameters` are not a list")),
    };
    let mut parameters = Vec::with_capacity(items.len());
    for item in items {
        let parameter = follow(document, item).ok_or(Fault::Skip(
            "the reference of one of its parameters leads nowhere",
        ))?;
        if !std::ptr::eq(item, parameter) {
            spent.charge_tree(parameter)?;
        }
        let read: Option<OpenApiParameter> = read_followed(parameter);
        let mut read = read.ok_or(Fault::Skip("one of its parameters cannot be read"))?;
        swagger::read_type(parameter, &mut read, spent)?;
        parameters.push(read);
    }
    Ok(parameters)
}

/// `value` with its own `$ref` followed, or `None` when the target is missing,
/// is in another file, or the references go round in a circle.
fn follow<'a>(document: &'a Value, value: &'a Value) -> Option<&'a Value> {
    let mut current = value;
    for _ in 0..MAX_LINKS {
        let Some(reference) = current.get("$ref").and_then(Value::as_str) else {
            return Some(current);
        };
        current = resolve_ref(document, reference)?;
    }
    None
}

/// [`read_as`] for what [`follow`] gave. A reference that is still there is no
/// text, so nobody can say what the document means.
fn read_followed<T: DeserializeOwned>(value: &Value) -> Option<T> {
    let whole = value.get("$ref").is_none_or(Value::is_null);
    whole.then(|| read_as(value)).flatten()
}

/// `value` as `T`, or `None` when it does not fit. The reader's own message is
/// dropped: it can repeat the document's text.
fn read_as<T: DeserializeOwned>(value: &Value) -> Option<T> {
    T::deserialize(value).ok()
}

/// The same, and the default of `T` when there is no value.
fn read_or_default<T: DeserializeOwned + Default>(value: Option<&Value>) -> Option<T> {
    value.map_or_else(|| Some(T::default()), read_as)
}

fn refused(why: &str) -> Error {
    Error::Config(format!("Failed to parse OpenAPI spec: {why}"))
}
