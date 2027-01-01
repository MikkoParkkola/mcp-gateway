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
use serde_json::{Map, Value};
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
    let is_swagger = is_swagger(openapi.as_deref(), swagger.as_deref())?;
    let server = if is_swagger {
        servers::swagger(&document, None).map(Some)
    } else {
        document.get("servers").map_or(Ok(None), servers::choose)
    };

    let mut operations = BTreeMap::new();
    let mut unread = Vec::new();
    for (path, item) in paths {
        if path.starts_with("x-") {
            continue;
        }
        let referenced = item.get("$ref").is_some_and(|other| !other.is_null());
        let own = item.as_object().filter(|_| referenced);
        // One that still has a reference has one that is no text.
        let item = follow(&document, item)
            .and_then(Value::as_object)
            .filter(|item| item.get("$ref").is_none_or(Value::is_null));
        let Some(item) = item else {
            warn!(path = ?path, "Skipped a path: it is not a path item, or its reference leads nowhere");
            not_imported.skip_path(path);
            continue;
        };
        // The standard leaves open what these mean beside a reference.
        for method in own.into_iter().flat_map(Map::keys) {
            if OpenApiConverter::is_http_method(method) {
                not_imported.skip("its path also names another path item", method, path);
            }
        }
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
                read.server = if is_swagger {
                    servers::with_own_schemes(&document, operation, &server)
                } else {
                    servers::nearest([operation.get("servers"), servers])
                }
                .map_err(Fault::Skip)?;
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

    // Read past it, a call could go to another server. An address that is read
    // but of no use matters only to an operation that needs it.
    if let Err(why @ servers::UNREADABLE) = server {
        return Err(refused(why));
    }
    // Read past it, every tool could go out without its key.
    let security = read_or_default(document.get("security"))
        .ok_or_else(|| refused("its `security` cannot be read"))?;
    let places = if is_swagger {
        ["/securityDefinitions", "/definitions"]
    } else {
        ["/components/securitySchemes", "/components/schemas"]
    };
    let title = document.pointer("/info/title").and_then(text);
    Ok(OpenApiSpec {
        openapi,
        swagger,
        title: title.unwrap_or_default(),
        // The first only where the two differ.
        service: ["/info/x-aws-signingName", "/info/x-serviceName"]
            .iter()
            .find_map(|field| document.pointer(field).and_then(text)),
        server,
        security,
        paths: operations,
        components: Some(read_components(&mut document, places, spent)?),
        unread,
    })
}

/// Whether the document is Swagger 2, and not `OpenAPI` 3. Asked once: read as
/// one here and as the other there, it would lose its server or its schemas.
fn is_swagger(openapi: Option<&str>, swagger: Option<&str>) -> Result<bool> {
    let is = |version: &str, major: &str| version.split('.').next() == Some(major);
    match (openapi, swagger) {
        (Some(version), None) if is(version, "3") => Ok(false),
        (None, Some(version)) if is(version, "2") => Ok(true),
        (None, Some(version)) if is(version, "1") => Err(refused(
            "Swagger 1 is not supported; convert the document to OpenAPI 3 first",
        )),
        (Some(_), Some(_)) => Err(refused("it has both an `openapi` and a `swagger` version")),
        _ => Err(refused(
            "its version is not supported; it needs `openapi: 3.x` or `swagger: \"2.0\"`",
        )),
    }
}

/// The sign-ins and the schemas, each at its one of `places`. Parameters and
/// bodies are already in place.
fn read_components(
    document: &mut Value,
    [sign_ins, schemas]: [&str; 2],
    spent: &mut Meter,
) -> Result<OpenApiComponents> {
    let mut components = OpenApiComponents::default();
    let field = sign_ins.rsplit('/').next().unwrap_or(sign_ins);
    match document.pointer(sign_ins) {
        None | Some(Value::Null) => {}
        Some(Value::Object(declared)) => {
            for (name, raw) in declared {
                let fault = || refused(&format!("one of its `{field}` cannot be read"));
                let scheme = follow(document, raw).ok_or_else(fault)?;
                // Many names can point at one large sign-in.
                if !std::ptr::eq(raw, scheme) {
                    spent.charge_tree(scheme).map_err(|e| over_budget(&e))?;
                }
                let scheme = read_followed(scheme).ok_or_else(fault)?;
                components.security_schemes.insert(name.clone(), scheme);
            }
        }
        // Taken for "none declared", every tool could go out without its key.
        Some(_) => return Err(refused(&format!("its `{field}` cannot be read"))),
    }
    // Last, because it takes them out: the schemas are most of a large document,
    // and a copy would count against what it may cost.
    let schemas = document.pointer_mut(schemas).map(Value::take);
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
    // Planted fault 1: the inputs of the path are lost.
    parameters.clear();
    parameters.extend(own);

    let mut request_body =
        swagger::take_body(document, operation, &mut parameters).map_err(Fault::Skip)?;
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
///
/// On purpose not only `in: path`: one declared for the query fills the address
/// too, and a test of the importer's key rules expects that tool.
fn has_undeclared_name(path: &str, parameters: &[OpenApiParameter]) -> bool {
    let declared: HashSet<_> = parameters.iter().map(|p| p.name.as_str()).collect();
    let mut names = path
        .split('{')
        .skip(1)
        .filter_map(|rest| rest.split_once('}'));
    names.any(|(name, _)| !declared.contains(name))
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
