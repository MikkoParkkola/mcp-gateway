// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Parsed `OpenAPI` document model.
//!
//! Single responsibility: serde deserialization types mirroring the subset
//! of the `OpenAPI` 3.0/3.1 schema the converter consumes.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Deserializer, de::Error as _};
use serde_json::Value;

use super::servers::Entry;
use super::sign_in::Ways;

/// The text of `value`; YAML reads an unquoted `1` or `true` as no text.
pub(super) fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        _ => None,
    }
}

fn read_text<'de, D: Deserializer<'de>>(source: D) -> Result<String, D::Error> {
    let value = Value::deserialize(source)?;
    text(&value).ok_or_else(|| D::Error::custom("this is no text"))
}

/// Simplified `OpenAPI` spec structure (just what we need)
#[derive(Debug)]
pub(crate) struct OpenApiSpec {
    pub(crate) openapi: Option<String>,
    pub(crate) swagger: Option<String>,
    pub(crate) title: String,
    /// The name of the service in Amazon's signature, in Amazon's documents.
    pub(crate) service: Option<String>,
    /// The document's own server, or why there is none. `Ok(None)` when it
    /// names none, which the standard reads as `/`.
    pub(crate) server: std::result::Result<Option<Entry>, &'static str>,
    /// The sign-in of every operation that has no `security` of its own.
    pub(crate) security: Option<Ways>,
    /// In order, so a report names the same operations each time.
    pub(crate) paths: BTreeMap<String, BTreeMap<String, OpenApiOperation>>,
    pub(crate) components: Option<OpenApiComponents>,
    /// Path, method and `operationId` of each operation that cannot be read.
    /// Its name counts for a clash all the same.
    pub(crate) unread: Vec<(String, String, Option<String>)>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OpenApiOperation {
    #[serde(default)]
    pub(crate) operation_id: Option<String>,
    #[serde(default)]
    pub(crate) summary: Option<String>,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) parameters: Vec<OpenApiParameter>,
    #[serde(default)]
    pub(crate) request_body: Option<OpenApiRequestBody>,
    #[serde(default)]
    pub(crate) responses: HashMap<String, OpenApiResponse>,
    #[serde(default)]
    pub(crate) security: Option<Ways>,
    /// The server of the operation, or else of its path.
    #[serde(skip)]
    pub(crate) server: Option<Entry>,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct OpenApiParameter {
    #[serde(default, deserialize_with = "read_text")]
    pub(crate) name: String,
    #[serde(rename = "in", default)]
    pub(crate) location: String,
    #[serde(default)]
    pub(crate) required: bool,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) schema: Option<Value>,
    // How a list or an object is written. Read as they come: a fault here is
    // no reason to lose the operation.
    #[serde(default)]
    pub(crate) style: Option<Value>,
    #[serde(default)]
    pub(crate) explode: Option<Value>,
    #[serde(default, rename = "collectionFormat")]
    pub(crate) collection_format: Option<Value>,
}

impl OpenApiParameter {
    pub(super) fn is_authorization_header(&self) -> bool {
        self.location == "header" && self.name.eq_ignore_ascii_case("authorization")
    }
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct OpenApiRequestBody {
    #[serde(default)]
    pub(crate) required: bool,
    #[serde(default)]
    pub(crate) content: HashMap<String, OpenApiMediaType>,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct OpenApiMediaType {
    #[serde(default)]
    pub(crate) schema: Option<Value>,
    #[serde(default)]
    pub(crate) encoding: HashMap<String, Encoding>,
}

/// How one field of a form or an upload is written.
#[derive(Debug, Deserialize, Clone, Default)]
pub(crate) struct Encoding {
    #[serde(default)]
    pub(crate) style: Option<Value>,
    #[serde(default)]
    pub(crate) explode: Option<Value>,
    /// Only from Swagger 2.
    #[serde(skip)]
    pub(crate) collection_format: Option<Value>,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct OpenApiResponse {
    #[serde(default)]
    pub(crate) content: Option<HashMap<String, OpenApiMediaType>>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct OpenApiComponents {
    #[serde(default)]
    pub(crate) schemas: HashMap<String, Value>,
    #[serde(default, rename = "securitySchemes")]
    pub(crate) security_schemes: HashMap<String, OpenApiSecurityScheme>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct OpenApiSecurityScheme {
    #[serde(rename = "type")]
    pub(crate) scheme_type: String,
    #[serde(default)]
    pub(crate) scheme: Option<String>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(rename = "in", default)]
    pub(crate) location: Option<String>,
    /// Where an OAuth token comes from. Any value, like the next three.
    #[serde(default)]
    pub(crate) flows: Option<Value>,
    /// In Swagger 2 the two addresses stand here.
    #[serde(rename = "authorizationUrl", default)]
    pub(crate) authorization_url: Option<Value>,
    #[serde(rename = "tokenUrl", default)]
    pub(crate) token_endpoint: Option<Value>,
    /// Only Amazon's documents have it. Any value, so that an odd one costs nothing.
    #[serde(rename = "x-amazon-apigateway-authtype", default)]
    pub(crate) amazon: Option<serde_json::Value>,
}
