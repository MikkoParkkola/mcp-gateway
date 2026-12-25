// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Parsed `OpenAPI` document model.
//!
//! Single responsibility: serde deserialization types mirroring the subset
//! of the `OpenAPI` 3.0/3.1 schema the converter consumes.

use std::collections::HashMap;

use serde::Deserialize;
use serde_json::Value;

/// Simplified `OpenAPI` spec structure (just what we need)
#[derive(Debug, Deserialize)]
pub(crate) struct OpenApiSpec {
    pub(crate) openapi: Option<String>,
    pub(crate) swagger: Option<String>,
    pub(crate) info: OpenApiInfo,
    pub(crate) servers: Option<Vec<OpenApiServer>>,
    pub(crate) paths: HashMap<String, OpenApiPathItem>,
    pub(crate) components: Option<OpenApiComponents>,
}

/// One path: its operations by method, each with the parameters the path
/// gives them all put before its own. Any key that is no HTTP method
/// (`summary`, `servers`, an `x-` extension) names no operation.
#[derive(Debug, Deserialize)]
#[serde(try_from = "HashMap<String, Value>")]
pub(crate) struct OpenApiPathItem {
    pub(crate) operations: HashMap<String, OpenApiOperation>,
}

impl TryFrom<HashMap<String, Value>> for OpenApiPathItem {
    type Error = serde_json::Error;

    fn try_from(mut item: HashMap<String, Value>) -> Result<Self, Self::Error> {
        let shared: Vec<OpenApiParameter> = item
            .remove("parameters")
            .map_or_else(|| Ok(Vec::new()), serde_json::from_value)?;
        let mut operations = HashMap::new();
        for (method, value) in item {
            if !is_http_method(&method) {
                continue;
            }
            let mut operation: OpenApiOperation = serde_json::from_value(value)?;
            operation.parameters.splice(0..0, shared.iter().cloned());
            operations.insert(method, operation);
        }
        Ok(Self { operations })
    }
}

/// True if `method` is one of the HTTP operation verbs `OpenAPI` uses.
fn is_http_method(method: &str) -> bool {
    matches!(
        method.to_ascii_lowercase().as_str(),
        "get" | "post" | "put" | "patch" | "delete" | "head" | "options" | "trace"
    )
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)] // Fields needed for parsing, may be used in future
pub(crate) struct OpenApiInfo {
    pub(crate) title: String,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) version: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub(crate) struct OpenApiServer {
    pub(crate) url: String,
    #[serde(default)]
    pub(crate) description: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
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
    pub(crate) tags: Vec<String>,
    #[serde(default)]
    pub(crate) security: Option<Vec<HashMap<String, Vec<String>>>>,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct OpenApiParameter {
    #[serde(default)]
    pub(crate) name: String,
    #[serde(rename = "in", default)]
    pub(crate) location: String,
    #[serde(default)]
    pub(crate) required: bool,
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) schema: Option<Value>,
    #[serde(default, rename = "$ref")]
    pub(crate) reference: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub(crate) struct OpenApiRequestBody {
    #[serde(default)]
    pub(crate) required: bool,
    #[serde(default)]
    pub(crate) content: HashMap<String, OpenApiMediaType>,
    #[serde(default, rename = "$ref")]
    pub(crate) reference: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct OpenApiMediaType {
    #[serde(default)]
    pub(crate) schema: Option<Value>,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub(crate) struct OpenApiResponse {
    #[serde(default)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) content: Option<HashMap<String, OpenApiMediaType>>,
}

#[derive(Debug, Deserialize, Default)]
pub(crate) struct OpenApiComponents {
    #[serde(default)]
    pub(crate) schemas: HashMap<String, Value>,
    #[serde(default, rename = "securitySchemes")]
    pub(crate) security_schemes: HashMap<String, OpenApiSecurityScheme>,
    #[serde(default)]
    pub(crate) parameters: HashMap<String, OpenApiParameter>,
    #[serde(default, rename = "requestBodies")]
    pub(crate) request_bodies: HashMap<String, OpenApiRequestBody>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub(crate) struct OpenApiSecurityScheme {
    #[serde(rename = "type")]
    pub(crate) scheme_type: String,
    #[serde(default)]
    pub(crate) scheme: Option<String>,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(rename = "in", default)]
    pub(crate) location: Option<String>,
}
