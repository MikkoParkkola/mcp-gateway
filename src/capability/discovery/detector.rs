// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `SpecDetector` — reliable format sniffing from raw content.
//!
//! Parses the content as JSON or YAML and inspects the root object for
//! canonical version keys to distinguish `OpenAPI` 3.x, Swagger 2.0, and
//! GraphQL introspection results.

use serde_json::Value;

use crate::yaml::Limit;

/// Detects the exact spec format and version from raw content.
pub struct SpecDetector;

impl SpecDetector {
    /// Detect the API spec format from raw content (JSON or YAML).
    ///
    /// Returns `None` if the content cannot be parsed or does not match any
    /// known spec format.
    ///
    /// # Errors
    ///
    /// Returns an error if parsing the content would take too much memory.
    pub fn detect(content: &str) -> crate::Result<Option<super::SpecFormat>> {
        match crate::yaml::from_json_or_yaml::<Value>(content) {
            Ok((value, _)) => return Ok(Self::detect_from_value(&value)),
            Err(e) if e.yaml.limit() == Some(&Limit::Memory) => {
                return Err(crate::Error::Config(format!(
                    "Failed to parse the API spec: {}",
                    e.yaml
                )));
            }
            Err(_) => {}
        }
        // GraphQL check on raw string (in case JSON parse fails partially)
        if content.contains("__schema") && content.contains("queryType") {
            return Ok(Some(super::SpecFormat::GraphQL));
        }
        Ok(None)
    }

    /// Detect format from a parsed JSON/YAML value.
    fn detect_from_value(val: &Value) -> Option<super::SpecFormat> {
        // OpenAPI 3.x: root key "openapi" with value starting "3."
        if let Some(v) = val.get("openapi").and_then(Value::as_str)
            && v.starts_with('3')
        {
            return Some(super::SpecFormat::OpenApi3);
        }
        // Also accept "openapi" key without version check (forward-compatible)
        if val.get("openapi").is_some() {
            return Some(super::SpecFormat::OpenApi3);
        }

        // Swagger 2.0: root key "swagger" with value "2.0"
        if val.get("swagger").is_some() {
            return Some(super::SpecFormat::Swagger2);
        }

        // GraphQL introspection result: data.__schema or __schema
        if val.pointer("/data/__schema").is_some() || val.get("__schema").is_some() {
            return Some(super::SpecFormat::GraphQL);
        }

        None
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(tp1)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::discovery::SpecFormat;

    fn detect(content: &str) -> Option<SpecFormat> {
        SpecDetector::detect(content).expect("within the memory budget")
    }

    #[test]
    fn detect_openapi3_json() {
        let content = r#"{"openapi":"3.0.0","info":{"title":"Test","version":"1.0"},"paths":{}}"#;
        assert_eq!(detect(content), Some(SpecFormat::OpenApi3));
    }

    #[test]
    fn detect_openapi3_yaml() {
        let content = "openapi: '3.1.0'\ninfo:\n  title: Test\n  version: '1.0'\npaths: {}";
        assert_eq!(detect(content), Some(SpecFormat::OpenApi3));
    }

    #[test]
    fn detect_swagger2_json() {
        let content = r#"{"swagger":"2.0","info":{"title":"Test","version":"1.0"},"paths":{}}"#;
        assert_eq!(detect(content), Some(SpecFormat::Swagger2));
    }

    #[test]
    fn detect_swagger2_yaml() {
        let content = "swagger: '2.0'\ninfo:\n  title: Test\n  version: '1.0'\npaths: {}";
        assert_eq!(detect(content), Some(SpecFormat::Swagger2));
    }

    #[test]
    fn detect_graphql_with_data_wrapper() {
        let content = r#"{"data":{"__schema":{"queryType":{"name":"Query"},"types":[]}}}"#;
        assert_eq!(detect(content), Some(SpecFormat::GraphQL));
    }

    #[test]
    fn detect_graphql_without_data_wrapper() {
        let content = r#"{"__schema":{"queryType":{"name":"Query"},"types":[]}}"#;
        assert_eq!(detect(content), Some(SpecFormat::GraphQL));
    }

    #[test]
    fn detect_unknown_returns_none() {
        let content = r#"{"message":"Not found"}"#;
        assert_eq!(detect(content), None);
    }

    #[test]
    fn detect_html_returns_none() {
        let content = "<html><body>Not a spec</body></html>";
        assert_eq!(detect(content), None);
    }

    #[test]
    fn detect_empty_returns_none() {
        assert_eq!(detect(""), None);
    }
}
