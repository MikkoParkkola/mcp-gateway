// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Individual structural checks for capability definitions.
//!
//! Each `check_*` function appends zero or more [`Issue`]s to the provided
//! `issues` vec.  They are called by the public entry points in `mod.rs`.

use std::collections::{HashMap, HashSet};

use crate::capability::{CapabilityDefinition, PathSelectorConfig, RestConfig};
use crate::validator::schema_helpers;

use super::Issue;

// ── CAP-001 ───────────────────────────────────────────────────────────────────

/// CAP-001: name must be non-empty, lowercase, alphanumeric + underscores.
pub(super) fn check_name(name: &str, issues: &mut Vec<Issue>) {
    if name.is_empty() {
        issues.push(Issue::error("CAP-001", "name is required").with_field("name"));
        return;
    }

    let valid = name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !valid {
        issues.push(Issue::error(
            "CAP-001",
            format!(
                "name '{name}' must be lowercase alphanumeric and underscores only (no spaces, hyphens, or uppercase)",
            ),
        ).with_field("name"));
    }
}

// ── CAP-002 ───────────────────────────────────────────────────────────────────

/// Maximum description length before issuing a CAP-002 warning.
const MAX_DESCRIPTION_LEN: usize = 500;

/// CAP-002: description must be non-empty and under 500 characters.
pub(super) fn check_description(description: &str, issues: &mut Vec<Issue>) {
    if description.trim().is_empty() {
        issues.push(
            Issue::warning(
                "CAP-002",
                "description is empty; add a meaningful description",
            )
            .with_field("description"),
        );
        return;
    }

    if description.len() > MAX_DESCRIPTION_LEN {
        issues.push(Issue::warning(
            "CAP-002",
            format!(
                "description is {} characters; keep it under {MAX_DESCRIPTION_LEN} for readability",
                description.len()
            ),
        ).with_field("description"));
    }
}

// ── CAP-003 ───────────────────────────────────────────────────────────────────

/// CAP-003: schema.input must be a valid JSON Schema object with `type: object`
/// and a non-empty `properties` map.
pub(super) fn check_schema_input(input: &serde_json::Value, issues: &mut Vec<Issue>) {
    if input.is_null() || *input == serde_json::Value::Object(serde_json::Map::default()) {
        // Empty schema is not an error for webhook-only capabilities, but worth warning.
        return;
    }
    // A scalar or an array carries no `type` or `properties` to object to, so
    // without this it passed as valid and was served (MIK-8358.CAPCFG.2).
    if !input.is_object() {
        issues.push(
            Issue::error(
                "CAP-003",
                format!(
                    "schema.input must be a YAML mapping (object), got {}",
                    json_kind(input)
                ),
            )
            .with_field("schema.input"),
        );
        return;
    }

    if let Some(t) = input.get("type").and_then(|v| v.as_str()) {
        if t != "object" {
            issues.push(
                Issue::error(
                    "CAP-003",
                    format!("schema.input.type must be 'object', got '{t}'"),
                )
                .with_field("schema.input.type"),
            );
        }
    } else if input.is_object() {
        // Tolerate missing type when the value is an object (some YAMLs omit it).
    }

    // Properties must be an object, not an array.
    if let Some(props) = input.get("properties")
        && !props.is_object()
    {
        issues.push(
            Issue::error(
                "CAP-003",
                "schema.input.properties must be a YAML mapping (object), not an array",
            )
            .with_field("schema.input.properties"),
        );
    }
}

/// The JSON kind of a non-object value, for a CAP-003 message.
const fn json_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "a boolean",
        serde_json::Value::Number(_) => "a number",
        serde_json::Value::String(_) => "a string",
        serde_json::Value::Array(_) => "an array",
        serde_json::Value::Object(_) => "an object",
    }
}

// ── CAP-004 ───────────────────────────────────────────────────────────────────

/// The types JSON Schema has.
const JSON_TYPES: [&str; 7] = [
    "array", "boolean", "integer", "null", "number", "object", "string",
];

/// CAP-004: schema.output, if present, must be a valid JSON Schema. Its root
/// may be any type: one that is not an object reaches the client under `items`
/// (`schema_validator::output_root`).
pub(super) fn check_schema_output(output: &serde_json::Value, issues: &mut Vec<Issue>) {
    if output.is_null() {
        return;
    }

    if let Some(t) = output.get("type").and_then(|v| v.as_str())
        && !JSON_TYPES.contains(&t)
    {
        issues.push(
            Issue::warning(
                "CAP-004",
                format!("schema.output.type '{t}' is not a JSON Schema type"),
            )
            .with_field("schema.output.type"),
        );
    }

    if let Some(props) = output.get("properties")
        && !props.is_object()
    {
        issues.push(
            Issue::error(
                "CAP-004",
                "schema.output.properties must be a YAML mapping (object), not an array",
            )
            .with_field("schema.output.properties"),
        );
    }
}

// ── CAP-005 / CAP-006 / CAP-007 / CAP-008 ────────────────────────────────────

/// CAP-005: providers must use named entries (e.g. `primary:`), not a list.
/// Each provider must have `base_url` or `endpoint`.
/// CAP-006: All `{param}` placeholders in URL/path must exist in `schema.input.properties`.
/// CAP-007: `static_params` keys must not overlap with `params` keys.
/// CAP-008: `base_url` must be a valid URL; `path` must start with `'/'`.
/// CAP-011: a declared `providers.fallback` is never executed.
/// CAP-012: a key under a provider that nothing reads.
/// CAP-015: an imported file that reads a gateway secret.
pub(super) fn check_providers(cap: &CapabilityDefinition, issues: &mut Vec<Issue>) {
    if cap.providers.is_empty() && cap.webhooks.is_empty() {
        issues.push(
            Issue::error("CAP-005", "at least one provider or webhook is required")
                .with_field("providers"),
        );
        return;
    }

    let schema_props = schema_helpers::input_property_names(&cap.schema.input);

    for (provider_name, provider) in &cap.providers.named {
        let ctx = format!("providers.{provider_name}");
        check_rest_config(
            &provider.config,
            &provider.service,
            &ctx,
            &schema_props,
            &cap.schema.input,
            issues,
        );
    }

    // CAP-011: the executor serves from `providers.primary` only, so a declared
    // fallback is never tried. Warn rather than refuse: the primary still works.
    if !cap.providers.fallback.is_empty() {
        issues.push(
            Issue::warning(
                "CAP-011",
                "providers.fallback is not executed; only providers.primary serves calls. \
                 Remove the block.",
            )
            .with_field("providers.fallback"),
        );
    }

    // CAP-012: a key under a provider that no field reads. Serde drops it, so a
    // misspelling would load silently. Executor-aware by construction: a key
    // becomes read, and stops warning, when a provider field for it exists.
    for key in &cap.providers.unread_keys {
        issues.push(
            Issue::warning(
                "CAP-012",
                format!("{key} is not read by this gateway version and is ignored"),
            )
            .with_field("providers"),
        );
    }

    check_imported_secrets(cap, issues);

    for (idx, provider) in cap.providers.fallback.iter().enumerate() {
        let ctx = format!("providers.fallback[{idx}]");
        check_rest_config(
            &provider.config,
            &provider.service,
            &ctx,
            &schema_props,
            &cap.schema.input,
            issues,
        );
    }
}

/// CAP-015: a file imported from an `OpenAPI` document fills a gateway secret
/// into a request. Earlier importers let the document ask for one; the file
/// looks the same as one whose owner added the reference, hence a warning.
/// Today's importer writes one only for a key of the server the file calls,
/// under that server's name.
fn check_imported_secrets(cap: &CapabilityDefinition, issues: &mut Vec<Issue>) {
    let tagged = |tag: &str| cap.metadata.tags.iter().any(|t| t == tag);
    if !(tagged("openapi") && tagged("generated")) {
        return;
    }
    for (name, provider) in &cap.providers.named {
        let config = &provider.config;
        let address = format!("{}{}", config.base_url, config.path);
        for (field, template) in crate::capability::secret_templates(config) {
            let own = field != "body"
                && !config.uses_endpoint()
                && reads_only_own_keys(template, &address);
            if crate::secrets::names_secret(template) && !own {
                issues.push(
                    Issue::warning(
                        "CAP-015",
                        format!(
                            "providers.{name}.config.{field}: imported parameter reads a gateway \
                             secret; import the document again, and replace the secret if you \
                             did not add this yourself"
                        ),
                    )
                    .with_field("providers"),
                );
            }
        }
    }
}

/// Whether every secret in `template` has the name an import gives a key for
/// `address`.
fn reads_only_own_keys(template: &str, address: &str) -> bool {
    let mut own = true;
    let _ = crate::secrets::fill_placeholders(template, |name| {
        if crate::secrets::names_secret(&format!("{{{name}}}")) {
            own &= name
                .strip_prefix("env.")
                .is_some_and(|name| crate::capability::openapi::is_own_name(name, address));
        }
        Ok(None)
    });
    own
}

/// Service types that require a `base_url` or endpoint.
///
/// Non-REST services (cli, `local_binary`, `local_ml`, microfetch, etc.) use
/// other config fields (command, binary, handler) and should not be rejected
/// for missing URL fields.
const REST_LIKE_SERVICES: &[&str] = &["rest", "graphql"];

/// Returns true if this service type requires `base_url` or endpoint.
pub(super) fn service_requires_url(service: &str) -> bool {
    REST_LIKE_SERVICES.contains(&service)
}

/// Validate a single `RestConfig` entry.
fn check_rest_config(
    config: &RestConfig,
    service: &str,
    context: &str,
    schema_props: &HashSet<String>,
    input_schema: &serde_json::Value,
    issues: &mut Vec<Issue>,
) {
    let has_base_url = !config.base_url.is_empty();
    let has_endpoint = !config.endpoint.is_empty();
    let has_path = !config.path.is_empty();

    // CAP-005: Only require base_url/endpoint for REST-like services.
    // Non-REST services (cli, local_binary, local_ml, microfetch, folo, etc.)
    // use alternative config fields and don't need URLs.
    if !has_base_url && !has_endpoint && service_requires_url(service) {
        issues.push(Issue::error(
            "CAP-005",
            format!("{context}: provider must have 'base_url' or 'endpoint'"),
        ));
    }

    // CAP-008: base_url must parse as a valid URL.
    // Skip validation when URL contains template references (e.g. {env.VAR})
    // since these are resolved at runtime, not parse-time.
    let contains_template = |s: &str| s.contains('{');
    if has_base_url
        && !contains_template(&config.base_url)
        && url::Url::parse(&config.base_url).is_err()
    {
        issues.push(Issue::error(
            "CAP-008",
            // Never the value: it may hold a key, and text that does not parse
            // cannot be redacted.
            format!("{context}: base_url is not a valid URL"),
        ));
    }

    if has_endpoint
        && !contains_template(&config.endpoint)
        && url::Url::parse(&config.endpoint).is_err()
    {
        issues.push(Issue::error(
            "CAP-008",
            format!("{context}: endpoint is not a valid URL"),
        ));
    }

    // CAP-008: path must start with '/'.
    if has_path && !config.path.starts_with('/') {
        issues.push(Issue::warning(
            "CAP-008",
            format!("{context}: path '{}' should start with '/'", config.path),
        ));
    }

    // CAP-006: dangling placeholders.
    check_placeholders_in_text(
        &config.path,
        context,
        "path",
        schema_props,
        &config.static_params,
        issues,
    );
    check_placeholders_in_text(
        &config.base_url,
        context,
        "base_url",
        schema_props,
        &config.static_params,
        issues,
    );
    check_placeholders_in_text(
        &config.endpoint,
        context,
        "endpoint",
        schema_props,
        &config.static_params,
        issues,
    );

    if let Some(selector) = &config.path_selector {
        check_path_selector(
            selector,
            config,
            service,
            context,
            schema_props,
            input_schema,
            issues,
        );
    }

    for (key, value) in &config.params {
        check_placeholders_in_text(
            value,
            context,
            &format!("params.{key}"),
            schema_props,
            &config.static_params,
            issues,
        );
    }

    for (key, value) in &config.headers {
        check_placeholders_in_text(
            value,
            context,
            &format!("headers.{key}"),
            schema_props,
            &config.static_params,
            issues,
        );
    }

    // CAP-007: static_params must not overlap with params.
    let static_keys: HashSet<&str> = config.static_params.keys().map(String::as_str).collect();
    let param_keys: HashSet<&str> = config.params.keys().map(String::as_str).collect();
    for overlap in static_keys.intersection(&param_keys) {
        issues.push(Issue::warning(
            "CAP-007",
            format!("{context}: key '{overlap}' appears in both 'static_params' and 'params'; static_params will be overridden by caller"),
        ));
    }
}

fn check_path_selector(
    selector: &PathSelectorConfig,
    config: &RestConfig,
    service: &str,
    context: &str,
    schema_props: &HashSet<String>,
    input_schema: &serde_json::Value,
    issues: &mut Vec<Issue>,
) {
    let selector_context = format!("{context}.path_selector");

    if service != "rest" {
        issues.push(Issue::error(
            "CAP-005",
            format!("{selector_context} is only supported for service 'rest'"),
        ));
    }

    let default_path = selector.paths.get(&selector.default);
    let selector_placeholder = format!("{{{}}}", selector.parameter);
    let normalized_default_path =
        default_path.map(|path| path.replace(&selector_placeholder, &selector.default));
    let has_conflicting_path =
        !config.path.is_empty() && normalized_default_path.as_deref() != Some(config.path.as_str());
    if has_conflicting_path || !config.endpoint.is_empty() {
        issues.push(Issue::error(
            "CAP-005",
            format!(
                "{selector_context} cannot be combined with config.endpoint or a config.path that differs from its default path"
            ),
        ));
    }

    if selector.parameter.is_empty() || !schema_props.contains(&selector.parameter) {
        issues.push(Issue::error(
            "CAP-006",
            format!(
                "{selector_context}.parameter '{}' has no matching entry in schema.input.properties",
                selector.parameter
            ),
        ));
    }

    let property_schema = input_schema
        .get("properties")
        .and_then(|properties| properties.get(&selector.parameter));

    if property_schema
        .and_then(|property| property.get("type"))
        .and_then(serde_json::Value::as_str)
        != Some("string")
    {
        issues.push(Issue::error(
            "CAP-006",
            format!(
                "{selector_context}.parameter '{}' must reference a schema property with type 'string'",
                selector.parameter
            ),
        ));
    }

    if selector.default.is_empty() || !selector.paths.contains_key(&selector.default) {
        issues.push(Issue::error(
            "CAP-005",
            format!(
                "{selector_context}.default '{}' has no matching entry in path_selector.paths",
                selector.default
            ),
        ));
    }

    for (value, path) in &selector.paths {
        if !path.starts_with('/') {
            issues.push(Issue::error(
                "CAP-008",
                format!("{selector_context}.paths.{value} '{path}' should start with '/'"),
            ));
        }
        check_placeholders_in_text(
            path,
            &selector_context,
            &format!("paths.{value}"),
            schema_props,
            &config.static_params,
            issues,
        );
    }

    check_path_selector_schema(selector, &selector_context, property_schema, issues);
}

fn check_path_selector_schema(
    selector: &PathSelectorConfig,
    selector_context: &str,
    property_schema: Option<&serde_json::Value>,
    issues: &mut Vec<Issue>,
) {
    let enum_values = property_schema
        .and_then(|property| property.get("enum"))
        .and_then(serde_json::Value::as_array);
    let enum_strings = enum_values.and_then(|values| {
        let strings: Option<HashSet<&str>> = values.iter().map(serde_json::Value::as_str).collect();
        strings.filter(|items| !items.is_empty())
    });

    if let Some(enum_strings) = enum_strings {
        let path_keys: HashSet<&str> = selector.paths.keys().map(String::as_str).collect();
        for missing in enum_strings.difference(&path_keys) {
            issues.push(Issue::error(
                "CAP-006",
                format!("{selector_context}.paths has no entry for schema enum value '{missing}'"),
            ));
        }
        for extra in path_keys.difference(&enum_strings) {
            issues.push(Issue::error(
                "CAP-006",
                format!(
                    "{selector_context}.paths entry '{extra}' is not declared in the schema enum"
                ),
            ));
        }

        if !enum_strings.contains(selector.default.as_str()) {
            issues.push(Issue::error(
                "CAP-006",
                format!(
                    "{selector_context}.default '{}' is not declared in the schema enum",
                    selector.default
                ),
            ));
        }
    } else {
        issues.push(Issue::error(
            "CAP-006",
            format!(
                "{selector_context}.parameter '{}' must declare a non-empty string enum",
                selector.parameter
            ),
        ));
    }

    let schema_default = property_schema
        .and_then(|property| property.get("default"))
        .and_then(serde_json::Value::as_str);
    if schema_default != Some(selector.default.as_str()) {
        issues.push(Issue::error(
            "CAP-006",
            format!(
                "{selector_context}.default '{}' must match the schema default",
                selector.default
            ),
        ));
    }
}

// ── CAP-006 placeholder helpers ───────────────────────────────────────────────

/// A system reference or a declared input's root, shared with credential
/// header checks. Expression exemptions belong to each caller, not here.
pub(crate) fn is_known_placeholder(placeholder: &str, schema_props: &HashSet<String>) -> bool {
    const RUNTIME_PLACEHOLDERS: &[&str] = &[
        "access_token",
        "refresh_token",
        "api_key",
        "bearer_token",
        "auth_token",
        "timestamp",
    ];
    if placeholder.starts_with("env.")
        || placeholder.starts_with("keychain.")
        || placeholder.starts_with("oauth.")
        || RUNTIME_PLACEHOLDERS.contains(&placeholder)
        || placeholder.ends_with("_auth_header")
    {
        return true;
    }

    // Preserve the validator's array-index precedence over dotted access.
    let root = if let Some(index) = placeholder.find('[') {
        &placeholder[..index]
    } else if let Some(index) = placeholder.find('.') {
        &placeholder[..index]
    } else {
        placeholder
    };
    !placeholder.is_empty() && schema_props.contains(root)
}

/// Whether a call has a value for `{placeholder}`: it is exactly an input or a
/// fixed value, whatever its name looks like, or known in another way.
pub(super) fn is_filled(
    placeholder: &str,
    schema_props: &HashSet<String>,
    fixed: &HashMap<String, serde_json::Value>,
) -> bool {
    schema_props.contains(placeholder)
        || fixed.contains_key(placeholder)
        || is_known_placeholder(placeholder, schema_props)
}

/// Scan `text` for `{placeholder}` patterns and report any that no call fills.
///
/// Skips `{env.VAR}` style references — those are not schema parameters.
fn check_placeholders_in_text(
    text: &str,
    context: &str,
    field: &str,
    schema_props: &HashSet<String>,
    fixed: &HashMap<String, serde_json::Value>,
    issues: &mut Vec<Issue>,
) {
    for placeholder in extract_placeholders(text) {
        // Template expressions (e.g. {{input.wait ? 'wait' : ''}}) start with
        // '{' when the outer braces have already been stripped.  These are
        // evaluated at runtime, not simple schema references.
        if placeholder.starts_with('{') || placeholder.contains('?') {
            continue;
        }

        if !is_filled(&placeholder, schema_props, fixed) {
            issues.push(Issue::error(
                "CAP-006",
                format!(
                    "{context}.{field}: placeholder '{{{placeholder}}}' has no matching entry in schema.input.properties"
                ),
            ));
        }
    }
}

// ── CAP-009 ───────────────────────────────────────────────────────────────────

/// CAP-009: Duplicate capability names across files.
///
/// Returns `(file_path, Issue)` pairs so callers can attach them to the right file.
pub(super) fn check_duplicate_names(
    caps: &[(String, CapabilityDefinition)],
) -> Vec<(String, Issue)> {
    let mut seen: HashMap<&str, &str> = HashMap::new(); // name -> first_path
    let mut results = Vec::new();

    for (path, cap) in caps {
        if cap.name.is_empty() {
            continue;
        }
        match seen.get(cap.name.as_str()) {
            Some(&first_path) => {
                results.push((
                    path.clone(),
                    Issue::warning(
                        "CAP-009",
                        format!(
                            "capability name '{}' is also defined in '{}'; the last-loaded definition wins",
                            cap.name, first_path
                        ),
                    ).with_field("name"),
                ));
            }
            None => {
                seen.insert(&cap.name, path);
            }
        }
    }

    results
}

// ── CAP-010 ───────────────────────────────────────────────────────────────────

/// Warn when the file stem (sans extension) does not match the `name` field.
///
/// This is informational — mismatches lead to confusion but are not blocking.
pub(super) fn check_path_label(file_path: &str, name: &str, issues: &mut Vec<Issue>) {
    let stem = std::path::Path::new(file_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    if !stem.is_empty() && !name.is_empty() && stem != name {
        issues.push(Issue::warning(
            "CAP-010",
            format!("file name '{stem}.yaml' does not match capability name '{name}'; rename the file to match"),
        ).with_field("name"));
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Extract all `{placeholder}` names from a string.
pub(super) fn extract_placeholders(text: &str) -> impl Iterator<Item = String> + '_ {
    let mut out = Vec::new();
    let mut chars = text.char_indices().peekable();

    while let Some((i, ch)) = chars.next() {
        if ch == '{' {
            let start = i + 1;
            let mut end = start;
            for (j, c) in chars.by_ref() {
                if c == '}' {
                    end = j;
                    break;
                }
            }
            if end > start {
                out.push(text[start..end].to_string());
            }
        }
    }

    out.into_iter()
}
