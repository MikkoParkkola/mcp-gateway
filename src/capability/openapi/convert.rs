// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `OpenAPI` -> capability conversion engine.
//!
//! Single responsibility: drive spec parsing, SSRF-guarded fetching, and
//! capability generation. Holds the SSRF hardening on `convert_url`.

use std::fmt::Write;
use std::fs;

use serde_json::Value;
use tracing::{debug, info};

use crate::security::http_diagnostics::answering_host;
use crate::security::sanitize::redact_url_for_diagnostics;
use crate::security::{safe_reqwest_message, validate_url_not_ssrf};
use crate::yaml::{Error as OverBudget, Meter, double_quoted};
use crate::{Error, Result};

use super::auth::{KeyOwner, ResolvedAuth, fixed_address, is_absolute};
use super::generated::{AuthTemplate, CacheTemplate, GeneratedCapability};
use super::model::{OpenApiComponents, OpenApiOperation, OpenApiParameter, OpenApiSpec};
use super::refs::{resolve_parameter, resolve_request_body};
use super::sanitize::{
    filled_by_caller, refuse_secret_name, sanitize_description, schema_block, yaml_scalar,
};
use super::schemas::{build_input_schema, build_output_schema, drop_empty_address_defaults};

/// Address given to tools whose document names none; the operator edits it.
const PLACEHOLDER_ADDRESS: &str = "https://api.example.com";

/// The most a downloaded API description may carry: twice the largest
/// published one known.
pub(crate) const SPEC_LIMIT: usize = 64 * 1024 * 1024;

/// `OpenAPI` to Capability converter
pub struct OpenApiConverter {
    /// Base name prefix for generated capabilities
    prefix: Option<String>,
    /// Default auth configuration
    default_auth: Option<AuthTemplate>,
    /// Default cache configuration
    default_cache: Option<CacheTemplate>,
    /// Host used when the spec's `servers` block is empty or relative
    /// (e.g. `/api/v3`).  Set automatically by `convert_url` to the host of
    /// the fetched spec.
    host_override: Option<String>,
}

/// Message for a failed `OpenAPI` spec fetch. (MIK-8660 seam)
fn fetch_error_message(e: &reqwest::Error) -> String {
    crate::security::http_diagnostics::ssrf_refusal(e).map_or_else(
        || safe_reqwest_message("Failed to fetch OpenAPI spec", e),
        |refused| format!("Failed to fetch OpenAPI spec: {refused}"),
    )
}

/// The refusal of a description whose copies cost too much. A refusal for
/// another reason keeps its own words.
fn over_budget(error: &OverBudget) -> Error {
    Error::Config(format!("Failed to expand OpenAPI spec: {error}"))
}

impl OpenApiConverter {
    /// Create a new converter with default settings
    #[must_use]
    pub fn new() -> Self {
        Self {
            prefix: None,
            default_auth: None,
            default_cache: Some(CacheTemplate {
                strategy: "exact".to_string(),
                ttl: 300,
            }),
            host_override: None,
        }
    }

    /// Set the host used to absolute-ify a relative `servers` URL.
    ///
    /// Typical use: when the `OpenAPI` `servers` block contains only a path
    /// (e.g. `/api/v3`, as in the Petstore sample), set this to the host
    /// portion of the fetched spec URL so the generated capabilities have a
    /// valid absolute `base_url`.
    #[must_use]
    pub fn with_host_override(mut self, host: &str) -> Self {
        // An empty one would leave `base_url` empty, which no path is checked against.
        self.host_override = (!host.is_empty()).then(|| host.to_string());
        self
    }

    /// Set a prefix for generated capability names
    #[must_use]
    pub fn with_prefix(mut self, prefix: &str) -> Self {
        self.prefix = Some(prefix.to_string());
        self
    }

    /// Set default auth configuration for all capabilities
    #[must_use]
    pub fn with_default_auth(mut self, auth: AuthTemplate) -> Self {
        self.default_auth = Some(auth);
        self
    }

    /// Set default cache configuration
    #[must_use]
    pub fn with_default_cache(mut self, cache: CacheTemplate) -> Self {
        self.default_cache = Some(cache);
        self
    }

    /// Convert an `OpenAPI` spec file to capabilities
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or the spec cannot be parsed.
    pub fn convert_file(&self, path: &str) -> Result<Vec<GeneratedCapability>> {
        let content = fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("Failed to read OpenAPI spec: {e}")))?;

        self.convert_string(&content)
    }

    /// Convert an `OpenAPI` spec string to capabilities
    ///
    /// # Errors
    ///
    /// Returns an error if the content cannot be parsed as YAML or JSON.
    pub fn convert_string(&self, content: &str) -> Result<Vec<GeneratedCapability>> {
        // JSON first (most specs are served as JSON), else YAML. What parsing
        // cost is where the conversion's own copies start counting.
        let (spec, mut spent) = crate::yaml::from_json_or_yaml::<OpenApiSpec>(content)
            .map_err(|e| Error::Config(format!("Failed to parse OpenAPI spec: {}", e.yaml)))?;

        self.convert_spec(&spec, &mut spent)
    }

    /// Fetch an `OpenAPI` spec from `url`, parse it, and convert it to
    /// capabilities.
    ///
    /// The host portion of `url` is automatically set as the converter's
    /// [`with_host_override`](Self::with_host_override) so that relative `servers` entries (such as
    /// Petstore's `/api/v3`) resolve to absolute URLs in the generated
    /// capability YAML.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL cannot be fetched, the response is not a
    /// success status, or the spec cannot be parsed.
    pub async fn convert_url(&mut self, url: &str) -> Result<Vec<GeneratedCapability>> {
        let parsed = url::Url::parse(url)
            .map_err(|e| Error::Config(format!("Invalid OpenAPI spec URL: {e}")))?;
        let host = redact_url_for_diagnostics(url);
        info!(url = %host, "Fetching OpenAPI spec");

        // SSRF guard: reject private/reserved/loopback targets before any
        // outbound fetch, matching every other capability fetch path
        // (jsonrpc, graphql, executor, discovery, transport). The literal-URL
        // pre-check fails fast on obvious IP targets; the client below then
        // uses PinningResolver (validates every resolved IP, closing the
        // DNS-rebinding window, MIK-4019) and a redirect policy that re-checks
        // each hop, so a public URL cannot redirect into an internal address.
        // Validated unconditionally because convert_url carries no
        // AppState/config — a CLI-supplied spec URL is untrusted input.
        validate_url_not_ssrf(url)?;

        // Capture the host:port so relative `servers` blocks produce a
        // valid absolute base_url in the generated capability YAML.
        if self.host_override.is_none() {
            let scheme = parsed.scheme();
            let host = parsed.host_str().unwrap_or("");
            if !host.is_empty() {
                let port = parsed.port().map_or_else(String::new, |p| format!(":{p}"));
                self.host_override = Some(format!("{scheme}://{host}{port}"));
            }
        }

        let client = crate::security::ssrf::pinned_client_builder()
            .map_err(|e| Error::Config(format!("Failed to build HTTP client: {e}")))?
            .user_agent(format!("mcp-gateway/{}", env!("CARGO_PKG_VERSION")))
            .redirect(crate::security::ssrf::ssrf_redirect_policy())
            .build()
            .map_err(|e| Error::Config(format!("Failed to build HTTP client: {e}")))?;
        self.convert_fetched(&client, url).await
    }

    /// The fetch half of [`Self::convert_url`], which has checked `url` and
    /// built the pinned `client`.
    pub(super) async fn convert_fetched(
        &self,
        client: &reqwest::Client,
        url: &str,
    ) -> Result<Vec<GeneratedCapability>> {
        let sent = client.get(url).send().await;
        let response = sent.map_err(|e| Error::Config(fetch_error_message(&e)))?;

        if !response.status().is_success() {
            return Err(Error::Config(format!(
                "OpenAPI spec fetch failed: HTTP {}",
                response.status()
            )));
        }

        let unread = "Failed to read OpenAPI spec body";
        let host = answering_host(&response);
        let whole = crate::transport::read_within(response, SPEC_LIMIT)
            .await
            .map_err(|e| Error::Config(e.message(unread, &host)))?;
        let body = whole.text().await;
        let body = body.map_err(|e| Error::Config(safe_reqwest_message(unread, &e)))?;

        self.convert_string(&body)
    }

    /// Convert a parsed `OpenAPI` spec to capabilities; every copy it makes
    /// is charged to `spent`, one total for all operations.
    fn convert_spec(
        &self,
        spec: &OpenApiSpec,
        spent: &mut Meter,
    ) -> Result<Vec<GeneratedCapability>> {
        let version = spec
            .openapi
            .as_deref()
            .or(spec.swagger.as_deref())
            .unwrap_or("unknown");
        info!(title = %spec.info.title, version = %version, "Converting OpenAPI spec");

        let empty_components = OpenApiComponents::default();
        let components = spec.components.as_ref().unwrap_or(&empty_components);

        // Get base URL. If the servers block is missing or its URL is relative
        // (e.g. "/api/v3"), fall back to the override host supplied on the
        // converter (set automatically when importing from a URL) or a
        // placeholder the operator must edit before deploying.
        let raw_base = spec
            .servers
            .as_ref()
            .and_then(|s| s.first())
            .map(|s| s.url.clone());
        // It is appended to the host as text: `@…` or `.…` would change the host.
        if let Some(raw) = raw_base.as_deref()
            && !(raw.is_empty() || raw.starts_with('/') || is_absolute(raw))
        {
            return Err(Error::Config(format!(
                "the server address {raw:?} is neither a whole address nor a path that starts \
                 with `/`; write one of the two in `servers`; nothing was imported"
            )));
        }
        let base_url = Self::resolve_base_url(raw_base.as_deref(), self.host_override.as_deref());

        // A path is appended to the address as text, so one that starts with
        // `@` or `.` would send the calls, and the key, to another host.
        let address = fixed_address(&base_url);
        if let Some(address) = &address {
            for (path, methods) in &spec.paths {
                let called = fixed_address(&format!("{base_url}{path}"));
                if methods.keys().any(|method| Self::is_http_method(method))
                    && called.is_none_or(|url| url.origin() != address.origin())
                {
                    return Err(Error::Config(format!(
                        "the path {path:?} would send calls to another host than the document's \
                         server address, {}; nothing was imported",
                        address.origin().ascii_serialization()
                    )));
                }
            }
        }

        // Detect the best-match security scheme.
        // Its credential is named after the address the tools call, or after
        // the document's title when that address is only the placeholder.
        // Without one fixed host the caller would choose where the key goes,
        // so a given key is refused there too.
        let mut auth_scheme = self.pick_security_scheme(components);
        if auth_scheme.is_some() || self.default_auth.is_some() {
            let address = address.ok_or_else(|| {
                Error::Config(
                    "the document's server address names no single host, so no key can be sent \
                     there safely; put the real address in `servers`; nothing was imported"
                        .to_string(),
                )
            })?;
            let given = self.host_override.is_some()
                || raw_base.as_deref().is_some_and(is_absolute)
                || Some(address.origin()) != fixed_address(PLACEHOLDER_ADDRESS).map(|u| u.origin());
            let owner = if given {
                KeyOwner::Address(&address)
            } else {
                KeyOwner::Title(&spec.info.title)
            };
            auth_scheme = auth_scheme.map(|auth| auth.owned_by(&owner));
        }
        let auth_required = auth_scheme.is_some();

        let mut capabilities = Vec::new();

        for (path, methods) in &spec.paths {
            for (method, operation) in methods {
                if !Self::is_http_method(method) {
                    continue;
                }
                let cap = self.convert_operation(
                    &base_url,
                    path,
                    method,
                    operation,
                    components,
                    auth_scheme.as_ref(),
                    spent,
                )?;
                capabilities.push((path.as_str(), method.as_str(), cap));
            }
        }

        // Name order, then path, then method (case-blind, then the key as
        // written, so `get` and `GET` on one path still have one order): the
        // maps walked above have no order of their own, and two operations
        // can share a tool name.
        capabilities.sort_by(|(pa, ma, a), (pb, mb, b)| {
            a.name
                .cmp(&b.name)
                .then_with(|| pa.cmp(pb))
                .then_with(|| ma.to_ascii_uppercase().cmp(&mb.to_ascii_uppercase()))
                .then_with(|| ma.cmp(mb))
        });
        let capabilities: Vec<GeneratedCapability> =
            capabilities.into_iter().map(|(_, _, cap)| cap).collect();

        info!(
            count = capabilities.len(),
            auth = auth_required,
            "Generated capabilities"
        );
        Ok(capabilities)
    }

    /// True if `method` is one of the standard HTTP operation verbs used by
    /// `OpenAPI`. Any other key under a path (e.g. `parameters`, `summary`,
    /// `servers`) is ignored at conversion time.
    fn is_http_method(method: &str) -> bool {
        matches!(
            method.to_ascii_lowercase().as_str(),
            "get" | "post" | "put" | "patch" | "delete" | "head" | "options" | "trace"
        )
    }

    /// Pick a representative security scheme from `components.securitySchemes`.
    ///
    /// Preference order: bearer > `api_key` > oauth2 > basic. Among schemes of
    /// one preference the name that sorts first wins, so one document always
    /// gives one `auth:` block; the full mapping is emitted there.
    #[allow(clippy::unused_self)]
    fn pick_security_scheme(&self, components: &OpenApiComponents) -> Option<ResolvedAuth> {
        let mut schemes: Vec<_> = components.security_schemes.iter().collect();
        if schemes.is_empty() {
            return None;
        }
        schemes.sort_by_key(|(name, _)| *name);

        // Prefer bearer HTTP auth.
        for &(name, scheme) in &schemes {
            let t = scheme.scheme_type.to_ascii_lowercase();
            if t == "http" && scheme.scheme.as_deref() == Some("bearer") {
                return Some(ResolvedAuth::bearer(name));
            }
        }
        // Then apiKey (header or query).
        for &(name, scheme) in &schemes {
            if scheme.scheme_type.eq_ignore_ascii_case("apikey") {
                return Some(ResolvedAuth::api_key(name, scheme));
            }
        }
        // Then oauth2.
        for &(name, scheme) in &schemes {
            if scheme.scheme_type.eq_ignore_ascii_case("oauth2") {
                return Some(ResolvedAuth::oauth2(name));
            }
        }
        // Finally basic.
        for &(name, scheme) in &schemes {
            let t = scheme.scheme_type.to_ascii_lowercase();
            if t == "http" && scheme.scheme.as_deref() == Some("basic") {
                return Some(ResolvedAuth::basic(name));
            }
        }
        // Unknown — emit a bearer placeholder so the capability still lists auth.
        schemes.first().map(|(n, _)| ResolvedAuth::bearer(n))
    }

    /// Resolve the base URL from the `OpenAPI` `servers` block, combining it
    /// with an optional host override when the spec supplies only a path.
    pub(crate) fn resolve_base_url(raw: Option<&str>, host_override: Option<&str>) -> String {
        let raw = raw.unwrap_or("");
        if raw.is_empty() {
            return host_override.unwrap_or(PLACEHOLDER_ADDRESS).to_string();
        }
        // Absolute URL — use as-is.
        if is_absolute(raw) {
            return raw.to_string();
        }
        // Relative path (e.g. "/api/v3"). Combine with host override or emit
        // an example placeholder so the operator notices they must edit it.
        if let Some(host) = host_override {
            let host = host.trim_end_matches('/');
            return format!("{host}{raw}");
        }
        format!("{PLACEHOLDER_ADDRESS}{raw}")
    }

    /// Convert a single operation to a capability
    #[allow(clippy::too_many_arguments)]
    fn convert_operation(
        &self,
        base_url: &str,
        path: &str,
        method: &str,
        op: &OpenApiOperation,
        components: &OpenApiComponents,
        auth_scheme: Option<&ResolvedAuth>,
        spent: &mut Meter,
    ) -> Result<GeneratedCapability> {
        // Generate capability name: prefer operationId, otherwise synthesise
        // one from `method_path` (so multiple ops on the same path remain
        // unique).
        let name = if let Some(ref id) = op.operation_id {
            self.format_name(id)
        } else {
            let slug = path.trim_start_matches('/').replace(['/', '{', '}'], "_");
            self.format_name(&format!("{method}_{slug}"))
        };

        debug!(name = %name, path = %path, method = %method, "Converting operation");

        // Build description (summary preferred, falls back to description,
        // then to a synthesized "METHOD /path" string).  Sanitize to strip
        // hidden instructions / control characters / oversized blobs.
        let raw_description = op
            .summary
            .clone()
            .or_else(|| op.description.clone())
            .unwrap_or_else(|| format!("{} {}", method.to_uppercase(), path));
        let description = sanitize_description(&raw_description);

        // Resolve $refs on every parameter before schema generation.
        let resolved_params: Vec<&OpenApiParameter> = op
            .parameters
            .iter()
            .filter_map(|p| resolve_parameter(p, components))
            // The document fixes the server: a caller's `Host` header would
            // name another one, and a call with it is refused.
            .filter(|p| {
                !(p.location.eq_ignore_ascii_case("header") && p.name.eq_ignore_ascii_case("host"))
            })
            .collect();
        for param in &resolved_params {
            refuse_secret_name(&param.name, path)?;
        }

        // Resolve $ref on the request body (if any).
        let resolved_body = op
            .request_body
            .as_ref()
            .and_then(|b| resolve_request_body(b, components));

        // Build input schema from resolved parameters and request body.
        let mut input_schema =
            build_input_schema(&resolved_params, resolved_body, components, spent)
                .map_err(|e| over_budget(&e))?;
        drop_empty_address_defaults(&mut input_schema, &format!("{base_url}{path}"));

        // Build output schema from responses
        let output_schema =
            build_output_schema(&op.responses, spent).map_err(|e| over_budget(&e))?;

        // Build the YAML
        let yaml = self.build_yaml(
            &name,
            &description,
            base_url,
            path,
            method,
            &resolved_params,
            &input_schema,
            &output_schema,
            auth_scheme,
        );
        spent.charge_text(yaml.len()).map_err(|e| over_budget(&e))?;

        Ok(GeneratedCapability { name, yaml })
    }

    /// Format a capability name
    pub(crate) fn format_name(&self, raw: &str) -> String {
        let cleaned = raw
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect::<String>()
            .to_lowercase();

        // Remove duplicate underscores
        let mut result = String::new();
        let mut prev_underscore = false;
        for c in cleaned.chars() {
            if c == '_' {
                if !prev_underscore {
                    result.push(c);
                }
                prev_underscore = true;
            } else {
                result.push(c);
                prev_underscore = false;
            }
        }

        // Apply prefix
        if let Some(ref prefix) = self.prefix {
            format!("{}_{}", prefix, result.trim_matches('_'))
        } else {
            result.trim_matches('_').to_string()
        }
    }

    /// Build the capability YAML
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn build_yaml(
        &self,
        name: &str,
        description: &str,
        base_url: &str,
        path: &str,
        method: &str,
        params: &[&OpenApiParameter],
        input_schema: &Value,
        output_schema: &Value,
        auth_scheme: Option<&ResolvedAuth>,
    ) -> String {
        // Build header params — excluded when header is injected by the auth
        // layer (e.g. `Authorization`).
        let header_params: Vec<_> = params
            .iter()
            .filter(|p| p.location.eq_ignore_ascii_case("header"))
            .filter(|p| {
                auth_scheme
                    .and_then(|a| a.header.as_deref())
                    .is_none_or(|h| !h.eq_ignore_ascii_case(&p.name))
            })
            .collect();

        // Build query params — excluded when matching the auth query param.
        let query_params: Vec<_> = params
            .iter()
            .filter(|p| p.location.eq_ignore_ascii_case("query"))
            .filter(|p| {
                auth_scheme
                    .and_then(|a| a.query_param.as_deref())
                    .is_none_or(|q| q != p.name)
            })
            .collect();

        let mut yaml = String::new();

        // Header comment
        let first_line = description
            .lines()
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(name);
        let _ = writeln!(yaml, "# Auto-generated from OpenAPI spec");
        // YAML ends a comment at more line breaks than `lines` splits on.
        let _ = writeln!(yaml, "# {}", yaml_scalar(first_line));
        yaml.push('\n');

        // Basic info
        yaml.push_str("fulcrum: \"1.0\"\n");
        let _ = writeln!(yaml, "name: {}", yaml_scalar(name));
        let _ = writeln!(yaml, "description: {}", yaml_scalar(description));
        yaml.push('\n');

        // Schema
        yaml.push_str("schema:\n  input:\n");
        yaml.push_str(&schema_block(input_schema));
        yaml.push_str("  output:\n");
        yaml.push_str(&schema_block(output_schema));
        yaml.push('\n');

        // Provider
        yaml.push_str("providers:\n  primary:\n    service: rest\n    cost_per_call: 0\n    timeout: 30\n    config:\n");
        let _ = writeln!(yaml, "      base_url: {}", yaml_scalar(base_url));
        let _ = writeln!(yaml, "      path: {}", yaml_scalar(path));
        let _ = writeln!(yaml, "      method: {}", method.to_uppercase());

        // Headers
        if !header_params.is_empty() {
            yaml.push_str("      headers:\n");
            for param in &header_params {
                let _ = writeln!(yaml, "        {}", filled_by_caller(&param.name));
            }
        }

        // Query params
        if !query_params.is_empty() {
            yaml.push_str("      params:\n");
            for param in &query_params {
                let _ = writeln!(yaml, "        {}", filled_by_caller(&param.name));
            }
        }

        yaml.push('\n');

        // Cache — only emit for safe methods.
        let safe_method = method.eq_ignore_ascii_case("get") || method.eq_ignore_ascii_case("head");
        if safe_method && let Some(ref cache) = self.default_cache {
            yaml.push_str("cache:\n");
            let _ = writeln!(yaml, "  strategy: {}", cache.strategy);
            let _ = writeln!(yaml, "  ttl: {}", cache.ttl);
            yaml.push('\n');
        }

        // Auth
        yaml.push_str("auth:\n");
        if let Some(auth) = auth_scheme {
            yaml.push_str("  required: true\n");
            // CLI `--auth-key` flag wins over the auto-detected key.
            let (auth_type, key, description, header, prefix) =
                if let Some(ref override_tpl) = self.default_auth {
                    (
                        override_tpl.auth_type.clone(),
                        override_tpl.key.clone(),
                        override_tpl.description.clone(),
                        auth.header.clone(),
                        auth.prefix.clone(),
                    )
                } else {
                    (
                        auth.auth_type.clone(),
                        auth.key.clone(),
                        auth.description.clone(),
                        auth.header.clone(),
                        auth.prefix.clone(),
                    )
                };
            let _ = writeln!(yaml, "  type: {auth_type}");
            let _ = writeln!(yaml, "  key: {key}");
            let _ = writeln!(yaml, "  description: {}", yaml_scalar(&description));
            if let Some(h) = header {
                let _ = writeln!(yaml, "  header: {}", double_quoted(&h));
            }
            if let Some(q) = &auth.query_param {
                let _ = writeln!(yaml, "  param: {}", double_quoted(q));
            }
            if let Some(p) = prefix {
                let _ = writeln!(yaml, "  prefix: {p}");
            }
        } else if let Some(ref auth) = self.default_auth {
            // No scheme detected but the operator pinned an auth key on the
            // CLI — emit it so the capability is still usable.
            yaml.push_str("  required: true\n");
            let _ = writeln!(yaml, "  type: {}", auth.auth_type);
            let _ = writeln!(yaml, "  key: {}", auth.key);
            let _ = writeln!(yaml, "  description: {}", yaml_scalar(&auth.description));
        } else {
            yaml.push_str("  required: false\n  type: none\n");
        }
        yaml.push('\n');

        // Metadata
        yaml.push_str("metadata:\n  category: api\n  tags: [openapi, generated]\n  cost_category: unknown\n  execution_time: medium\n");
        let _ = writeln!(yaml, "  read_only: {safe_method}");

        yaml
    }
}

impl Default for OpenApiConverter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(tp5)]
#[cfg(test)]
mod fetch_error_tests {
    use super::*;

    #[tokio::test]
    async fn a_blocked_redirect_names_its_ssrf_reason() {
        // Nothing listens on a reserved test port (src/test_ports.rs).
        let closed = crate::test_ports::reserved_port();
        let app = axum::Router::new().route(
            "/spec",
            axum::routing::get(move || async move {
                axum::response::Redirect::temporary(&format!("http://127.0.0.1:{closed}/"))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(crate::security::ssrf::ssrf_redirect_policy())
            .build()
            .expect("client");
        let result = tokio::time::timeout(
            crate::test_wait::HANG_BOUND,
            client.get(format!("http://127.0.0.1:{port}/spec")).send(),
        )
        .await
        .expect("bounded");
        let error = result.expect_err("the SSRF-blocked redirect must fail");
        let message = fetch_error_message(&error);
        assert!(
            message.contains("SSRF blocked"),
            "expected SSRF reason in: {message}"
        );
    }

    /// The key a spec address may carry; no message repeats it.
    const ADDRESS_KEY: &str = "cli-spec-key-58ac02";

    #[tokio::test]
    async fn a_refused_connection_message_has_no_address() {
        let closed = crate::test_ports::reserved_port();
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("client");
        let url = format!("http://127.0.0.1:{closed}/spec?key={ADDRESS_KEY}");
        let error = tokio::time::timeout(crate::test_wait::HANG_BOUND, client.get(url).send())
            .await
            .expect("bounded")
            .expect_err("nothing listens there");
        let message = fetch_error_message(&error);
        assert!(
            message.starts_with("Failed to fetch OpenAPI spec: "),
            "{message}"
        );
        assert!(!message.contains(ADDRESS_KEY), "{message}");
    }

    #[tokio::test]
    async fn an_unparseable_spec_address_is_not_repeated() {
        let error = OpenApiConverter::new()
            .convert_url(&format!("spec.example/openapi?key={ADDRESS_KEY}"))
            .await
            .expect_err("an address without a scheme is refused");
        let message = error.to_string();
        assert!(
            message.contains("Invalid OpenAPI spec URL"),
            "premise: {message}"
        );
        assert!(!message.contains(ADDRESS_KEY), "{message}");
    }
}
