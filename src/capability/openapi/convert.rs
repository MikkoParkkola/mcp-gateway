// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `OpenAPI` -> capability conversion engine.
//!
//! Single responsibility: drive spec parsing, SSRF-guarded fetching, and
//! capability generation. Holds the SSRF hardening on `convert_url`.

use std::collections::HashMap;
use std::fmt::Write;
use std::fs;
use std::rc::Rc;

use serde_json::Value;
use tracing::{debug, info};

use crate::security::http_diagnostics::answering_host;
use crate::security::sanitize::redact_url_for_diagnostics;
use crate::security::{safe_reqwest_message, validate_url_not_ssrf};
use crate::transport::same_origin;
use crate::yaml::{Error as OverBudget, Meter, double_quoted};
use crate::{Error, Result};

use super::generated::{AuthTemplate, CacheTemplate, GeneratedCapability};
use super::inputs::{self, Fault, Inputs, Template};
use super::model::{OpenApiComponents, OpenApiOperation, OpenApiSpec};
use super::names::{self, Named, Place};
use super::report::{Converted, NotImported, Servers, SignInNotes};
use super::sanitize::{json_line, sanitize_description, schema_block, yaml_scalar};
use super::schemas::build_output_schema;
use super::servers::{Address, Entry, NOT_FOR_THIS_KEY, Source, refuse_other_host};
use super::sign_in::{Carried, SignIns};
use crate::capability::definition::creates_caller_addressed_external_state;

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
    /// (e.g. `/api/v3`), whatever address the spec was fetched from.
    host_override: Option<String>,
}

/// What all operations of one document share.
struct Shared<'a> {
    main: std::result::Result<Rc<Address>, &'static str>,
    /// `main` for a tool that sends a key, where that is another address.
    main_with_key: Option<Rc<Address>>,
    origin: Option<&'a str>,
    source: &'a Source,
    sign_ins: SignIns<'a>,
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
pub(super) fn over_budget(error: &OverBudget) -> Error {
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

    /// Set a prefix for generated capability names, cleaned like a name
    #[must_use]
    pub fn with_prefix(mut self, prefix: &str) -> Self {
        self.prefix = Some(names::clean(prefix)).filter(|prefix| !prefix.is_empty());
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

    /// Convert an `OpenAPI` spec file to capabilities. An operation that gives
    /// none is only named in the log.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or the spec cannot be parsed.
    pub fn convert_file(&self, path: &str) -> Result<Vec<GeneratedCapability>> {
        Ok(self.report_file(path)?.tools)
    }

    /// [`Self::convert_file`], with what gave no tool.
    pub(crate) fn report_file(&self, path: &str) -> Result<Converted> {
        let content = fs::read_to_string(path)
            .map_err(|e| Error::Config(format!("Failed to read OpenAPI spec: {e}")))?;

        self.report_string(&content)
    }

    /// Convert an `OpenAPI` spec string to capabilities. An operation that
    /// gives none is only named in the log.
    ///
    /// # Errors
    ///
    /// Returns an error if the content cannot be parsed as YAML or JSON.
    pub fn convert_string(&self, content: &str) -> Result<Vec<GeneratedCapability>> {
        Ok(self.report_string(content)?.tools)
    }

    /// [`Self::convert_string`], with what gave no tool.
    pub(crate) fn report_string(&self, content: &str) -> Result<Converted> {
        self.report_from(content, &Source::default())
    }

    /// [`Self::report_string`] for a document read from `source`.
    pub(crate) fn report_from(&self, content: &str, source: &Source) -> Result<Converted> {
        // JSON first (most specs are served as JSON), else YAML. What parsing
        // cost is where the conversion's own copies start counting.
        let (document, mut spent) = crate::yaml::from_json_or_yaml::<Value>(content)
            .map_err(|e| Error::Config(format!("Failed to parse OpenAPI spec: {}", e.yaml)))?;

        let mut not_imported = NotImported::default();
        let spec = super::document::read(document, &mut spent, &mut not_imported)?;
        let mut converted = self.convert_spec(&spec, source, &mut spent, not_imported)?;
        converted.not_imported.sort();
        Ok(converted)
    }

    /// Fetch an `OpenAPI` spec from `url`, parse it, and convert it to
    /// capabilities. An operation that gives none is only named in the log.
    ///
    /// Relative `servers` entries (such as Petstore's `/api/v3`) are joined to
    /// the host of `url`, unless [`with_host_override`](Self::with_host_override)
    /// names another. A redirect to another host, or from https to http, refuses
    /// such a spec.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL cannot be fetched, the response is not a
    /// success status, or the spec cannot be parsed.
    pub async fn convert_url(&mut self, url: &str) -> Result<Vec<GeneratedCapability>> {
        Ok(self.report_url(url).await?.tools)
    }

    /// [`Self::convert_url`], with what gave no tool.
    pub(crate) async fn report_url(&self, url: &str) -> Result<Converted> {
        url::Url::parse(url)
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

        let client = crate::security::ssrf::pinned_client_builder()
            .map_err(|e| Error::Config(format!("Failed to build HTTP client: {e}")))?
            .user_agent(format!("mcp-gateway/{}", env!("CARGO_PKG_VERSION")))
            .redirect(crate::security::ssrf::ssrf_redirect_policy())
            .build()
            .map_err(|e| Error::Config(format!("Failed to build HTTP client: {e}")))?;
        self.convert_fetched(&client, url).await
    }

    /// The fetch half of [`Self::report_url`], which has checked `url` and
    /// built the pinned `client`.
    pub(super) async fn convert_fetched(
        &self,
        client: &reqwest::Client,
        url: &str,
    ) -> Result<Converted> {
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
        let source = Source::fetched(url, response.url().as_str());
        let whole = crate::transport::read_within(response, SPEC_LIMIT)
            .await
            .map_err(|e| Error::Config(e.message(unread, &host)))?;
        let body = whole.text().await;
        let body = body.map_err(|e| Error::Config(safe_reqwest_message(unread, &e)))?;

        self.report_from(&body, &source)
    }

    /// Convert a parsed `OpenAPI` spec to capabilities; every copy it makes
    /// is charged to `spent`, one total for all operations.
    fn convert_spec(
        &self,
        spec: &OpenApiSpec,
        source: &Source,
        spent: &mut Meter,
        mut not_imported: NotImported,
    ) -> Result<Converted> {
        let version = spec.openapi.as_ref().or(spec.swagger.as_ref());
        info!(title = %spec.title, version = ?version, "Converting OpenAPI spec");

        let empty_components = OpenApiComponents::default();
        let components = spec.components.as_ref().unwrap_or(&empty_components);

        let origin = self.host_override.as_deref().or(source.host.as_deref());
        // The standard reads a missing server as `/`.
        let main = spec.server.clone();
        let main = main.and_then(|entry| entry.unwrap_or_default().finish(origin));
        let main = main.map(Rc::new);
        let main_with_key = main.as_ref().ok().and_then(|main| main.over_https());
        let mut operations = spec.paths.values().flat_map(|methods| methods.values());
        let named = operations.any(|operation| operation.security.is_some());
        let shared = Shared {
            main,
            main_with_key: main_with_key.map(Rc::new),
            origin,
            source,
            sign_ins: SignIns::new(spec, &components.security_schemes, named),
        };
        let tool_names = self.names(spec);
        let mut sign_in = SignInNotes::default();
        let mut calls = Vec::new();
        for (path, methods) in &spec.paths {
            for (method, operation) in methods {
                let Some(named) = tool_names.get(&(path.as_str(), method.as_str())) else {
                    not_imported.skip("other operations took all its names", method, path);
                    continue;
                };
                let found =
                    self.server_and_keys(&shared, operation, path, &named.name, &mut sign_in);
                let (server, auth) = match found {
                    Ok(found) => found,
                    Err(Fault::Skip(why)) => {
                        not_imported.skip(why, method, path);
                        continue;
                    }
                    Err(Fault::Refuse(error)) => return Err(error),
                };
                spent
                    .charge_text(auth.size())
                    .map_err(|e| over_budget(&e))?;
                calls.push((
                    path.as_str(),
                    method.as_str(),
                    operation,
                    server,
                    named,
                    auth,
                ));
            }
        }
        let using = |own: bool| {
            let mine = calls
                .iter()
                .filter(move |call| call.2.server.is_some() == own);
            mine.map(|call| &*call.3)
        };
        let servers = Servers::of(using(false), using(true));
        let joined = calls.iter().any(|call| call.3.joined);
        let joined_to = origin.filter(|_| joined).map(str::to_string);

        let mut capabilities = Vec::new();
        for (path, method, operation, server, named, auth) in calls {
            let base = server.before(path);
            let cap = self.convert_operation(
                &named.name,
                base,
                path,
                method,
                operation,
                components,
                &auth,
                spent,
                &mut sign_in,
            );
            match cap {
                Ok(cap) => capabilities.push((path, method, &named.plain, cap)),
                Err(Fault::Skip(why)) => {
                    not_imported.skip(why, method, path);
                }
                Err(Fault::Refuse(error)) => return Err(error),
            }
        }

        // Name order without the marks, then path, then method (case-blind, then the key as
        // written, so `get` and `GET` on one path still have one order).
        capabilities.sort_by(|(pa, ma, a, _), (pb, mb, b, _)| {
            a.cmp(b)
                .then_with(|| pa.cmp(pb))
                .then_with(|| ma.to_ascii_uppercase().cmp(&mb.to_ascii_uppercase()))
                .then_with(|| ma.cmp(mb))
        });
        let capabilities = self.name_import(spec, &shared, capabilities, spent)?;

        sign_in.keep_only(&capabilities);
        info!(count = capabilities.len(), "Generated capabilities");
        Ok(Converted {
            tools: capabilities,
            not_imported,
            servers,
            sign_in,
            left_out: String::new(),
            joined_to,
        })
    }

    /// The address the tool `name` calls and the keys it sends there. With a
    /// key it can be another address than without one.
    fn server_and_keys(
        &self,
        shared: &Shared<'_>,
        operation: &OpenApiOperation,
        path: &str,
        name: &str,
        notes: &mut SignInNotes,
    ) -> std::result::Result<(Rc<Address>, Carried), Fault> {
        let main = shared.main.as_ref();
        let (server, with_key) = match &operation.server {
            None => {
                let main = main.map_err(|why| shared.source.refusal(why))?;
                (Rc::clone(main), shared.main_with_key.clone())
            }
            Some(own) => {
                let main = main.ok().map(|main| &**main);
                let own = self.own_server(own, shared.origin, main);
                let own = own.map_err(Fault::Skip)?;
                let with_key = own.over_https().map(Rc::new);
                (own, with_key)
            }
        };
        refuse_other_host(&server, path)?;
        // A key is named after the address it goes to.
        let called = with_key.as_ref().unwrap_or(&server);
        // `:80` names the same server behind http, and another one behind https.
        refuse_other_host(called, path)?;
        let (own, given) = (operation.security.as_ref(), self.default_auth.as_ref());
        let keys = shared.sign_ins.carry(own, called, given, name, notes);
        let keys = keys.map_err(Fault::Skip)?;
        let server = with_key.filter(|_| keys.has_key()).unwrap_or(server);
        Ok((server, keys))
    }

    /// Writes into each tool which import it belongs to: the document's own
    /// server stands for all of it. A document that only names servers for
    /// single operations goes by its name alone.
    fn name_import<A, B, C>(
        &self,
        spec: &OpenApiSpec,
        shared: &Shared<'_>,
        tools: Vec<(A, B, C, GeneratedCapability)>,
        spent: &mut Meter,
    ) -> Result<Vec<GeneratedCapability>> {
        let main = shared.main.as_ref();
        let address = main.map_or_else(|_| String::new(), |main| main.url.to_string());
        let title = self.prefix.as_deref().unwrap_or(&spec.title);
        let import = super::access::Entry::of(title, &address);
        spent
            .charge_text(import.size().saturating_mul(tools.len()))
            .map_err(|e| over_budget(&e))?;
        let named = tools.into_iter().map(|(.., tool)| GeneratedCapability {
            yaml: import.put_into(&tool.yaml),
            ..tool
        });
        Ok(named.collect())
    }

    /// The address of a server that an operation or its path names. A key the
    /// user gave was meant for the document's server, so the document cannot
    /// send it to another one.
    fn own_server(
        &self,
        entry: &Entry,
        origin: Option<&str>,
        main: Option<&Address>,
    ) -> std::result::Result<Rc<Address>, &'static str> {
        let own = entry.clone().finish_own(origin)?;
        let same = main.is_some_and(|main| same_origin(&main.url, &own.url));
        if self.default_auth.is_some() && !same {
            return Err(NOT_FOR_THIS_KEY);
        }
        Ok(Rc::new(own))
    }

    /// True if `method` is one of the standard HTTP operation verbs used by
    /// `OpenAPI`. Any other key under a path (e.g. `parameters`, `summary`,
    /// `servers`) is ignored at conversion time.
    pub(super) fn is_http_method(method: &str) -> bool {
        matches!(
            method.to_ascii_lowercase().as_str(),
            "get" | "post" | "put" | "patch" | "delete" | "head" | "options" | "trace"
        )
    }

    /// The name of every tool. An operation that gives none counts as well, so
    /// that nothing is renamed once the gateway can import it.
    fn names<'a>(&self, spec: &'a OpenApiSpec) -> HashMap<Place<'a>, Named> {
        let read = spec.paths.iter().flat_map(|(path, methods)| {
            let each = methods.iter();
            each.map(move |(method, op)| (path, method, op.operation_id.as_deref()))
        });
        let unread = spec.unread.iter();
        let unread = unread.map(|(path, method, id)| (path, method, id.as_deref()));
        let wanted = read.chain(unread).map(|(path, method, id)| {
            let place = (path.as_str(), method.as_str());
            (place, self.plain_name(place, id))
        });
        names::assign(wanted.collect())
    }

    /// The `operationId`, or else a name from method and path, so that several
    /// operations of one path stay apart.
    fn plain_name(&self, (path, method): Place<'_>, id: Option<&str>) -> String {
        match id.filter(|id| !names::clean(id).is_empty()) {
            Some(id) => self.format_name(id),
            None => self.format_name(&format!("{method}_{path}")),
        }
    }

    /// Convert a single operation to a capability
    #[allow(clippy::too_many_arguments)]
    fn convert_operation(
        &self,
        name: &str,
        base_url: &str,
        path: &str,
        method: &str,
        op: &OpenApiOperation,
        components: &OpenApiComponents,
        auth: &Carried,
        spent: &mut Meter,
        notes: &mut SignInNotes,
    ) -> std::result::Result<GeneratedCapability, Fault> {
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

        let inputs = inputs::gather(op, components, auth, (base_url, path, method), spent)?;

        // Build output schema from responses
        let output_schema = build_output_schema(&op.responses, spent)?;

        // Build the YAML
        let yaml = self.build_yaml(
            name,
            &description,
            base_url,
            path,
            method,
            &inputs,
            output_schema.as_ref(),
            auth,
        );
        spent.charge_text(yaml.len())?;

        let tool = GeneratedCapability {
            name: name.to_string(),
            yaml,
        };
        let loaded = tool.loaded().map_err(Fault::Skip)?;
        if inputs.shortened {
            notes.shortened(name);
        }
        if inputs.without_host {
            notes.without_host(name);
        }
        if creates_caller_addressed_external_state(&loaded) {
            notes.admin_only(name);
        }
        // The standard has it ignored. One that is not required is only worth
        // a word where the document says nothing else of a sign-in.
        let undeclared = components.security_schemes.is_empty() && self.default_auth.is_none();
        if !auth.authorizes()
            && op.parameters.iter().any(|parameter| {
                parameter.location == "header"
                    && parameter.name.eq_ignore_ascii_case("authorization")
                    && (parameter.required || undeclared)
            })
        {
            notes.unauthorized(name, auth.key_would_help);
        }
        Ok(tool)
    }

    /// Format a capability name
    pub(crate) fn format_name(&self, raw: &str) -> String {
        let name = names::clean(raw);
        match &self.prefix {
            Some(prefix) => format!("{prefix}_{name}"),
            None => name,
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
        inputs: &Inputs,
        output_schema: Option<&Value>,
        auth: &Carried,
    ) -> String {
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
        yaml.push_str(&schema_block(&inputs.schema));
        if let Some(output_schema) = output_schema {
            yaml.push_str("  output:\n");
            yaml.push_str(&schema_block(output_schema));
        }
        yaml.push('\n');

        // Provider
        yaml.push_str("providers:\n  primary:\n    service: rest\n    cost_per_call: 0\n    timeout: 30\n    config:\n");
        let _ = writeln!(yaml, "      base_url: {}", yaml_scalar(base_url));
        let _ = writeln!(yaml, "      path: {}", yaml_scalar(path));
        let _ = writeln!(yaml, "      method: {}", method.to_uppercase());

        write_inputs(&mut yaml, inputs, auth);

        yaml.push('\n');

        // Only what a cache may keep, which is less than what only reads.
        let cacheable = method.eq_ignore_ascii_case("get") || method.eq_ignore_ascii_case("head");
        if cacheable && let Some(ref cache) = self.default_cache {
            yaml.push_str("cache:\n");
            let _ = writeln!(yaml, "  strategy: {}", cache.strategy);
            let _ = writeln!(yaml, "  ttl: {}", cache.ttl);
            yaml.push('\n');
        }

        // Auth
        yaml.push_str("auth:\n");
        if let Some(auth) = &auth.block {
            yaml.push_str("  required: true\n");
            let _ = writeln!(yaml, "  type: {}", auth.auth_type);
            let _ = writeln!(yaml, "  key: {}", yaml_scalar(&auth.key));
            let _ = writeln!(yaml, "  description: {}", yaml_scalar(&auth.description));
            if let Some(h) = &auth.header {
                let _ = writeln!(yaml, "  header: {}", double_quoted(h));
            }
            if let Some(q) = &auth.query_param {
                let _ = writeln!(yaml, "  param: {}", double_quoted(q));
            }
            if let Some(p) = &auth.prefix {
                let _ = writeln!(yaml, "  prefix: {p}");
            }
            if !auth.scopes.is_empty() {
                let scopes: Vec<_> = auth.scopes.iter().map(|s| double_quoted(s)).collect();
                let _ = writeln!(yaml, "  scopes: [{}]", scopes.join(", "));
            }
        } else {
            yaml.push_str("  required: false\n  type: none\n");
        }
        yaml.push('\n');

        // Metadata
        yaml.push_str("metadata:\n  category: api\n  tags: [openapi, generated]\n  cost_category: unknown\n  execution_time: medium\n");
        let _ = writeln!(
            yaml,
            "  read_only: {}",
            super::access::is_safe_method(method)
        );

        yaml
    }
}

/// Where the request puts each value.
fn write_inputs(yaml: &mut String, inputs: &Inputs, auth: &Carried) {
    let quoted = |name: &str, text: &str| {
        let [name, text] = [name, text].map(double_quoted);
        format!("        {name}: {text}\n")
    };
    if !inputs.fixed.is_empty() {
        yaml.push_str("      static_params:\n");
        for (name, value) in &inputs.fixed {
            let _ = writeln!(
                yaml,
                "        {}: {}",
                double_quoted(name),
                json_line(value)
            );
        }
    }
    // The line of the cookies holds the caller's and the sign-in's.
    let query = inputs.query.iter().chain(&auth.query).collect::<Vec<_>>();
    let headers = inputs.headers.iter().collect();
    for (field, values) in [("headers", headers), ("params", query)] {
        if !values.is_empty() {
            let _ = writeln!(yaml, "      {field}:");
            yaml.extend(values.iter().map(|(name, text)| quoted(name, text)));
        }
    }
    if let Some(media) = &inputs.body_type {
        let _ = writeln!(yaml, "      body_content_type: {}", yaml_scalar(media));
    }
    if !inputs.styles.is_empty() {
        yaml.push_str("      styles:\n");
        for (name, style) in &inputs.styles {
            let style = serde_json::json!(style);
            let _ = writeln!(yaml, "        {}: {style}", double_quoted(name));
        }
    }
    match &inputs.body {
        None => {}
        Some(Template::Whole(whole)) => {
            let _ = writeln!(yaml, "      body: {}", double_quoted(whole));
        }
        Some(Template::Fields(fields)) if fields.is_empty() => yaml.push_str("      body: {}\n"),
        Some(Template::Fields(fields)) => {
            yaml.push_str("      body:\n");
            yaml.extend(fields.iter().map(|(name, text)| quoted(name, text)));
        }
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
