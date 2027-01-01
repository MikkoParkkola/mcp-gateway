// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Capability executor - REST API execution with credential injection
//!
//! # Security
//!
//! This executor handles credentials securely:
//! - Credentials are fetched from secure storage at execution time
//! - Credentials are NEVER logged or included in error messages
//! - Credentials are NEVER returned in responses
//!
//! # Credential Sources
//!
//! - `env:VAR_NAME` - Environment variable
//! - `keychain:name` - macOS Keychain
//! - `oauth:provider` - OAuth token from vault (with auto-refresh)
//! - `file:/path/to/file.json:field` - JSON file with dot-path field extraction
//! - `{env.VAR}` - Template format for environment variables

mod address;
mod credentials;
pub mod graphql;
pub mod jsonrpc;
mod params;
pub mod rest;
mod xml;

use params::TemplateParams;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use parking_lot::RwLock;
use reqwest::{
    Client, Method,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use serde_json::Value;

use super::response_cache::ResponseCache;
use super::{
    CapabilityDefinition, CapabilityExecutionContext, ProviderConfig, RestConfig,
    validate_capability_url_for_context, validate_personal_capability_identity,
};
use crate::oauth::{TokenInfo, TokenStorage};
use crate::secrets::SecretResolver;
use crate::security::ssrf::{PinningResolver, SystemResolver};
use crate::security::validate_url_not_ssrf;
use crate::transform::TransformPipeline;
use crate::{Error, Result};

/// `base_url` says where a call and its credential go. The path is appended
/// to it as text, so one that starts with `@` or `.` would change the host.
/// A URL that does not parse, or names no web server (`file:///x`), is left to
/// the checks and the request after this one, which fail on it.
fn refuse_another_host(base_url: &str, url: &str) -> Result<()> {
    let origin = |text: &str| {
        let origin = url::Url::parse(text).ok()?.origin();
        origin.is_tuple().then_some(origin)
    };
    let Some(called) = origin(url) else {
        return Ok(());
    };
    let expected = origin(base_url);
    if expected.as_ref() == Some(&called) {
        return Ok(());
    }
    // Names the expected server only: the other one can hold a caller's value.
    let expected = expected.map_or_else(String::new, |o| format!(", {}", o.ascii_serialization()));
    Err(Error::Config(format!(
        "the path takes this call away from the server in base_url{expected}; correct the path"
    )))
}

/// Executor for capability REST calls
pub struct CapabilityExecutor {
    pub(super) client: Client,
    pub(super) cache: ResponseCache,
    /// OAuth token storage
    pub(super) token_storage: Option<Arc<TokenStorage>>,
    /// Cached OAuth tokens by provider name
    pub(super) oauth_tokens: RwLock<DashMap<String, TokenInfo>>,
    /// Secret resolver for keychain integration
    pub(super) secret_resolver: Arc<SecretResolver>,
    /// Health tracker for outbound transport. Recorded at the transport
    /// boundary (in `send_with_retry`) so it reflects upstream liveness only:
    /// cache hits never touch it, and an HTTP error *status* (4xx/5xx) still
    /// counts as a live backend. Surfaced via the capability backend in
    /// `/health` (MIK-5080).
    pub(super) health: crate::failsafe::HealthTracker,
}

/// Maximum number of send attempts (1 initial + 2 retries) for transient
/// outbound transport failures.
pub(super) const MAX_SEND_ATTEMPTS: u32 = 3;

/// Send `request` and drop its URL from the outcome. `reqwest::Error` ends its
/// text in "for url (...)", and a capability may carry its key in the query. An
/// answer keeps its URL for the errors of reading its body, so it is rebuilt
/// without one: those errors then name a placeholder.
async fn send_without_url(request: reqwest::RequestBuilder) -> reqwest::Result<reqwest::Response> {
    match request.send().await {
        Ok(answer) => Ok(axum::http::Response::<reqwest::Body>::from(answer).into()),
        Err(e) => Err(e.without_url()),
    }
}

/// Send an outbound HTTP request, retrying transient transport failures with
/// exponential backoff, and recording the transport outcome on `health`.
///
/// Capability calls run inside the gateway's own tokio runtime, so a transient
/// connect failure reaching an upstream (e.g. a momentary blip reaching
/// `api.linear.app` under host load) otherwise surfaces directly as a
/// `BACKEND_ERROR` to the caller (MIK-5081).
///
/// Retry policy:
/// - **Connection** failures are always retried — no request bytes were sent,
///   so a retry is side-effect-free.
/// - **Timeout** failures are retried only when `retry_timeouts` is true (i.e.
///   the request is idempotent). A timeout on a non-idempotent POST may mean
///   the upstream already processed it, so blindly replaying it could duplicate
///   a side effect.
/// - HTTP error *statuses* (4xx/5xx) are returned unchanged (never retried) and
///   count as a live backend for health purposes.
///
/// Health: a transport success (any HTTP status) records success; exhausting
/// retries records a failure. The request is cloned per attempt; a
/// non-cloneable body is sent once.
pub(super) async fn send_with_retry(
    request: reqwest::RequestBuilder,
    label: &str,
    retry_timeouts: bool,
    health: &crate::failsafe::HealthTracker,
) -> Result<reqwest::Response> {
    let started = std::time::Instant::now();
    let mut backoff_ms: u64 = 100;
    for attempt in 1..=MAX_SEND_ATTEMPTS {
        let Some(attempt_req) = request.try_clone() else {
            // Non-cloneable body: a single attempt is the best we can do.
            return match send_without_url(request).await {
                Ok(resp) => {
                    health.record_success(started.elapsed());
                    Ok(resp)
                }
                Err(e) => {
                    health.record_failure();
                    Err(send_failure(label, &e))
                }
            };
        };
        match send_without_url(attempt_req).await {
            Ok(resp) => {
                health.record_success(started.elapsed());
                return Ok(resp);
            }
            Err(e) => {
                let transient = e.is_connect() || (retry_timeouts && e.is_timeout());
                if transient && attempt < MAX_SEND_ATTEMPTS {
                    tracing::warn!(
                        label = label,
                        attempt = attempt,
                        backoff_ms = backoff_ms,
                        error = %e,
                        "transient outbound transport error; retrying"
                    );
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms *= 2;
                    continue;
                }
                health.record_failure();
                return Err(send_failure(label, &e));
            }
        }
    }
    // The final attempt always returns above; the loop cannot fall through.
    unreachable!("send_with_retry exhausted attempts without returning")
}

/// The refusal of a redirect off the first origin. Judged by the origin
/// alone: a header under any name and a 307/308 body go with a hop, and a key
/// typed into a tool file is not marked as one. Names the new origin, never
/// its path or query.
fn other_origin_refusal(to: &url::Url) -> String {
    let origin = to.origin().ascii_serialization();
    format!(
        "refusing a redirect to another origin, {origin}: it would receive what this tool \
         sends. If the service has moved, put its final address in the tool file"
    )
}

/// A hop off the first origin, refused: typed, so [`send_failure`] can show
/// its reason, which reqwest's own text leaves out.
#[derive(Debug)]
struct OtherOrigin(String);

impl std::fmt::Display for OtherOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OtherOrigin {}

/// The caller's error for a failed send.
fn send_failure(label: &str, error: &reqwest::Error) -> Error {
    let mut cause = std::error::Error::source(error);
    while let Some(current) = cause {
        if let Some(refused) = current.downcast_ref::<OtherOrigin>() {
            return Error::Transport(format!("{label} failed: {refused}"));
        }
        cause = current.source();
    }
    Error::Transport(format!("{label} failed: {error}"))
}

impl CapabilityExecutor {
    /// Build a pooled HTTP client suitable for capability execution.
    ///
    /// Matches the pooling parameters used by [`HttpTransport`] so all
    /// outbound HTTP shares the same connection-management strategy and avoids
    /// per-request FD creation.
    ///
    /// # Panics
    ///
    /// Panics if the reqwest client cannot be created (invalid TLS config, etc.).
    fn build_http_client() -> Client {
        // PinningResolver: resolves each domain name once, validates all returned
        // IPs against the SSRF deny list, and hands the checked SocketAddrs to
        // reqwest. This eliminates the DNS-rebinding TOCTOU window (MIK-4019).
        Self::configured(|builder| builder.dns_resolver(PinningResolver::new(SystemResolver)))
    }

    /// The client a token refresh goes through: names resolved and pinned as
    /// for a capability call, no redirect followed. A 307 or 308 would re-send
    /// the refresh token and the client secret.
    #[allow(clippy::unused_self)]
    fn refresh_client(&self) -> Result<Client> {
        Client::builder()
            .referer(false)
            .timeout(Duration::from_secs(60))
            .dns_resolver(PinningResolver::new(SystemResolver))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::Config(format!("Failed to build HTTP client: {e}")))
    }

    /// The settings and redirect policy of [`Self::build_http_client`], over
    /// a `route` that settles name resolution and proxy.
    fn configured(route: impl FnOnce(reqwest::ClientBuilder) -> reqwest::ClientBuilder) -> Client {
        route(Client::builder().referer(false))
            .timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(10)
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_keepalive(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    return attempt.stop();
                }
                if let Err(e) = validate_url_not_ssrf(attempt.url().as_str()) {
                    return attempt.error(e.to_string());
                }
                if !(attempt.previous().first())
                    .is_some_and(|first| crate::transport::same_origin(first, attempt.url()))
                {
                    let refusal = OtherOrigin(other_origin_refusal(attempt.url()));
                    return attempt.error(refusal);
                }
                attempt.follow()
            }))
            .build()
            .expect("Failed to create HTTP client")
    }

    /// Create a new executor.
    ///
    /// # Panics
    ///
    /// Panics if the HTTP client cannot be created.
    pub fn new() -> Self {
        let token_storage = TokenStorage::default_location().ok().map(Arc::new);

        Self {
            client: Self::build_http_client(),
            cache: ResponseCache::new(),
            token_storage,
            oauth_tokens: RwLock::new(DashMap::new()),
            secret_resolver: Arc::new(SecretResolver::new()),
            health: crate::failsafe::HealthTracker::new("capabilities"),
        }
    }

    /// Whether outbound transport is currently considered healthy.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.health.is_healthy()
    }

    /// Snapshot of outbound transport health metrics.
    #[must_use]
    pub fn health_metrics(&self) -> crate::failsafe::HealthMetrics {
        self.health.metrics()
    }

    /// Create an executor with a custom OAuth token storage.
    ///
    /// # Panics
    ///
    /// Panics if the HTTP client cannot be created.
    #[must_use]
    pub fn with_token_storage(token_storage: Arc<TokenStorage>) -> Self {
        Self {
            client: Self::build_http_client(),
            cache: ResponseCache::new(),
            token_storage: Some(token_storage),
            oauth_tokens: RwLock::new(DashMap::new()),
            secret_resolver: Arc::new(SecretResolver::new()),
            health: crate::failsafe::HealthTracker::new("capabilities"),
        }
    }

    /// This executor with `client`, for a test that serves its own answers.
    #[cfg(test)]
    pub(crate) fn with_test_http_client(mut self, client: Client) -> Self {
        self.client = client;
        self
    }

    /// Store an OAuth token for a provider.
    pub fn set_oauth_token(&self, provider: &str, token: TokenInfo) {
        let tokens = self.oauth_tokens.read();
        tokens.insert(provider.to_string(), token);
    }

    /// Execute a capability with the given parameters.
    ///
    /// Routes through the [`ProtocolExecutor`](rest::ProtocolExecutor) trait:
    /// the provider's `service` field selects the protocol adapter, and the
    /// adapter handles the actual network call. Phase 1 supports REST only;
    /// future protocols are added by implementing the trait and registering
    /// the executor.
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails, the response is invalid, or
    /// credentials cannot be resolved.
    #[tracing::instrument(
        skip(self, params),
        fields(
            capability = %capability.name,
            request_id = %uuid::Uuid::new_v4()
        )
    )]
    pub async fn execute(&self, capability: &CapabilityDefinition, params: Value) -> Result<Value> {
        self.execute_with_context(capability, params, CapabilityExecutionContext::default())
            .await
    }

    /// Execute a capability with request-scoped identity context.
    ///
    /// # Errors
    ///
    /// Returns an error if identity validation, request execution, response
    /// handling, or response transformation fails.
    #[tracing::instrument(
        skip(self, params, context),
        fields(
            capability = %capability.name,
            request_id = %uuid::Uuid::new_v4()
        )
    )]
    pub async fn execute_with_context(
        &self,
        capability: &CapabilityDefinition,
        params: Value,
        context: CapabilityExecutionContext,
    ) -> Result<Value> {
        validate_personal_capability_identity(capability, &context)?;

        let start_time = std::time::Instant::now();

        let provider = capability
            .primary_provider()
            .ok_or_else(|| Error::Config("No primary provider configured".to_string()))?;

        // Check cache first
        if capability.is_cacheable() {
            let cache_key = self.build_cache_key(capability, &params);
            if let Some(cached) = self.cache.get(&cache_key) {
                tracing::debug!("Cache hit");
                return Ok(cached);
            }
        }

        // Route through the protocol executor trait.
        let protocol_config = provider.protocol_config();
        let response = self
            .dispatch_protocol(capability, provider, &protocol_config, &params, &context)
            .await?;

        // Apply response transform pipeline if configured
        let response = {
            let pipeline = TransformPipeline::compile(&capability.transform);
            if pipeline.is_noop() {
                response
            } else {
                tracing::debug!(capability = %capability.name, "Applying response transform");
                pipeline.apply(response)
            }
        };

        let latency = start_time.elapsed();
        tracing::info!(
            latency_ms = latency.as_millis(),
            provider = %provider.service,
            protocol = %protocol_config.protocol_name(),
            "Capability executed successfully"
        );

        if capability.is_cacheable() {
            let cache_key = self.build_cache_key(capability, &params);
            self.cache.set(&cache_key, &response, capability.cache.ttl);
        }

        Ok(response)
    }

    /// Dispatch to the appropriate protocol executor based on
    /// [`ProtocolConfig::protocol_name()`].
    ///
    /// Phase 1: only REST is supported. Future protocols will be looked up
    /// from a `HashMap<&'static str, Arc<dyn ProtocolExecutor>>` registered
    /// at construction time.
    async fn dispatch_protocol(
        &self,
        capability: &CapabilityDefinition,
        provider: &ProviderConfig,
        protocol_config: &super::definition::ProtocolConfig,
        params: &Value,
        context: &CapabilityExecutionContext,
    ) -> Result<Value> {
        use rest::{ExecutionContext, ProtocolExecutor as _};

        let ctx = ExecutionContext {
            capability,
            timeout_secs: provider.timeout,
            context: context.clone(),
        };

        match protocol_config.protocol_name() {
            "rest" => {
                let executor = rest::RestExecutor { executor: self };
                executor
                    .execute(protocol_config, params.clone(), &ctx)
                    .await
            }
            "graphql" => {
                let executor = graphql::GraphqlExecutor { executor: self };
                executor
                    .execute(protocol_config, params.clone(), &ctx)
                    .await
            }
            "jsonrpc" => {
                let executor = jsonrpc::JsonRpcExecutor { executor: self };
                executor
                    .execute(protocol_config, params.clone(), &ctx)
                    .await
            }
            other => Err(Error::Config(format!(
                "Unsupported protocol '{other}'. Available: rest, graphql, jsonrpc"
            ))),
        }
    }

    /// Execute a request using a provider configuration.
    ///
    /// This is the core REST execution method. It is `pub(crate)` so the
    /// [`RestExecutor`](rest::RestExecutor) adapter can delegate to it.
    #[tracing::instrument(
        skip(self, params),
        fields(
            capability = %capability.name,
            provider = %provider.service
        )
    )]
    pub(crate) async fn execute_provider_with_context(
        &self,
        capability: &CapabilityDefinition,
        provider: &ProviderConfig,
        params: &Value,
        context: &CapabilityExecutionContext,
    ) -> Result<Value> {
        validate_personal_capability_identity(capability, context)?;

        let config = &provider.config;

        // Merge static_params (capability-defined fixed values) with caller params.
        // Caller-supplied values always win on key collision.
        let effective_params = config.merge_with_static_params(params);
        let template_params = TemplateParams {
            all: &effective_params,
            caller: params,
        };
        let params = effective_params.as_ref();

        let url = self.build_url(config, params)?;
        validate_capability_url_for_context(&url, context)?;
        tracing::debug!(method = %config.method, "Executing REST request");

        let method = config.method.parse::<Method>().map_err(|e| {
            Error::Config(format!("Invalid HTTP method '{}': {}", config.method, e))
        })?;

        let mut request = self.client.request(method, &url);

        // Add headers; skip Authorization when auth.param is set (credential
        // goes as a query param instead of a header).
        let headers = self
            .build_headers(config, &capability.auth, template_params)
            .await?;
        request = request.headers(headers);

        // Inject auth credential as a query parameter when auth.param is specified
        // (e.g., Spoonacular uses ?apiKey=..., Google Maps uses ?key=...)
        if let Some(ref param_name) = capability.auth.param
            && capability.auth.required
        {
            let credential = self.fetch_credential(&capability.auth).await?;
            request = request.query(&[(param_name.as_str(), credential.as_str())]);
        }

        // Add query parameters (from config.params with substitution)
        if !config.params.is_empty() {
            let query_params = self.substitute_params(&config.params, template_params)?;
            request = request.query(&query_params);
        }

        // Add query parameters from param_map
        if !config.param_map.is_empty() {
            let mapped_params = self.map_params(&config.param_map, params)?;
            if !mapped_params.is_empty() {
                request = request.query(&mapped_params);
            }
        }

        // For GET requests, append static_params not already covered by
        // config.params or config.param_map templates.
        if config.method.eq_ignore_ascii_case("GET") && !config.static_params.is_empty() {
            let extra = self.build_extra_static_params(config, params);
            if !extra.is_empty() {
                request = request.query(&extra);
            }
        }

        // Add body for POST/PUT/PATCH
        let method_upper = config.method.to_uppercase();
        if matches!(method_upper.as_str(), "POST" | "PUT" | "PATCH") {
            request = self.attach_request_body(request, config, template_params)?;
        }

        let timeout = Duration::from_secs(provider.timeout);
        // Retry timeouts only for idempotent HTTP methods; a timeout on a
        // mutating method may have already been processed upstream.
        let idempotent = matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
        let response = send_with_retry(
            request.timeout(timeout),
            "Request",
            idempotent,
            &self.health,
        )
        .await?;

        self.handle_response(response, config).await
    }

    /// Build URL with path parameter substitution.
    #[allow(clippy::unused_self)]
    fn build_url(&self, config: &RestConfig, params: &Value) -> Result<String> {
        let url = if config.uses_endpoint() {
            config.endpoint.clone()
        } else {
            let path = if let Some(selector) = &config.path_selector {
                let selected = match params.get(&selector.parameter) {
                    None | Some(Value::Null) => selector.default.as_str(),
                    Some(Value::String(value)) => value.as_str(),
                    Some(_) => {
                        return Err(Error::Config(format!(
                            "REST path selector parameter '{}' must be a string",
                            selector.parameter
                        )));
                    }
                };

                let path = selector.paths.get(selected).ok_or_else(|| {
                    Error::Config(format!(
                        "No path is configured for REST path selector parameter '{}'",
                        selector.parameter
                    ))
                })?;
                path.replace(&format!("{{{}}}", selector.parameter), selected)
            } else {
                config.path.clone()
            };

            format!("{}{path}", config.base_url)
        };

        let filled = address::fill(&url, params)?;
        // An empty base_url promises no address: the path is then the whole
        // URL, written by the file's author. The importer never leaves it empty.
        if !config.uses_endpoint() && !config.base_url.is_empty() {
            refuse_another_host(&address::fill(&config.base_url, params)?, &filled)?;
        }
        Ok(filled)
    }

    /// Build headers with credential injection.
    async fn build_headers(
        &self,
        config: &RestConfig,
        auth: &super::AuthConfig,
        params: TemplateParams<'_>,
    ) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();

        for (name, value_template) in &config.headers {
            let value = self.substitute_string(value_template, params)?;

            // Skip Authorization headers with unresolved {access_token} —
            // inject_auth will handle auth from the credential key.
            if name.eq_ignore_ascii_case("authorization") && value.contains("{access_token}") {
                continue;
            }

            if let Ok(header_name) = name.parse::<HeaderName>()
                && let Ok(header_value) = value.parse::<HeaderValue>()
            {
                headers.insert(header_name, header_value);
            }
        }

        // Skip header injection when auth.param is set (credential goes as query param).
        if auth.required && auth.param.is_none() {
            self.inject_auth(&mut headers, auth).await?;
        }

        Ok(headers)
    }

    /// Inject authentication into headers.
    ///
    /// # Security
    ///
    /// Credentials are fetched from secure storage and injected at runtime.
    /// They are NEVER logged or stored in memory longer than necessary.
    pub(super) async fn inject_auth(
        &self,
        headers: &mut HeaderMap,
        auth: &super::AuthConfig,
    ) -> Result<()> {
        let credential = self.fetch_credential(auth).await?;

        let header_name: HeaderName = auth
            .header
            .as_deref()
            .unwrap_or("Authorization")
            .parse()
            .map_err(|_| Error::Config("Invalid auth header name".to_string()))?;

        let prefix = auth
            .prefix
            .as_deref()
            .unwrap_or(match auth.auth_type.as_str() {
                "basic" => "Basic",
                "api_key" => "",
                _ => "Bearer",
            });

        let header_value = if prefix.is_empty() {
            credential
        } else {
            format!("{prefix} {credential}")
        };

        let header_val: HeaderValue = header_value
            .parse()
            .map_err(|_| Error::Config("Invalid credential format".to_string()))?;
        headers.insert(header_name, header_val);

        Ok(())
    }

    // ── Private helpers ───────────────────────────────────────────────────────

    /// Collect `static_params` that are not already covered by `config.params`
    /// or `config.param_map` templates (GET requests only).
    #[allow(clippy::unused_self)] // method interface kept for future use
    fn build_extra_static_params(
        &self,
        config: &RestConfig,
        _params: &Value,
    ) -> Vec<(String, String)> {
        let covered_keys: std::collections::HashSet<&str> = config
            .params
            .keys()
            .chain(config.param_map.keys())
            .map(String::as_str)
            .collect();

        config
            .static_params
            .iter()
            .filter(|(k, _)| !covered_keys.contains(k.as_str()))
            .map(|(k, v)| {
                let v_str = match v {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => serde_json::to_string(v).unwrap_or_default(),
                };
                (k.clone(), v_str)
            })
            .collect()
    }

    /// Attach the request body for POST/PUT/PATCH methods.
    ///
    /// When `config.body_content_type` is `"text/plain"` and a `body` template
    /// is present the template is substituted and the resulting string is sent
    /// verbatim (no JSON encoding).  This is required for databases such as
    /// `SurrealDB` whose `/sql` endpoint only accepts raw SQL as `text/plain`.
    fn attach_request_body(
        &self,
        mut request: reqwest::RequestBuilder,
        config: &RestConfig,
        params: TemplateParams<'_>,
    ) -> Result<reqwest::RequestBuilder> {
        let use_plain_text = config.body_content_type.eq_ignore_ascii_case("text/plain");

        if let Some(ref body_template) = config.body {
            if use_plain_text {
                // Substitute into the template and send as a raw string body.
                // The template must be a JSON string value; after substitution
                // we send the string contents (not JSON-encoded).
                let raw = match body_template {
                    Value::String(s) => self.substitute_string(s, params)?,
                    other => self.substitute_value(other, params)?.to_string(),
                };
                request = request
                    .header(reqwest::header::CONTENT_TYPE, "text/plain")
                    .body(raw);
            } else {
                let body = self.substitute_value(body_template, params)?;
                request = request.json(&body);
            }
        } else if params.all.as_object().is_some_and(|o| !o.is_empty()) {
            // No body template — use input params directly as body.
            // Enables LLM APIs where the input IS the request body.
            request = request.json(params.all);
        }
        Ok(request)
    }
}

impl Default for CapabilityExecutor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "../executor_tests.rs"]
mod tests;

#[cfg(test)]
mod address_tests;

#[cfg(test)]
mod redirect_origin_tests;
#[cfg(test)]
mod url_key_tests;
