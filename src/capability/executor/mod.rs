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
mod body;
mod cli;
mod cli_argv;
mod cli_run;
mod client;
mod construct;
mod credential_form;
mod credentials;
mod form;
// The one credential-reference parser, for `cap import --auth-key`.
pub(crate) use credential_form::credential_form;
pub mod graphql;
mod json_text;
pub mod jsonrpc;
mod mcp;
mod params;
mod process;
mod readiness;
mod request;
pub mod rest;
pub(crate) mod save_file;
pub(crate) use cli_argv::check_cli_templates;
pub(crate) use cli_run::ProcessNote;
pub(crate) use readiness::SeenLogins;
// The command preview resolves its program the way the executor does.
#[cfg(all(any(target_os = "linux", target_os = "macos"), feature = "webui"))]
pub(crate) use cli_run::resolve_command;
pub use save_file::SaveFileSpec;
mod sent_keys;
mod sigv4;
mod upload;
mod xml;

use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use parking_lot::RwLock;
use reqwest::Method;
use serde_json::Value;

use super::{
    CapabilityDefinition, CapabilityExecutionContext, ProviderConfig, RestConfig,
    validate_capability_url_for_context, validate_personal_capability_identity,
};
use crate::cache::ResponseCache;
use crate::capability::execution_context::{RefusalTest, record_refusal};
use crate::demo::check::{Demo, Stage, Subject};
use crate::gateway::gateway_writes::WriteRecord;
use crate::oauth::{TokenInfo, TokenStorage};
use crate::secrets::SecretResolver;
use crate::transform::TransformPipeline;
use crate::{Error, Result};
use client::{MAX_SEND_ATTEMPTS, send_attempts, send_with_retry};

/// The capability response cache's bound: the Meta-MCP cache's default
/// (`cache.max_entries`), which does not govern this cache yet (MIK-8740).
const CAPABILITY_CACHE_MAX_ENTRIES: usize = 10_000;

/// Executor for capability REST calls
pub struct CapabilityExecutor {
    pub(super) client: client::CapabilityClient,
    /// The client provider OAuth refreshes go through (MIK-8020).
    refresh: client::RefreshClient,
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
    /// TEST SEAM (#3892): run every call with isolated loopback egress, so a
    /// meta-route fixture can reach its loopback capture peer (the meta
    /// dispatch builds its context with `allow_loopback_egress: false`).
    #[cfg(test)]
    pub(super) test_loopback_egress: bool,
    /// The environment a credential name resolves against.
    ///
    /// Capability credentials resolve lazily, per call, so this is the reader
    /// that a rotated env file has to reach. Defaults to the process
    /// environment; the gateway replaces it with the overlay startup published
    /// (`with_env`), which a reload republishes.
    pub(super) env: Arc<crate::config::LiveEnv>,
    /// Shared authorization-policy generation. Bumpers clone this Arc;
    /// readers use the `u64` snapshot on [`CapabilityExecutionContext`].
    pub(super) policy_epoch: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// The gateway's per-descriptor account strategies, when this executor
    /// belongs to a gateway.
    ///
    /// `None` for a standalone executor: there is then no account catalogue,
    /// and a capability naming one fails CLOSED at execution rather than
    /// resolving the gateway-held `oauth:<provider>` token. This is a handle on
    /// the ONE registry the shared installer wrote to — not a second store.
    pub(super) account_strategies:
        Option<Arc<crate::identity_propagation::AccountStrategyRegistry>>,
    /// What `service: cli`/`mcp` capabilities may run (MIK-7782).
    pub(super) process_policy: process::ProcessPolicy,
    /// Per-capability bound on simultaneous CLI children.
    pub(super) process_slots: DashMap<String, Arc<tokio::sync::Semaphore>>,
    /// Per-caller MCP capability children (MIK-7782).
    pub(super) mcp_children: Arc<mcp::McpChildren>,
    /// Mirrors the capability backend's multi-user flag.
    pub(super) multi_user: std::sync::atomic::AtomicBool,
    /// The demo's reviewed list; every call is held to it. `None` outside the demo.
    pub(crate) demo: Option<Arc<Demo>>,
}

impl CapabilityExecutor {
    /// Whether several callers share this gateway (set with the capability
    /// backend's flag): an MCP capability then needs an identified caller.
    pub fn set_multi_user(&self, multi_user: bool) {
        self.multi_user
            .store(multi_user, std::sync::atomic::Ordering::Release);
    }

    /// Stop the MCP children of every capability `loaded` rejects.
    pub(crate) fn stop_unloaded_mcp(&self, loaded: &dyn Fn(&str) -> bool) {
        self.mcp_children.evict(std::time::Duration::MAX, loaded);
    }

    /// Share the gateway policy epoch so capability reload can bump it.
    #[must_use]
    pub fn with_policy_epoch(mut self, epoch: Arc<std::sync::atomic::AtomicU64>) -> Self {
        self.policy_epoch = Some(epoch);
        self
    }

    /// Share the gateway's stop deadline with every MCP child backend this
    /// executor builds, so a gateway stop also cuts their trees' exit waits.
    #[must_use]
    pub(crate) fn with_stop_deadline(self, deadline: Arc<crate::transport::StopDeadline>) -> Self {
        // The gateway stop ends these children too; a weak link, so the stop
        // never keeps a dropped executor's children alive.
        let children = Arc::downgrade(&self.mcp_children);
        deadline.join_stop(move |ends| {
            if let Some(children) = children.upgrade() {
                children.stop_for_gateway(ends);
            }
        });
        let _ = self.mcp_children.stop_deadline.set(deadline);
        self
    }

    /// The MCP revocation generation of one capability.
    pub(crate) fn mcp_generation(&self, capability: &str) -> u64 {
        self.mcp_children.generation(capability)
    }

    /// Revoke the calls of one capability that read an earlier generation
    /// (unload, removal or edit on reload, quarantine).
    pub(crate) fn bump_mcp_generation(&self, capability: &str) {
        self.mcp_children.bump_generation(capability);
    }

    /// Advance the shared epoch after a capability-registry mutation is visible.
    pub(crate) fn bump_policy_epoch(&self) {
        if let Some(epoch) = &self.policy_epoch {
            let prev = epoch.fetch_add(1, std::sync::atomic::Ordering::Release);
            debug_assert!(
                epoch.load(std::sync::atomic::Ordering::Relaxed) > prev,
                "policy epoch must be monotonic"
            );
        }
    }

    /// Resolve credential names against `env` instead of the process
    /// environment, and encrypt sign-ins with the keys of its config, if one
    /// was read.
    #[must_use]
    pub fn with_env(mut self, env: Arc<crate::config::LiveEnv>) -> Self {
        if let Some(keys) = env.chosen_sign_in_keys() {
            let open = self.token_storage.take();
            self.token_storage = open
                .and_then(|open| open.sealed_by(keys).ok())
                .map(Arc::new);
        }
        self.secret_resolver = Arc::new(SecretResolver::new().with_env(Arc::clone(&env)));
        self.env = env;
        self
    }

    /// Resolve `auth.account` references against the gateway's per-descriptor
    /// account strategies.
    ///
    /// The SAME registry the shared installer wrote to, so a REST capability
    /// and an MCP backend naming one descriptor reach one strategy instance.
    #[must_use]
    pub(crate) fn with_account_strategies(
        mut self,
        registry: Arc<crate::identity_propagation::AccountStrategyRegistry>,
    ) -> Self {
        self.account_strategies = Some(registry);
        self
    }

    /// TEST SEAM: swap the outbound HTTP client.
    ///
    /// The production client pins DNS, which a fixture's `localhost` endpoint
    /// cannot satisfy. Swapping the CLIENT — the same thing the existing
    /// `cacheable_counting_executor` fixture does by writing the field directly
    /// — is what lets a warm-cache test run WITHOUT `allow_loopback_egress`,
    /// which disables caching outright. This relaxes no SSRF check: the URL
    /// still goes through `validate_capability_url_for_context`, and the flag
    /// that opens IP-literal egress is untouched. `cfg(test)` only, so no
    /// production path can reach it.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_test_http_client(mut self, client: reqwest::Client) -> Self {
        self.client = client::CapabilityClient::uncounted(client);
        self
    }

    /// TEST SEAM (#3892): every call this executor makes opens loopback
    /// egress exactly as an isolated-runtime context does
    /// ([`CapabilityExecutionContext::with_isolated_loopback_egress`]), so a
    /// meta-route test reaches its loopback peer. `cfg(test)` only; no
    /// production default changes.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_test_loopback_egress(mut self) -> Self {
        self.test_loopback_egress = true;
        self
    }

    /// The account catalogue this executor validates and resolves against.
    pub(crate) fn account_strategies(
        &self,
    ) -> Option<&crate::identity_propagation::AccountStrategyRegistry> {
        self.account_strategies.as_deref()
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
            request_id = %crate::ids::new_v4()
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
            request_id = %crate::ids::new_v4()
        )
    )]
    pub async fn execute_with_context(
        &self,
        capability: &CapabilityDefinition,
        params: Value,
        context: CapabilityExecutionContext,
    ) -> Result<Value> {
        // Every protocol passes here, and nothing stored was looked at yet.
        if let Some(demo) = &self.demo {
            let tool = Subject::Definition(capability);
            demo.admits(Stage::BeforeSend, &capability.name, &tool)?;
        }
        validate_personal_capability_identity(capability, &context)?;

        let start_time = std::time::Instant::now();

        let provider = capability
            .primary_provider()
            .ok_or_else(|| Error::Config("No primary provider configured".to_string()))?;

        // THE ACCOUNT IS RESOLVED BEFORE ANY CACHE IS CONSULTED.
        //
        // A cache key built before the account is known cannot name the account
        // holder, so the first caller's cached result would be handed to the
        // next one. This resolves the capability's PRIMARY `auth.account`
        // reference — carrying the credential the invoke path already resolved
        // when there is one, and rechecking it against the same registry either
        // way — and publishes its opaque binding onto the context the key below
        // is built from. A capability with no account reference, and an explicit
        // `shared` descriptor, are untouched: both keep the existing key and the
        // existing static credential path. Every other refusal returns HERE,
        // before a lookup, so a request that may not have this account can
        // neither be served from cache nor reach the wire.
        let context = self.prepare_account_context(capability, context).await?;
        #[cfg(test)]
        let context = if self.test_loopback_egress {
            context.with_isolated_loopback_egress()
        } else {
            context
        };

        if let Some(process) = process::spawned_process(capability) {
            process::admit(&self.process_policy, capability, process)?;
        }

        // Check cache first. Loopback-relaxed fetches never enter the store.
        // The key uses the invoke-path snapshot on `context` (revision, profile,
        // epoch, already-resolved cache_binding), never a reload of the Arcs.
        // Every capability shares one write count (no capability field names a
        // service its siblings share), taken once so the store below reuses it.
        let cache_key = if capability.is_cacheable() && !context.allow_loopback_egress {
            self.build_cache_key(capability, &params, &context)
                .map(|(key, owner)| (format!("{key}|w={}", self.cache.writes_seen("")), owner))
        } else {
            None
        };
        // A new execution: no hit of an earlier one is this one's.
        crate::gateway::note_inner_hit(None);
        // A web UI call runs the capability itself; it may still store.
        if let Some((ref cache_key, _)) = cache_key
            && !crate::gateway::ui_call_runs_live()
            && let Some(hit) = self.cache.get_read(cache_key)
        {
            // A hit restores, into the caller's read scope, the attribution
            // stored beside the value; an entry without one counts as unread
            // (MIK-7116.MIN.2 F2). A plain `get` would drop it.
            crate::security::tenant_reads::note_restored(hit.read.as_ref());
            // This execution's answer is a hit: the delivery is marked, and
            // the response cache does not store it again.
            crate::gateway::note_inner_hit(Some(hit.marker));
            tracing::debug!("Cache hit");
            return Ok(hit.value);
        }

        // A capability not declared read-only may write: held across the
        // dispatch, it strands every cached capability read when it ends.
        let _wrote = (!capability.metadata.read_only).then(|| self.cache.wrote(""));
        // A process-running provider (MIK-7782) has its own executor; every
        // other provider routes through the protocol executor trait.
        let (response, protocol) = if let Some(process) = process::spawned_process(capability) {
            let response = self
                .execute_process(capability, process, &params, &context)
                .await?;
            (response, provider.service.as_str())
        } else {
            let protocol_config = provider.protocol_config();
            let response = self
                .dispatch_protocol(capability, provider, &protocol_config, &params, &context)
                .await?;
            (response, protocol_config.protocol_name())
        };
        let read = crate::security::tenant_reads::note_read(&response);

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
            protocol = %protocol,
            "Capability executed successfully"
        );

        if let Some((key, owner)) = &cache_key {
            // The capability path records no gateway write into a payload.
            self.cache.set_payload(
                key,
                response.clone(),
                (read, WriteRecord::default(), *owner),
                Duration::from_secs(capability.cache.ttl),
            );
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
    // `context` is skipped: its caller fields would otherwise land in every
    // span as Debug, owner key included (MIK-8697 §16.12, row G-SPAN).
    #[tracing::instrument(
        skip(self, params, context),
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
        let body_nulls = params::admitted_nulls(&capability.schema.input, params);
        let merged = config.merge_with_static_params(params);
        let effective_params =
            params::with_url_defaults(config, &capability.schema.input, merged.as_ref());
        let params = effective_params.as_ref();

        let url = self.build_url_for(config, &capability.schema.input, params)?;
        // Each refusal here is the call's answer: its record says so.
        super::require_tls_for_rest(&url, &capability.auth, config)
            .inspect_err(|e| record_refusal(e, RefusalTest::Cleartext(&url)))?;
        sigv4::require_amazon(&url, &capability.auth)?;
        validate_capability_url_for_context(&url, context)
            .inspect_err(|e| record_refusal(e, RefusalTest::Destination))?;
        tracing::debug!(method = %config.method, "Executing REST request");

        let method = config.method.parse::<Method>().map_err(|e| {
            Error::Config(format!("Invalid HTTP method '{}': {}", config.method, e))
        })?;

        // Add headers; skip Authorization when auth.param is set (credential
        // goes as a query param instead of a header).
        let headers = self
            .build_headers(config, &capability.auth, params, context)
            .await?;
        let signer = self.signer(&capability.auth, context).await?;
        // Inject auth credential as a query parameter when auth.param is specified
        // (e.g., Spoonacular uses ?apiKey=..., Google Maps uses ?key=...)
        let query_credential = match capability.auth.param {
            Some(ref param_name) if capability.auth.required => Some((
                param_name.as_str(),
                self.fetch_credential(&capability.auth, context).await?,
            )),
            _ => None,
        };

        let mut keys = sent_keys::keys_in(&headers);
        keys.extend(query_credential.iter().map(|(_, key)| key.clone()));
        keys.extend(signer.iter().flat_map(|signer| signer.keys.all()));

        // The whole request is assembled, and every fallible step taken, on
        // the normal client first, so a call that fails here spends no permit.
        let mut request = self.client.http.request(method, &url).headers(headers);
        if let Some((param_name, credential)) = &query_credential {
            request = request.query(&[(*param_name, credential.as_str())]);
        }

        let query = self.query_fields(config, params)?;
        if !query.is_empty() {
            request = request.query(&query);
        }

        // For GET requests, append static_params not already covered by
        // config.params or config.param_map templates.
        if config.method.eq_ignore_ascii_case("GET") && !config.static_params.is_empty() {
            let extra = self.build_extra_static_params(config, params);
            if !extra.is_empty() {
                request = request.query(&extra);
            }
        }

        // A DELETE has a body only where the file writes one: without
        // `body:`, the others send every input.
        let method_upper = config.method.to_uppercase();
        let sends_body = match method_upper.as_str() {
            "POST" | "PUT" | "PATCH" => true,
            "DELETE" => config.body.is_some(),
            _ => false,
        };
        if sends_body {
            request = self.attach_request_body(request, config, params, &body_nulls)?;
        }

        let timeout = Duration::from_secs(provider.timeout);
        let request = request.timeout(timeout).build().map_err(|e| {
            Error::Protocol(format!(
                "Request: could not be built: {}",
                client::redact_url(e)
            ))
        })?;

        // Per-host pacing: one lookup decides admission, the client (no
        // redirects, no protocol retries) and the attempts together, taken
        // immediately before the send: nothing between can fail or wait.
        let (paced, max_answer) = self.permit(capability, &request, &url, config)?;
        let here = decides_here(capability, config, &url, &request);
        let (client, hops) = self.client.way(paced, here);
        // Retry timeouts only for idempotent HTTP methods; a timeout on a
        // mutating method may have already been processed upstream.
        let idempotent = matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
        let response = send_attempts(
            request::with_plain_commas(client, request, &config.styles),
            hops,
            "Request",
            idempotent,
            &self.health,
            if paced { 1 } else { MAX_SEND_ATTEMPTS },
            max_answer,
            signer.as_ref(),
        )
        .await?;
        // The paced client follows no redirect: its 3xx is the call's answer.
        if paced && response.status().is_redirection() {
            return Err(paced_redirect_error(&url, &response));
        }

        let status = response.status();
        let body = self.handle_response(response, config, keys).await;
        let body =
            body.map_err(|e| readiness::explain_refusal(e, status, &capability.auth, config))?;
        match &config.save_file {
            Some(spec) => {
                Box::pin(save_file::save(
                    spec,
                    &body,
                    params,
                    &self.process_policy.files,
                ))
                .await
            }
            None => Ok(body),
        }
    }
}

impl Default for CapabilityExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl CapabilityExecutor {
    /// The last step before sending: says if the call is paced, and how large
    /// a reply to accept.
    ///
    /// In the demo, `request` must first match its reviewed entry; only then
    /// is a slot taken, on the host found in `request` and not in `url`.
    /// Hosts with no limit are turned away there: only paced calls use the
    /// client that ignores redirects.
    fn permit(
        &self,
        capability: &CapabilityDefinition,
        request: &reqwest::Request,
        url: &str,
        config: &RestConfig,
    ) -> Result<(bool, usize)> {
        let Some(demo) = &self.demo else {
            let max_answer = save_file::answer_limit(config.save_file.as_ref());
            return Ok((super::pacing::admit(url)?, max_answer));
        };
        let tool = &capability.name;
        demo.admits(Stage::BeforeSend, tool, &Subject::Request(request))?;
        let paced = super::pacing::admit(request.url().as_str())?;
        demo.admits(Stage::BeforeSend, tool, &Subject::Paced(paced))?;
        #[cfg(test)]
        demo.note_handed(request);
        Ok((paced, crate::demo::check::MAX_ANSWER_BYTES))
    }
}

/// Whether the send itself decides on the redirects of this call, whose
/// address the tool file gives as `url`. Only for a read that is safe to ask
/// of another server once its headers are gone: no body, no key left in the
/// address, and nothing that the tool file calls a change.
fn decides_here(
    capability: &CapabilityDefinition,
    config: &RestConfig,
    url: &str,
    request: &reqwest::Request,
) -> bool {
    let reads = matches!(*request.method(), Method::GET | Method::HEAD);
    // The client turns these into a header, so `request` no longer shows them.
    let signs_in = url::Url::parse(url).map_or(true, |url| {
        !url.username().is_empty() || url.password().is_some()
    });
    let keyed = capability.auth.param.is_some()
        || (config.params.values()).any(|value| crate::secrets::names_secret(value))
        || request.url().query_pairs().any(|(name, _)| {
            crate::config::secret_values::names_a_credential(&name)
                || ["key", "appid"].contains(&name.to_lowercase().as_str())
        });
    let metadata = &capability.metadata;
    let changes =
        metadata.destructive == Some(true) || metadata.registers_external_callback == Some(true);
    reads && request.body().is_none() && !signs_in && !keyed && !changes
}

/// A paced call's 3xx answer as an error naming the host it pointed to. Only
/// the host: a Location can carry a signed token or a credential in its path
/// or query.
fn paced_redirect_error(request_url: &str, response: &reqwest::Response) -> Error {
    let target = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        // A relative Location names the request's own host.
        .and_then(|loc| url::Url::parse(request_url).ok()?.join(loc).ok())
        .and_then(|target| crate::capability::pacing::host_key(target.as_str()))
        .map_or_else(|| "another host".to_owned(), |k| k.host);
    Error::Protocol(format!(
        "a paced provider does not follow redirects; {} answered {} pointing to {target}",
        crate::capability::pacing::host_key(request_url).map_or_else(String::new, |k| k.host),
        response.status().as_u16(),
    ))
}

#[cfg(tp4)]
#[cfg(test)]
mod answer_cap_tests;

#[cfg(tp4)]
#[cfg(test)]
mod bare_hop_tests;

#[cfg(tp4)]
#[cfg(test)]
mod demo_permit_tests;

#[cfg(tp4)]
#[cfg(test)]
mod redirect_tests;

#[cfg(tp4)]
#[cfg(test)]
mod proxy_ssrf_tests;
#[cfg(tp4)]
#[cfg(test)]
mod sealed_sign_in_tests;
#[cfg(tp4)]
#[cfg(test)]
mod send_latency_tests;
#[cfg(tp4)]
#[cfg(test)]
mod ssrf_denial_tests;

#[cfg(tp4)]
#[cfg(test)]
#[path = "gws_real_tests.rs"]
mod gws_real_tests;
#[cfg(tp4)]
#[cfg(test)]
#[path = "../executor_tests.rs"]
mod tests;
