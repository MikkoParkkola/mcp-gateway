// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What every route handler shares.

use std::sync::Arc;

use super::ProcessFacts;
use crate::backend::BackendRegistry;
use crate::config::{AgentIdentityConfig, StreamingConfig};
use crate::control_plane::ControlPlaneStore;
use crate::gateway::meta_mcp::MetaMcp;
use crate::gateway::oauth::{AgentAuthState, GatewayKeyPair};
use crate::gateway::proxy::ProxyManager;
use crate::gateway::streaming::NotificationMultiplexer;
use crate::key_server::KeyServer;
use crate::mtls::MtlsPolicy;
#[cfg(feature = "firewall")]
use crate::security::firewall::Firewall;

/// Shared application state
#[allow(clippy::struct_excessive_bools)] // Independent feature flags; grouping into a substruct
// would force churn across every call site for no gain.
pub struct AppState {
    /// Backend registry
    pub backends: Arc<BackendRegistry>,
    /// Meta-MCP handler
    pub meta_mcp: Arc<MetaMcp>,
    /// Whether Meta-MCP is enabled
    pub meta_mcp_enabled: bool,
    /// Notification multiplexer for streaming
    pub multiplexer: Arc<NotificationMultiplexer>,
    /// Proxy manager for server-to-client capability forwarding
    pub proxy_manager: Arc<ProxyManager>,
    /// Streaming configuration
    pub streaming_config: StreamingConfig,
    /// Single-use value that opens the dashboard from the link `serve` prints.
    pub dashboard_bootstrap: Arc<crate::gateway::auth::DashboardBootstrap>,
    /// Listeners on open `subscriptions/listen` streams.
    ///
    /// Separate from `multiplexer`, which is keyed by session id: this revision
    /// deleted sessions, so there is nothing to key on. Kept beside it rather
    /// than inside it so the two lifetimes stay distinguishable.
    pub subscriptions: Arc<crate::gateway::subscription_registry::SubscriptionRegistry>,
    /// Durable tasks, scoped to the principal that created them.
    pub tasks: Arc<crate::gateway::task_service::TaskService>,
    /// Worker pool and publication seam for in-flight tasks.
    pub task_executor: Arc<crate::gateway::task_service::TaskExecutor>,
    /// Key server for OIDC-issued temporary tokens (optional)
    pub key_server: Option<Arc<KeyServer>>,
    /// Certificate-based mTLS tool access policy
    pub mtls_policy: Arc<MtlsPolicy>,
    /// Whether URLs declared in `backends:` config are pre-authorised
    /// (skip runtime SSRF check at proxy time).
    pub trust_configured_backends: bool,
    /// Continuation keys, spent-ledger and held legacy exchanges — one owner,
    /// one lifetime, generated per process at startup.
    ///
    /// Not three fields: a keyring outliving its ledger is a replay window. The
    /// keys are never shared with another process, which is what makes a
    /// continuation single-use across replicas without a shared store. See
    /// [`crate::protocol::continuation::ContinuationState`].
    pub continuation: Arc<crate::protocol::continuation::ContinuationState>,
    /// In-flight request tracker for graceful drain.
    /// Each in-flight request holds a permit; shutdown waits for all permits
    /// to be returned.
    pub inflight: Arc<tokio::sync::Semaphore>,
    /// Agent auth state (issue #80 — agent-scoped JWT permissions).
    pub agent_auth: AgentAuthState,
    /// Gateway RSA key pair for JWKS endpoint.
    pub gateway_key_pair: Arc<GatewayKeyPair>,
    /// Configured capability directories (for Web UI capability management).
    /// Empty when the capability system is disabled.
    pub capability_dirs: Vec<String>,
    /// Path to the gateway config file on disk (enables API-driven config writes).
    /// `None` when the gateway was started without a config file path.
    pub config_path: Option<std::path::PathBuf>,
    /// Security firewall — bidirectional request/response scanning (RFC-0071).
    #[cfg(feature = "firewall")]
    pub firewall: Option<Arc<Firewall>>,
    /// Per-agent identity configuration (OWASP ASI03).
    pub agent_identity_config: AgentIdentityConfig,
    /// Durable control-plane store (grants/policies + governance audit log).
    /// `None` when the control-plane data directory could not be opened, in
    /// which case governance mutation routes return 503.
    pub control_plane_store: Option<Arc<dyn ControlPlaneStore>>,
    /// Where the control-plane store lives and which setting chose it,
    /// resolved once at startup. The admin API reports it and
    /// names it in a 503 when the store could not be opened there. `None`
    /// only for a state built without a startup (embedders, tests).
    pub control_plane_base: Option<crate::control_plane::role_mapping::ControlPlaneBaseInfo>,
    /// Live gateway configuration (hot-reloadable). The control-plane RBAC role
    /// mapping is read through this so a `/reload` that changes
    /// `control_plane.role_mapping` takes effect without a restart — e.g. a
    /// removed admin rule stops granting Admin. The
    /// config-reload loop swaps the inner `Arc<Config>` on every applied reload.
    pub live_config: Arc<crate::config_reload::LiveConfig>,
    /// SIEM export status, present when the export background task is running.
    /// Drives the `EvidenceExport` entitlement + export-status route.
    pub export_status: Option<Arc<crate::control_plane::ExportStatus>>,
    /// The environment the gateway resolves against, so a route reading an
    /// operator-supplied variable sees what a reload published rather than what
    /// the process was started with. `None` in tests that construct the state
    /// directly, which then read the process environment as before.
    pub env: Option<Arc<crate::config::LiveEnv>>,
    /// Tamper-evident transparency log (issue #133, D3), shared with `MetaMcp`.
    /// Lets the direct backend route (`backend_handlers::backend_handler`),
    /// which bypasses `MetaMcp`, write identity-propagation audit events
    /// (`idp_mint` / `idp_refuse`) into the same hash chain. `None`
    /// when the transparency log is disabled — audit writes are then a no-op.
    pub transparency_log: Option<Arc<crate::security::TransparencyLogger>>,
    /// The governance audit log's writer, when the control-plane store is
    /// open: the web UI's live stream reads its config rows through it.
    /// `None` without a store; the stream then has no config source.
    pub governance_log: Option<Arc<crate::security::TransparencyLogger>>,
    /// Lifecycle registry for TTL-reaped per-identity state.
    /// `None` when the gateway was constructed
    /// without lifecycle wiring — tests and any embedder that does not run
    /// the reaper — in which case tracking and sweeping are both no-ops.
    pub session_lifecycle: Option<Arc<crate::gateway::session_lifecycle::SessionLifecycle>>,
    /// When this process started and what it recorded while starting. Set
    /// where server start builds the state; the web UI's uptime counts from it.
    pub process: Arc<ProcessFacts>,
}

impl AppState {
    /// The process's record key: resolved once at startup, the same in every
    /// generation, so any generation's copy is this one.
    pub(crate) fn record_key(&self) -> Arc<crate::gateway::record_principal::RecordPrincipalKey> {
        self.live_config.generation().auth().shared_record_key()
    }
}
