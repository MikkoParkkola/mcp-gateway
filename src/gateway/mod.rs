// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Gateway server implementation

pub mod auth;
mod change_feed;
pub(crate) use change_feed::ChangeFeed;
pub(crate) mod authz;
pub mod destructive_confirmation;
mod differential;
pub(crate) mod health_metrics;
mod http_error;
pub mod input_bridge;
mod meta_mcp;
pub(crate) mod record_principal;

/// The nonce fields every entry route validates before taking them off a
/// request (MIK-8154 S2'): the signing nonce and the chain nonce.
pub(crate) const PROTOCOL_NONCES: [&str; 2] = [
    meta_mcp::signing::NONCE_META,
    crate::protocol::mrtr::CHAIN_NONCE_META,
];
/// The gateway directives the sanitize step refuses dirty (MIK-8378 ENV.2).
pub(crate) use meta_mcp::admission::EXECUTION_DIRECTIVES;
/// Where the capability executor notes that its own cache answered the call,
/// so the delivery marks the answer and the response cache leaves it alone.
pub(crate) use meta_mcp::invoke::audit::note_inner_hit;
/// Where the CLI runner notes a child it started for the call's invocation
/// record (MIK-7926.FIX.2), without `meta_mcp` becoming crate-visible.
pub(crate) use meta_mcp::invoke::audit::note_process;
/// Test seams for the send timer's rows outside `gateway`.
/// Times one backend send for the web UI's latency history.
pub(crate) use meta_mcp::invoke::send_timer::SendTimer;
#[cfg(test)]
pub(crate) use meta_mcp::invoke::send_timer::seam as send_timer_seam;
/// The per-delivery write record, shared with the response and idempotency
/// caches that store it beside an answer (MIK-7991).
pub(crate) mod delivery_facts;
pub(crate) use meta_mcp::invoke::gateway_writes;
/// The one write-then-bump-under-lock grant publisher, re-exported so the
/// reload path can share it WITHOUT `meta_mcp` itself becoming crate-visible.
/// Same shape as `STDIO_CREDENTIAL_PRINCIPAL`. A second copy of those four
/// lines is how the `Release` ordering gets dropped in a later edit.
pub(crate) use meta_mcp::publish_identity_grants;
/// MIK-8176: execution admission (`idempotency::admission`) co-owns the holds
/// of a stored delivery and adopts them on replay.
pub(crate) use meta_mcp::sealed_hold;
/// The send point's check that an exempt call is sent by the backend instance
/// intake judged it on (MIK-8154 F2), for `backend::ops`.
pub(crate) use meta_mcp::visible::memo::changed_instance;
/// How a tool call's own `arguments` are read, resolved once (MIK-8154).
pub(crate) use meta_mcp::{ArgsPolicy, args_policy};
/// The notes scope and the gateway, for the CLI process audit rows
/// (MIK-7926.FIX.2), which run a real child in `capability::executor`.
#[cfg(test)]
pub(crate) use meta_mcp::{MetaMcp, invoke::audit::with_dispatch_scope};
/// The nearest-name hint a misspelt capability key shares with a misspelt tool.
pub(crate) use meta_mcp_helpers::did_you_mean;
/// The gateway's one decode of a tool call's `arguments` (an object, or a
/// JSON string holding one), shared with the sanitize step so what it checks
/// is what dispatch uses (MIK-8154).
pub(crate) use meta_mcp_helpers::parse_tool_arguments_cow;
mod meta_mcp_helpers;
mod meta_mcp_helpers_init;
mod meta_mcp_helpers_routing;
mod meta_mcp_helpers_text;
mod meta_mcp_search_schema;
mod meta_mcp_tool_defs;
mod meta_mcp_tool_total;
mod middleware;
pub mod oauth;
// Crate-internal on purpose: the adapter is wired by `router` and by nothing
// else, so no caller outside the gateway can install it without the standard
// auth layer that must run first.
#[cfg(tp4)]
#[cfg(test)]
mod admin_standing_scan_tests;
#[cfg(test)]
pub(crate) mod chain_test_support;
#[cfg(test)]
pub(crate) mod syn_scan_support;
// Every egress matrix it feeds is `firewall`-gated.
#[cfg(all(test, feature = "firewall"))]
pub(crate) mod egress_fixture;
mod openwebui_adapter;
mod programs;
pub(crate) use openwebui_adapter::AssertionChecked;
pub(crate) mod outbound;
pub(crate) mod permits;
pub mod proxy;
#[cfg(tp4)]
#[cfg(test)]
mod proxy_scope_tests;
#[cfg(tp4)]
#[cfg(test)]
mod proxy_session_tests;
mod recent_writes;
pub mod recovery;
/// MIK-8747 / MIK-8748: a keyed replay is never served across protocol eras.
#[cfg(tp4)]
#[cfg(all(test, feature = "firewall"))]
mod replay_era_tests;
pub(crate) mod restart_config_floor;
mod restart_floor;
#[cfg(tp4)]
#[cfg(test)]
mod restart_floor_tests;
mod restart_slot;
mod restart_status;
#[cfg(test)]
mod route_check_matrix_tests;
mod router;
pub(crate) use router::SessionConfirmed;
/// The bind-host classifiers `setup export` shares with the router.
#[cfg(feature = "config-export")]
pub(crate) use router::{is_wildcard_bind, strip_brackets};
pub(crate) mod routes;
#[cfg(tp4)]
#[cfg(test)]
mod routes_tests;
#[cfg(tp4)]
#[cfg(all(test, feature = "webui"))]
mod stable_ui_routes_tests;
mod stop_budget;
/// The one constructor that turns a verified identity into a grant subject,
/// re-exported so the `MIK-7334.CATALOGUE.1` prefix cells can drive it WITHOUT
/// `router` itself becoming crate-visible. Same shape as
/// `STDIO_CREDENTIAL_PRINCIPAL` below. A fixture that reimplemented it could
/// not observe the trim/truncate-versus-raw-bytes divergence it exists to pin.
/// `#[cfg(test)]` because the cells are its only consumer today; MVP piece 3
/// (the reload loop) is what gives it a production caller.
#[cfg(test)]
pub(crate) use router::grant_subject_from_verified_identity;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use stop_budget::BACKEND_RESERVE_FOR_TEST;
pub(crate) mod search_disclosure;
mod server;
/// The verified-peer-chain token: the only way to a `CertIdentity`.
pub(crate) use server::PeerChainVerified;
/// The one stdio admission identifier, re-exported so a consumer outside
/// `gateway` can name it WITHOUT `server` itself becoming crate-visible.
/// It is the stdio caller's audit and display principal only: it decides
/// nothing, since `CallerProvenance` and the retained-result keys follow the
/// transport's mark (`StdioNonce`) instead (MIK-7272.OWNER.3). Only tests
/// outside `gateway` still name it.
#[cfg(test)]
pub(crate) use server::STDIO_CREDENTIAL_PRINCIPAL;
/// The stdio transport's mark: the only proof of `CallerProvenance::LocalTransport`.
pub(crate) use server::StdioNonce;
/// The declared account catalogue, for `cap list`'s readiness answer; crate-only.
pub(crate) use server::account_bindings::declare_account_descriptors;
#[cfg(test)]
pub(crate) use server::listener_mint_for_test;
// MIK-8407: the capability executor answers a changed account choice with it.
pub(crate) use meta_mcp::stored_binding::Refusal as StoredBindingRefusal;
/// The router fixture, for history rows outside `gateway` (`router` is private).
/// Exists for the configuration-history rows (`src/config_reload/history_*_tests.rs`).
#[cfg(all(test, feature = "webui"))]
pub(crate) use router::tests::audience_state;
pub(crate) use server::account_bindings::{ServeMode, sole_operator_asserted};
/// The test-only allocation meter, for allocation rows outside `gateway`
/// (`MIK-8201`), without `server` becoming crate-visible. The meter needs
/// only `cfg(test)`; its readers include rows built without `firewall`.
#[cfg(test)]
pub(crate) use server::signing_allocation_tests::alloc_meter;
pub(crate) mod session_id;
pub mod session_lifecycle;
pub mod state;
pub mod streaming;
pub mod subscription_registry;
pub(crate) mod task_route;
pub(crate) mod task_service;
pub mod trace;
#[cfg(feature = "webui")]
pub mod ui;
#[cfg(feature = "webui")]
pub(crate) mod ui_call;
pub(crate) mod undo;

/// Whether a web UI tool call (U12) or a call the undo planner makes is in
/// scope: such a call runs the tool itself and is never answered from a cache.
pub(crate) fn ui_call_runs_live() -> bool {
    #[cfg(feature = "webui")]
    let live = ui_call::in_scope();
    #[cfg(not(feature = "webui"))]
    let live = false;
    live || undo::in_scope()
}
pub mod webhooks;

pub use auth::{AuthState, ResolvedAuthConfig, auth_middleware};
// One owner for "is this host loopback", reachable crate-wide. `mod router` is
// private, so config validation and shadow discovery cannot spell the classifier
// without this line — and the alternative to the line is a second copy of the
// rule, which is what it exists to prevent. Crate-internal: no public surface.
pub use oauth::{
    AgentAuthState, AgentRegistry, GatewayKeyPair, OAuthAgentIdentity, agent_auth_middleware,
};
pub use proxy::ProxyManager;
pub(crate) use router::is_loopback_bind as is_loopback_host;
pub use server::Gateway;
pub(crate) use server::{next_start_refusal, reload_posture_refusal};
pub use streaming::{NotificationMultiplexer, TaggedNotification};
pub use webhooks::WebhookRegistry;

/// Where a credential may travel: `https://`, or `http://` to a loopback host,
/// which never leaves the machine. Every cleartext-credential guard decides
/// here, on [`is_loopback_host`], so no two of them can drift. A spelling the
/// classifier does not know (`localhost.`, `[::ffff:127.0.0.1]`) is refused.
pub(crate) fn is_tls_or_loopback(url: &url::Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => is_loopback_host(url.host_str().unwrap_or_default()),
        _ => false,
    }
}

/// Public test helpers for integration tests in `tests/`.
///
/// Exposes internal types (`AppState`, `MetaMcp`, `create_router`) that are
/// not part of the public API but are needed to build an in-process router
/// without starting a real TCP server.
///
/// Hidden from docs; only used in the `tests/` directory.
#[doc(hidden)]
pub mod test_helpers {
    pub use super::meta_mcp::prune_constant_signals;
    #[cfg(test)]
    /// Exists for the configuration-history rows (`src/config_reload/history_*_tests.rs`).
    pub(crate) use super::meta_mcp::{Authentication, MetaMcpCallerContext};
    pub use super::meta_mcp::{CacheKeyDeriver, stable_tool_order, tool_schema_fingerprint};
    pub use super::meta_mcp::{InvokeScope, MetaMcp};
    pub use super::router::{AppState, CallerStanding, create_router};
    pub use super::task_service::{
        ServiceError, StoreLimits, TaskExecutor, TaskService, open_runtime,
    };

    /// The one bound a test uses to say "this wait is a hang guard"
    /// (MIK-8247, MIK-8288): long enough that a loaded runner never reaches
    /// it on a green run, so it costs nothing until something is truly stuck.
    /// Lib tests reach it as `crate::test_wait::HANG_BOUND`.
    pub const HANG_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

    /// Bind `meta` to the HTTP server's change feed, as `serve` does (F24), so
    /// an in-process fixture advertises what the HTTP server advertises.
    pub fn bind_http_change_feed(meta: &MetaMcp) {
        meta.set_change_feed(super::ChangeFeed::Http);
    }

    /// `config` with the two security flags off, as fixtures set them on
    /// `AppState` before the flags moved into the published config
    /// (ADR-023). For `tests/` only, not a stable API.
    #[must_use]
    pub fn flags_off(mut config: crate::config::Config) -> crate::config::Config {
        config.security.sanitize_input = false;
        config.security.ssrf_protection = false;
        config
    }

    /// What an import says for `name` when its capability file is already
    /// there, so rows in `tests/` assert the sentence itself. For `tests/`
    /// only, not a stable API.
    #[must_use]
    pub fn name_taken(name: &str) -> String {
        crate::capability::name_taken(name)
    }

    /// The `OpenAPI` import's three refusal sentences, so rows in `tests/`
    /// assert the sentences themselves. For `tests/` only, not a stable API.
    #[cfg(feature = "webui")]
    pub const DOCUMENT_CHANGED: &str = super::ui::DOCUMENT_CHANGED;
    /// See [`DOCUMENT_CHANGED`].
    #[cfg(feature = "webui")]
    pub const CAPABILITIES_OFF: &str = super::ui::CAPABILITIES_OFF;
    /// See [`DOCUMENT_CHANGED`].
    #[cfg(feature = "webui")]
    pub const DIGEST_REQUIRED: &str = super::ui::DIGEST_REQUIRED;

    /// The OS config directory the gateway resolves, exactly what the crate's
    /// own lookup returns, so an integration test can prove it routes to a
    /// private home before scanning anything under it. For `tests/` only, with
    /// no stability promise. macOS has no such lookup (the gateway uses the
    /// home there), so neither does this.
    #[cfg(not(target_os = "macos"))]
    #[must_use]
    pub fn config_dir() -> Option<std::path::PathBuf> {
        crate::home_dir::config_dir()
    }

    /// A live config for a fixture whose auth (`auth`) differs from
    /// `config.auth`: the key table and record key it judges with are
    /// `auth`'s, as a gateway's are the ones it resolved at startup.
    /// For `tests/` only, not a stable API.
    #[must_use]
    pub fn live_config(
        config: crate::config::Config,
        auth: std::sync::Arc<super::ResolvedAuthConfig>,
    ) -> crate::config_reload::LiveConfig {
        crate::config_reload::LiveConfig::from_prepared(
            crate::config_reload::Generation::prepare_startup(config, auth),
        )
    }

    /// The authorizer a fixture's `SubscriptionRegistry` re-validates against:
    /// `config` with no key server, as a fixture's `AppState` carries it.
    #[must_use]
    pub fn auth_state(config: &crate::config::AuthConfig, record_key: &str) -> super::AuthState {
        super::AuthState {
            key_server: None,
            dashboard_bootstrap: std::sync::Arc::default(),
            tls_enabled: false,
            live_config: std::sync::Arc::new(live_config(
                crate::config::Config::default(),
                std::sync::Arc::new(super::ResolvedAuthConfig::from_config(config, record_key)),
            )),
            agent_auth: crate::gateway::oauth::AgentAuthState::new(
                false,
                std::sync::Arc::default(),
            ),
        }
    }

    /// Writes a whole `config` to `path` for a test fixture, through the
    /// locked plan-then-apply route with `CommentLoss::Rewrite` (it keeps the
    /// file's text where it can and otherwise rewrites the file): a fixture sets up
    /// a file, it does not race another writer.
    ///
    /// # Errors
    ///
    /// The writer's own error message.
    pub fn write_config_fixture(
        path: &std::path::Path,
        config: &crate::config::Config,
    ) -> Result<(), String> {
        crate::config_persistence::plan_config(
            path,
            crate::config_persistence::CommentLoss::Rewrite,
            |c| {
                *c = config.clone();
                Ok(crate::cli_support::SecretPlan::none())
            },
        )
        .and_then(crate::config_persistence::ConfigPlan::apply)
        .map(drop)
    }

    /// Writes config `text` to `path` for a test fixture, through the locked
    /// text editor (see [`write_config_fixture`]); the text must parse as a config.
    ///
    /// # Errors
    ///
    /// The writer's own error message.
    pub fn write_config_text_fixture(path: &std::path::Path, text: &str) -> Result<(), String> {
        crate::config_persistence::edit_config_text(path, |_| Ok(Some(text.to_owned()))).map(drop)
    }

    /// A receiver told once when a CLI config writer next starts waiting for
    /// `config`'s lock: a concurrency test overlaps two writers by it instead
    /// of a fixed sleep.
    pub fn when_waiting_for_config_lock(config: &std::path::Path) -> std::sync::mpsc::Receiver<()> {
        crate::config_persistence::when_waiting_for_lock(config)
    }

    /// Writes a fixture owner-only (0600 on Unix), as the gateway requires of
    /// a config or env file it loads (CONFIG.2). Same shape as `std::fs::write`,
    /// so a fixture swaps one call for the other.
    pub fn write_owner_only(
        path: impl AsRef<std::path::Path>,
        contents: impl AsRef<[u8]>,
    ) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            use std::io::Write as _;
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
            let mut file = crate::private_fs::create_file_private(
                path.as_ref(),
                crate::private_fs::Share::Exclusive,
            )?;
            file.write_all(contents.as_ref())
        }
        #[cfg(not(windows))]
        {
            std::fs::write(&path, contents)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            }
            Ok(())
        }
    }
    /// gateway.yaml, its journal and its staged original as they are on
    /// disk: each file's bytes, or `None` where it is absent or unreadable.
    /// A refusal must leave all three exactly as it found them, so every
    /// refusal test snapshots them before the refused call and checks after.
    ///
    /// For tests in `tests/` and the crate's own tests only; not public API.
    /// Read-only: it snapshots and asserts, and never writes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ConfigFiles {
        config: Option<Vec<u8>>,
        journal: Option<Vec<u8>>,
        original: Option<Vec<u8>>,
    }

    impl ConfigFiles {
        /// The three files belonging to the gateway.yaml at `config`, now.
        #[must_use]
        pub fn snapshot(config: &std::path::Path) -> Self {
            use crate::config_persistence::journal;
            let read = |path: &std::path::Path| std::fs::read(path).ok();
            Self {
                config: read(config),
                journal: read(&journal::journal_path(config)),
                original: read(&journal::original_path(config)),
            }
        }

        /// That the three files are as this snapshot found them.
        ///
        /// # Panics
        ///
        /// When any of them was written, removed or created since.
        // Kani's assert! ignores its message arguments, so `what` is unused there.
        #[cfg_attr(kani, allow(unused_variables))]
        pub fn assert_unchanged(&self, config: &std::path::Path, what: &str) {
            assert!(
                Self::snapshot(config) == *self,
                "{what}: gateway.yaml, its journal or its staged original changed"
            );
        }

        /// That none of the three exists: for a refusal whose premise
        /// deletes gateway.yaml mid-call, so there is no "before" to keep.
        ///
        /// # Panics
        ///
        /// When gateway.yaml, its journal or its staged original exists.
        // Kani's assert! ignores its message arguments, so `what` is unused there.
        #[cfg_attr(kani, allow(unused_variables))]
        pub fn assert_absent(config: &std::path::Path, what: &str) {
            use crate::config_persistence::journal;
            // Existence, not a read: an unreadable file is still left behind.
            let present = |path: &std::path::Path| std::fs::symlink_metadata(path).is_ok();
            let left = [
                ("gateway.yaml", present(config)),
                ("its journal", present(&journal::journal_path(config))),
                (
                    "its staged original",
                    present(&journal::original_path(config)),
                ),
            ];
            assert!(
                left.iter().all(|(_, here)| !here),
                "{what}: left behind: {left:?}"
            );
        }
    }
}

/// Run `measured` under a per-test Prometheus recorder and count the
/// plan-replay-skipped samples it emitted for `reason`: an exact count
/// from this test's own recorder, never a delta on the process-wide
/// registry a parallel test could satisfy. The pattern is
/// `router::security_metrics_tests::scrape`'s, so callers run on a
/// multi-thread tokio runtime. Here because `crate::gateway` is the
/// common ancestor of the three test trees that assert this counter
/// (router route guards, stdio guards, `meta_mcp` unit rows): a
/// private `#[cfg(test)]` item here reaches exactly those descendants
/// and nothing outside `gateway`.
#[cfg(all(test, feature = "metrics", feature = "firewall"))]
fn count_plan_replay_skipped<F: std::future::Future>(
    reason: &str,
    measured: F,
) -> (F::Output, u64) {
    count_samples(
        "mcp_gateway_collusion_plan_replay_skipped_total",
        reason,
        measured,
    )
}

/// [`count_plan_replay_skipped`] for the relay counter
/// (`mcp_gateway_collusion_relay_total`), by `reason` (an
/// untrackable stored read is counted `untrackable`).
#[cfg(all(test, feature = "metrics", feature = "firewall"))]
fn count_relay_reason<F: std::future::Future>(reason: &str, measured: F) -> (F::Output, u64) {
    count_samples("mcp_gateway_collusion_relay_total", reason, measured)
}

/// The samples of `metric` with `reason` that `measured` emitted, under a
/// per-test recorder.
#[cfg(all(test, feature = "metrics", feature = "firewall"))]
fn count_samples<F: std::future::Future>(
    metric: &str,
    reason: &str,
    measured: F,
) -> (F::Output, u64) {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let out = telemetry_metrics::with_local_recorder(&recorder, || {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(measured))
    });
    let count = handle
        .render()
        .lines()
        .find(|line| line.starts_with(metric) && line.contains(&format!("reason=\"{reason}\"")))
        .and_then(|line| line.rsplit(' ').next())
        .and_then(|n| n.split('.').next())
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(0);
    (out, count)
}
