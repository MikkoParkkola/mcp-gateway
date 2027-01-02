// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Backend management

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::Semaphore;

use crate::config::BackendConfig;
use crate::runtime::RuntimePlan;

/// How much JSON one paginated `*/list` may read before it stops asking for
/// pages: 10,000 entries of about 6,500 bytes in 100 pages. Bytes, not pages or entries,
/// because only bytes bound what the merged list holds in memory. Checked
/// between pages, so one more page (itself capped by the transport) can land
/// on top.
const MAX_LIST_MIB: usize = 64;

/// Counted for every page on top of its JSON, so endless empty pages reach
/// [`MAX_LIST_MIB`] after about 4,000 requests.
const LIST_PAGE_CHARGE: usize = 16 << 10;

/// Wall-clock budget for one paginated `*/list`, across every page
/// (design §2.G, revision 2). Checked between pages, never mid-request, so
/// the in-flight permit is held for at most this plus one page's timeout.
const LIST_DRAIN_BUDGET: Duration = Duration::from_secs(120);

mod annotations;
mod cached_metadata;
mod call_metrics;
pub(crate) use call_metrics::record_invocation;
mod caller_slots;
pub(crate) use caller_slots::{ColdClaim, LendRefusal};
mod catalogue_verdict;
mod descriptor_gate;
mod era;
mod fill_check;
mod identity_slots;
/// The identity-slot budget, which also bounds per-user event listeners.
pub(crate) use identity_slots::{MAX_IDENTITY_SLOTS, MAX_SLOTS_PER_PRINCIPAL};
mod input_keys;
mod lend;
mod lifecycle;
mod list_bounds;
mod list_drain;
pub(crate) use list_bounds::ListBounds;
pub(crate) mod listen;
mod metadata;
mod oauth_client;
mod old_client;
mod ops;
mod package_cache;
mod pool;
mod probe;
mod registry;
mod repin;
mod restart;
mod runtime_launch;
mod secret_send;
mod send_scope;
// The web UI's status rows are its only reader.
mod auth_wait;
#[cfg(feature = "webui")]
pub(crate) mod server_state;
#[cfg(feature = "webui")]
pub(crate) mod sign_in_flow;
mod sign_in_state;
mod status;
mod stdio_start;
mod stop;
pub(crate) mod tools_nudge;

impl Backend {
    /// This backend's signature chain policy (ASI07 inc3, design D1): the
    /// mode, the accepted origin key ids and the required last signer.
    pub(crate) fn chain_policy(&self) -> (crate::config::ChainMode, &[String], Option<&str>) {
        let config = &self.config;
        (
            config.signature_chain,
            &config.chain_origins,
            config.chain_signer.as_deref(),
        )
    }
}

pub(crate) use catalogue_verdict::CatalogueVerdict;
pub(crate) use era::removed_method_refusal_message;
pub(crate) use old_client::{OldClientAnswer, OldClientMethod};
// The web UI's start-once preview: a slotless HTTP start and a
// listing that neither caches nor commits verdicts.
#[cfg(feature = "webui")]
pub(crate) use era::start_detached_http;
pub(crate) use input_keys::{KeyAnswer, KeyAnswerKind, Lens};
#[cfg(feature = "webui")]
pub(crate) use metadata::{PreviewListing, list_tools_for_preview};
#[cfg(feature = "webui")]
pub(crate) use oauth_client::google_account_configured;
pub(crate) use oauth_client::google_server;
pub(crate) use pool::PoolKey;
use pool::PooledEntry;
pub(crate) use probe::HealthTicker;

pub(crate) use annotations::prepare_tool_metadata;
// Read only by the `firewall`-gated direct-route redaction rows.
#[cfg(all(test, feature = "firewall"))]
pub(crate) use descriptor_gate::descriptor_digest;
pub(crate) use descriptor_gate::{Judging, Listing};
pub(crate) use fill_check::{Completeness, LIST_FILL_COOLDOWN, text_absent};
pub(crate) use identity_slots::passthrough_binding;
pub use registry::{
    BackendLifecycle, BackendRegistry, BackendRuntimeState, BackendRuntimeStatus, BackendStatus,
};
pub(crate) use registry::{Handover, PER_USER_SESSIONS};
pub use runtime_launch::runtime_plan_for_backend;

/// MCP Backend - manages connection to a single MCP server
pub struct Backend {
    /// Backend name
    pub name: String,
    /// `name` as the `backend` metric label, shared so that recording a
    /// metric costs a reference count, not a copy of the name (MIK-8014.PERF.5).
    metric_label: telemetry_metrics::SharedString,
    /// The metric handles this backend's calls update.
    call_metrics: call_metrics::CallMetrics,
    /// `name` as the sender a notification raised in this backend's calls
    /// names (`transport::notify_ingress`), built once so a send costs a
    /// reference count.
    notify_origin: Arc<str>,
    /// Configuration
    config: BackendConfig,
    /// Runtime plan compiled from the backend's configured runtime profile.
    runtime_plan: Option<RuntimePlan>,
    /// Runs of `server_state`, so a row can prove how many backends the
    /// Overview evaluated.
    #[cfg(all(test, feature = "webui"))]
    server_state_evaluations: std::sync::atomic::AtomicUsize,
    /// Per-identity transport/session pool (MIK-6735). Always holds the
    /// canonical [`PoolKey::Shared`] slot; gains one [`PoolKey::PerUser`] slot
    /// per caller identity when identity propagation is configured, whatever
    /// its `session_mode`. Each slot carries its
    /// own transport and start lock, so concurrent warm-start/client requests do
    /// not spawn duplicate connections for the same slot and distinct users
    /// never share a session (IDP.7).
    pool: Arc<DashMap<PoolKey, Arc<PooledEntry>>>,
    /// Which per-user slot holds each caller's own catalogue (MIK-8356,
    /// design R3.5): caller principal id to that slot's binding and entry.
    /// Written when a fill stores into the slot, removed with the entry
    /// (`retire`), so an entry lives exactly as long as its slot.
    caller_slots: DashMap<String, caller_slots::CallerSlot>,
    /// Woken when a caller's own slot is recorded or a cold view published,
    /// so a listing waiting on another's lease serves its result.
    caller_slot_stored: tokio::sync::Notify,
    /// Failsafe configuration, cloned so a freshly created pool slot
    /// (`pooled_entry`) can build its own independent `Failsafe` (MIK-6735
    /// fix 1). The per-backend `Failsafe` this replaced is gone; every slot,
    /// including Shared, now owns one.
    failsafe_config: crate::config::FailsafeConfig,
    /// Test-only: one re-probe pauses between finding its slot and discarding
    /// the era, so a removal can land inside that window (MIK-7643).
    #[cfg(test)]
    after_reprobe_lookup: crate::test_pause::Slot,
    /// Test-only: a listing whose claim found the view taken pauses before
    /// it looks for the running lease, so a publish can land in between.
    #[cfg(test)]
    pub(crate) before_lease_lookup: crate::test_pause::Slot,
    /// Test-only: a listing's claims pause before its account pre-pass, so a
    /// row can let the step's deadline cut the pre-pass short.
    #[cfg(test)]
    pub(crate) before_listing_prepass: crate::test_pause::Slot,
    /// Test-only: a stored read that won a cold claim pauses before it
    /// resolves (MIK-8392 C3, C4, L1, L1b).
    #[cfg(test)]
    pub(crate) cold_winner: crate::test_pause::Slot,
    /// Test-only: a warm stored read pauses after it captured its Held entry
    /// and before its mismatch forget (MIK-8392 L2).
    #[cfg(test)]
    pub(crate) after_warm_capture: crate::test_pause::Slot,
    /// Test-only (MIK-8392 N0): a stored read skips the account pre-pass for
    /// this backend's targets.
    #[cfg(test)]
    pub(crate) skip_account_prepass: std::sync::atomic::AtomicBool,
    /// Test-only (MIK-8392 N0): stored reads that found no account outcome
    /// recorded for this backend's target (the pre-pass never ran).
    #[cfg(test)]
    pub(crate) unfilled_outcome_reads: std::sync::atomic::AtomicUsize,
    /// Test-only: loans this backend's lent-only slots refused
    /// (`lend_to_slot`), counted per binding, so a row reads its caller's own.
    #[cfg(test)]
    pub(crate) lend_refusals: parking_lot::Mutex<std::collections::HashMap<String, usize>>,
    /// Consecutive health-probe answers this peer declined to serve
    /// (MIK-7217, OUTBOUND.2).
    ///
    /// A refusal is neither health nor a fault: the peer answered, so nothing
    /// is broken, but it did not serve the probe. Counting them is what lets
    /// the probe leave a declining peer alone without leaving a peer that
    /// declines *everything* wedged and green for ever. Reset by a served
    /// answer and by the fault and timeout arms, which restart on their own
    /// terms and so start the count afresh against a new transport.
    unserved_consecutive: AtomicU64,
    /// Lifetime unserved answers, the in-process value behind
    /// `mcp_health_probe_unserved_total` for this backend.
    unserved_total: AtomicU64,
    /// Set while a health probe is on the wire (MIK-7217, OUTBOUND.2).
    ///
    /// "Consecutive unserved" counts answers, not ticks, and a peer that is
    /// slow rather than broken would otherwise have a second probe sent at it
    /// while the first is still outstanding - inflating the count toward a
    /// restart the peer never earned, and doubling the traffic to a backend
    /// already struggling to answer.
    probe_in_flight: std::sync::atomic::AtomicBool,
    /// Cached tools
    // The four metadata caches and the resend set derived from the first of
    // them USED TO LIVE HERE. They are fields on `PooledEntry` now
    // (MIK-7334.CATALOGUE.1): a backend-wide cache serves one identity's
    // catalogue to every other identity sharing the backend, and a
    // backend-wide resend set lets one identity's fill decide another's retry
    // policy. Deleting them rather than adding a keyed path beside them is
    // deliberate — it is what makes the compiler enumerate every reader.
    /// Cache TTL
    cache_ttl: Duration,
    /// Last used timestamp
    last_used: AtomicU64,
    /// Concurrency limiter
    semaphore: Semaphore,
    /// Request counter
    request_count: AtomicU64,
    /// Fills admitted plus joins observed: a list fill that passed admission
    /// (`admit_fill`) or a caller that waited on one already under way (the
    /// fill's `waiting` hook). Any change across a check is an effect, so the
    /// nonce stays spent (MIK-8353, r4 §70).
    list_fills: AtomicU64,
    /// Cleanup tasks for transports that `force_restart` replaced while
    /// requests were still using them, plus the shutdown latch that stops new
    /// ones being created.
    ///
    /// Each task waits for its transport's last owner to let go and then closes
    /// it. The handles are kept rather than detached so [`Backend::stop`] can
    /// drain them: a replaced transport is no longer reachable through `pool`,
    /// so shutdown would otherwise close only the CURRENT transport and let the
    /// runtime exit with the old one's `close()` unrun — skipping an HTTP
    /// backend's session DELETEs at exactly the reload and shutdown boundaries
    /// where they matter.
    ///
    /// `stopping` and `handles` share one lock because they are one decision:
    /// whether more cleanup work can still appear. Without the latch,
    /// `force_restart` racing shutdown can register a cleanup after the final
    /// drain — or worse, start a whole new child process after `stop()` has
    /// torn the backend down, leaving an orphan nothing will ever close.
    replaced_transport_cleanups: parking_lot::Mutex<CleanupState>,
    /// Admitted `PerUser` slots and eviction-close permits (#2300).
    identity_slots: Arc<identity_slots::IdentitySlots>,
    /// Serialises whole lifecycle transitions against each other.
    ///
    /// The `stopping` latch alone is not enough: `force_restart` reads it, then
    /// does async work, so it can pass the check BEFORE `stop()` latches and
    /// then register a cleanup - or start a whole new child - AFTER shutdown's
    /// final drain. A flag cannot close that window because the check and the
    /// work it guards are not one operation.
    ///
    /// So restarts take this shared, and `stop()` takes it exclusively: a
    /// restart either finishes entirely before shutdown begins, or starts
    /// afterwards and sees the latch. Shared rather than exclusive for restarts
    /// because concurrent restarts are already serialised by the slot's
    /// `start_lock`; this is only about excluding shutdown.
    lifecycle: tokio::sync::RwLock<()>,
    /// Tools withheld for a blocking tool-poisoning finding, across every
    /// caller slot, and the log lines already written for them (#1441).
    descriptor_gate: descriptor_gate::DescriptorGate,
    /// Makes [`Backend::stop`] single-flight.
    ///
    /// Without it, two concurrent callers both run the teardown and whichever
    /// takes the cleanup list first is the only one that waits - the other
    /// returns while transports are still closing. For a shutdown API that is
    /// the wrong contract: "stop returned" has to mean "everything is closed",
    /// or a caller can let the runtime exit with children still alive. The
    /// repository exposes several concurrent reload and shutdown entry points,
    /// so "callers must not race" was not a contract anyone could honour.
    ///
    /// A second caller blocks here, then observes `stopped` and returns - so it
    /// waits for the SAME completion the first caller produced.
    stop_once: tokio::sync::Mutex<()>,
    /// Set when a `stop()` has run to completion.
    stopped: std::sync::atomic::AtomicBool,
    /// Shutdown stage budgets, overridable so tests can reach windows that the
    /// production values close by accident.
    ///
    /// The single-flight contract is a case in point: with the shipped budgets
    /// a second caller's lifecycle wait (15s) always outlasts the first
    /// caller's close stage (10s), so the difference between having the gate
    /// and not having it is unobservable. That is a coincidence of two
    /// unrelated constants, not a guarantee, and a test that cannot see the
    /// difference cannot stop someone reordering them later.
    /// Starts that have spawned a process (or opened a session) but have not yet
    /// either published it or been refused.
    ///
    /// A counter rather than the lifecycle lock, because `start_entry` is
    /// reached from inside `force_restart`, which already holds that lock's read
    /// side - and `tokio::sync::RwLock` reads are not reentrant when a writer is
    /// queued, so nesting them would deadlock against `stop()`.
    ///
    /// `stop()` waits for this to reach zero. Refusing to publish is not enough
    /// on its own: a start that has spawned its child and is waiting on the MCP
    /// handshake owns a live process, and shutdown returning before that
    /// resolves leaves the process running for as long as the handshake takes.
    starts_in_flight: std::sync::atomic::AtomicUsize,
    /// The one admitted start an events subscribe runs to learn the HTTP
    /// transport, shared by every subscribe waiting on it (MIK-7969).
    events_resolution: parking_lot::Mutex<Option<listen::Resolution>>,
    /// Resolution tasks spawned so far: one per in-flight start, not one per
    /// waiting subscribe (MIK-7969 M2).
    #[cfg(test)]
    events_resolutions: std::sync::atomic::AtomicUsize,
    /// Where this backend's transports may connect; stamped by its registry.
    /// Unstamped means `Configured`: a backend no config governs.
    destination: std::sync::OnceLock<crate::security::ssrf::DestinationPolicy>,
    /// Whether `security.hardened.private_backends` lists this backend. Not
    /// kept under `Public`, where `destination` says it.
    listed_private: std::sync::atomic::AtomicBool,
    /// Resolves this backend's `secrets:` values; stamped by its registry.
    /// Unstamped, a call a rule applies to is refused: it never resolves
    /// against the process environment in place of the gateway's own.
    secret_resolver: std::sync::OnceLock<Arc<crate::secrets::SecretResolver>>,
    /// The values this backend's rules resolved to, shared with every
    /// instance of its name; stamped by its registry.
    needles: std::sync::OnceLock<Arc<crate::security::needles::NeedleSet>>,
    /// The configured `headers:`/`env:` credentials this instance was seeded
    /// with: held redacted while it is registered, compared on reload.
    configured: std::sync::OnceLock<crate::config::configured_secrets::ConfiguredSecrets>,
    /// Where this backend says its shared start succeeded; stamped by its
    /// registry (MIK-8347). Unstamped: nobody listens.
    started: std::sync::OnceLock<tokio::sync::broadcast::Sender<String>>,
    /// Set, and never cleared, when a start began before any stamp: whatever
    /// that start built may still be alive somewhere (pooled, closing, held
    /// by a request), so a hardened pairing refuses this backend (MIK-7700).
    connected_unpinned: std::sync::atomic::AtomicBool,
    /// The one interactive login at a time every start of this backend
    /// shares (MIK-7982).
    pub(crate) login_gate: Arc<crate::oauth::login_gate::LoginGate>,
    /// Everything this backend keeps about signing in.
    pub(crate) sign_in: sign_in_state::SignInState,
    /// A test's pause point in an HTTP start, after it read the policy it
    /// builds under and before it builds anything from it or
    /// [`Backend::begin_connecting`] checks and marks.
    #[cfg(test)]
    mark_window_gate: parking_lot::Mutex<Option<Arc<MarkWindowGate>>>,
    /// A test's pause point in an HTTP start, after its era step and before
    /// the handshake shape is chosen (MIK-8056).
    #[cfg(test)]
    era_decision_gate: parking_lot::Mutex<Option<Arc<MarkWindowGate>>>,
    /// A test's pause point in a start, just after its transport is
    /// published (the publish order of MIK-7897 LIFE.3a).
    #[cfg(test)]
    pub(crate) publish_gate: parking_lot::Mutex<Option<Arc<MarkWindowGate>>>,
    /// A test's pause point in `force_restart`, past its login and stopping
    /// checks and before it builds or takes anything (MIK-8258 RACE.1).
    #[cfg(test)]
    pub(crate) restart_take_gate: parking_lot::Mutex<Option<Arc<MarkWindowGate>>>,
    /// A test's pause point in `health_probe`, after its start failed and
    /// before it decides whether to rebuild (MIK-8258 RACE.5).
    #[cfg(test)]
    pub(crate) probe_error_gate: parking_lot::Mutex<Option<Arc<MarkWindowGate>>>,
    /// How many forced restarts reached their rebuild: a test's observable
    /// for "the probe restarted", which a failed rebuild that keeps the old
    /// transport pooled cannot show through the slot (MIK-8012).
    #[cfg(test)]
    pub(crate) rebuilds_attempted: std::sync::atomic::AtomicUsize,
    /// The OAuth client of the last HTTP transport a start built: a row ages
    /// its token on demand instead of sleeping one out (MIK-8269).
    #[cfg(test)]
    pub(crate) last_oauth_client:
        parking_lot::Mutex<Option<Arc<tokio::sync::Mutex<crate::oauth::OAuthClient>>>>,
    /// Run once by the next publish between its era install and its slot
    /// write: where a concurrent era writer must not land (MIK-8012 HOLD.1).
    #[cfg(test)]
    pub(crate) between_install_and_write: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once by the next publish after it writes the listen handle and
    /// before it writes the transport: inside the swap a reader of the slot's
    /// detected flavour must not see (MIK-8125).
    #[cfg(test)]
    pub(crate) between_listen_and_transport: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The slot's era (`cached_now`) just before each publish makes a
    /// transport reachable: the dialect its first request is shaped in
    /// (MIK-8012 boundary rows).
    #[cfg(test)]
    pub(crate) era_at_publish: parking_lot::Mutex<Vec<Option<crate::protocol::era::PeerEra>>>,
    /// A test's stand-ins for the user's token store and browser, used by the
    /// OAuth client [`Backend::create_oauth_client`] builds.
    #[cfg(test)]
    oauth_test_seam: parking_lot::Mutex<Option<OAuthTestSeam>>,
    pub(crate) budgets: ShutdownBudgets,
    /// Unique for the life of the process (`MIK-8127`): names this instance in
    /// the nudges it sends, so a replaced instance's late ones are ignored.
    instance: u64,
    /// Where this instance's nudges go, set when a registry with a change feed
    /// holds it.
    nudge_feed: std::sync::OnceLock<tools_nudge::NudgeFeed>,
    /// The stop deadline of the registry that holds this instance, set when
    /// it is registered; each stdio transport it builds joins it.
    pub(crate) stop_deadline: std::sync::OnceLock<Arc<crate::transport::StopDeadline>>,
    /// Whether a per-user store nudge is queued and unread (`MIK-8148`).
    views_dirty: tools_nudge::ViewsDirty,
    /// A tool the next drain snapshot blocks between reading the descriptor
    /// filter and reading the slots, so a test can land a verdict there.
    #[cfg(test)]
    snapshot_seam: parking_lot::Mutex<Option<String>>,
    /// A list the next drain stores into the shared slot right after reading
    /// it, so a test can land a store between that read and the next.
    #[cfg(test)]
    shared_read_seam: parking_lot::Mutex<Option<Vec<crate::protocol::Tool>>>,
}

/// Where a test backend's OAuth client keeps tokens, and who plays the
/// browser it hands the authorization URL to.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct OAuthTestSeam {
    pub(crate) storage_dir: std::path::PathBuf,
    pub(crate) keys: Option<Arc<dyn crate::oauth::SignInKeys>>,
    pub(crate) open_browser: Arc<dyn Fn(&str) -> bool + Send + Sync>,
}

/// Holds a start in the window before it marks: the start signals `reached`
/// and waits for `release`.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct MarkWindowGate {
    pub(crate) reached: tokio::sync::Notify,
    pub(crate) release: tokio::sync::Notify,
}

impl Backend {
    /// Set by [`BackendRegistry`]; the first stamp wins.
    pub(crate) fn stamp_started(&self, feed: tokio::sync::broadcast::Sender<String>) {
        let _ = self.started.set(feed);
    }

    /// Tell the registry this backend's shared start succeeded. No listener
    /// is not an error.
    pub(super) fn announce_started(&self) {
        if let Some(feed) = self.started.get() {
            let _ = feed.send(self.name.clone());
        }
    }

    /// Set by [`BackendRegistry`]; the first stamp wins.
    pub(crate) fn stamp_destination(&self, policy: crate::security::ssrf::DestinationPolicy) {
        let _ = self.destination.set(policy);
    }

    /// Set by [`BackendRegistry`] from `security.hardened.private_backends`.
    fn note_listed_private(&self, listed: &std::collections::HashSet<String>) {
        self.listed_private.store(
            listed.contains(&self.name),
            std::sync::atomic::Ordering::SeqCst,
        );
    }

    /// How long this backend's catalogue lists stay fresh (`meta_mcp.cache_ttl`).
    pub(crate) fn cache_ttl(&self) -> Duration {
        self.cache_ttl
    }

    /// Whether a start began on this HTTP or WebSocket backend before any
    /// destination policy was stamped on it. What that start built was not
    /// pinned and cannot be re-pinned in place (closing it would itself send
    /// to the address), so pairing refuses instead (MIK-7700).
    pub(crate) fn started_unpinned(&self) -> bool {
        self.destination_bound()
            && self.destination.get().is_none()
            && self
                .connected_unpinned
                .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether this backend's transports connect under its destination
    /// policy. A stdio child reaches no network destination of its own; every
    /// other transport does, an A2A agent included (MIK-8063).
    pub(crate) fn destination_bound(&self) -> bool {
        !matches!(
            self.config.transport,
            crate::config::TransportConfig::Stdio { .. }
        )
    }

    /// Whether this backend is an A2A agent (MIK-8063): its input rounds must
    /// be bound to the caller who was asked. Read from the transport's name,
    /// which every build has, so no feature gate is needed here.
    pub(crate) fn is_a2a(&self) -> bool {
        self.config.transport.transport_type() == "a2a"
    }

    /// Start the outbound A2A bridge (MIK-8063) under `destination`: the agent
    /// becomes one tool behind the same funnel as every backend. Like the HTTP
    /// arm, the configured address is checked before anything connects and
    /// every request goes through the guarded client. An agent has no
    /// server-initiated stream, so the caller sets no listener. The caller has
    /// marked the backend connecting and passed `begin_connecting` first.
    #[cfg(feature = "a2a")]
    async fn start_a2a(
        &self,
        key: &pool::PoolKey,
        entry: &pool::PooledEntry,
        destination: crate::security::ssrf::DestinationPolicy,
    ) -> crate::Result<Arc<crate::a2a::transport::A2aTransport>> {
        let crate::config::TransportConfig::A2a {
            a2a_url,
            a2a_agent_card_path,
        } = &self.config.transport
        else {
            return Err(crate::Error::Config(format!(
                "backend '{}' is not an A2A backend",
                self.name
            )));
        };
        // A lent-only per-user slot sends only what its dispatches lend: the
        // transport takes the slot's lender and no static header.
        let lender = (matches!(key, pool::PoolKey::PerUser { .. })
            && self.per_user_slot_credential() == crate::transport::SlotCredential::LentOnly)
            .then(|| Arc::clone(&entry.lender));
        crate::a2a::transport::A2aTransport::start(
            a2a_url,
            a2a_agent_card_path.as_deref(),
            &self.config.headers,
            self.config.timeout,
            destination,
            lender,
            self.needles.get().cloned(),
        )
        .await
    }

    /// Start a WebSocket transport under `destination`, the policy the start
    /// read when it marked the backend.
    async fn start_websocket(
        &self,
        ws_url: &str,
        protocol_version: Option<String>,
        destination: crate::security::ssrf::DestinationPolicy,
    ) -> crate::Result<Arc<crate::transport::websocket::WebSocketTransport>> {
        crate::transport::websocket::WebSocketTransport::start_with_destination(
            ws_url,
            &self.config.headers,
            self.config.timeout,
            protocol_version,
            destination,
            self.needles.get().cloned(),
        )
        .await
    }

    /// The policy this backend's transports connect under.
    pub(crate) fn destination(&self) -> crate::security::ssrf::DestinationPolicy {
        self.destination
            .get()
            .copied()
            .unwrap_or(crate::security::ssrf::DestinationPolicy::Configured)
    }
}

/// How long each stage of [`Backend::stop`] may take before it gives up.
///
/// Bounds SHUTDOWN, never a request: exceeding any of these abandons cleanup
/// rather than closing anything under a live caller, so none of them can cut a
/// request short.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ShutdownBudgets {
    /// How long to wait to exclude a restart already in flight. Sized above a
    /// typical backend start, and finite so a hung one cannot hang shutdown.
    pub(crate) lifecycle_wait: Duration,
    /// How long the whole pooled-transport close stage may take.
    pub(crate) close_stage: Duration,
    /// How long to wait for in-flight starts, and then for replaced-transport
    /// cleanups. Each gets this much, starting when that wait begins.
    pub(crate) drain: Duration,
}

impl Default for ShutdownBudgets {
    fn default() -> Self {
        Self {
            lifecycle_wait: Duration::from_secs(15),
            close_stage: Duration::from_secs(10),
            drain: Duration::from_secs(10),
        }
    }
}

/// Decrements [`Backend::starts_in_flight`] however its start ends - published,
/// refused, failed, or unwound by an error further up.
pub(crate) struct StartGuard<'a>(&'a std::sync::atomic::AtomicUsize);

impl StartGuard<'_> {
    pub(crate) fn new(counter: &std::sync::atomic::AtomicUsize) -> StartGuard<'_> {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        StartGuard(counter)
    }
}

impl Drop for StartGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// What [`Backend::force_restart`] actually did.
///
/// Distinguishing "rebuilt" from "skipped" matters because the admin revive
/// endpoint reports it to a human: an `Ok` that meant "did nothing because we
/// are shutting down" was being rendered as `transport_rebuilt: true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartOutcome {
    /// The transport was replaced with a freshly started one.
    Rebuilt,
    /// Nothing was done: the backend is shutting down.
    SkippedStopping,
}

/// Deferred-cleanup bookkeeping for [`Backend`], behind a single lock.
#[derive(Default)]
pub(crate) struct CleanupState {
    /// Set by [`Backend::stop`] before it tears anything down, and never
    /// cleared: **a stopped `Backend` is terminal.** Do not add a reset. Both
    /// config-reload paths (`src/config_reload/mod.rs`) stop the old instance
    /// and construct a NEW one rather than reviving it, so a latch that never
    /// clears is the accurate model. Clearing it would reintroduce the window
    /// where a start publishes into a pool shutdown has already emptied.
    pub(crate) stopping: bool,
    /// Cleanup tasks awaiting their transport's last owner.
    pub(crate) handles: Vec<tokio::task::JoinHandle<()>>,
    /// Every stdio transport this backend started, pooled or not (MIK-7923,
    /// design M1): a replaced transport held by a busy caller or an orphaned
    /// entry is still here, so [`Backend::retire_now`] reaches it. An entry
    /// dies with its last strong reference; the next registration prunes it.
    pub(crate) live: Vec<std::sync::Weak<dyn crate::transport::LiveTree>>,
}

// The cells read counters from a local Prometheus render.
#[cfg(tp3)]
#[cfg(test)]
#[path = "blocked_names_tests.rs"]
mod blocked_names_tests;
#[cfg(tp3)]
#[cfg(test)]
#[path = "descriptor_withholding_tests.rs"]
mod descriptor_withholding_tests;
#[cfg(tp3)]
#[cfg(all(test, feature = "metrics"))]
mod f13_fill_tests;
#[cfg(tp3)]
#[cfg(test)]
mod list_paging_tests;
#[cfg(tp3)]
#[cfg(test)]
mod pool_tests;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "resend_isolation_tests.rs"]
mod resend_isolation_tests;

/// A backend's gateway-only members are gone at ingress.
#[cfg(tp3)]
#[cfg(test)]
#[path = "reserved_ingress_tests.rs"]
mod reserved_ingress_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "silence_resend_tests.rs"]
mod silence_resend_tests;

#[cfg(test)]
#[path = "slot_eviction_tests.rs"]
mod slot_eviction_tests;

// MIK-9216.EFFECT.1: the slot a settled execution stores, and the exact
// lookup its replay makes.
#[cfg(tp3)]
#[cfg(test)]
#[path = "slot_effect_tests.rs"]
mod slot_effect_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "send_check_eviction_tests.rs"]
mod send_check_eviction_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "caller_slots_g3_tests.rs"]
mod caller_slots_g3_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "grant_reload_eviction_tests.rs"]
mod grant_reload_eviction_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "eviction_close_bound_tests.rs"]
mod eviction_close_bound_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "eviction_close_cap_tests.rs"]
mod eviction_close_cap_tests;

#[cfg(test)]
#[path = "identity_slot_probe_tests.rs"]
mod identity_slot_probe_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "start_failure_slot_tests.rs"]
mod start_failure_slot_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "era_stale_probe_tests.rs"]
mod era_stale_probe_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "era_retired_slot_tests.rs"]
mod era_retired_slot_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "era_start_own_probe_tests.rs"]
mod era_start_own_probe_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "era_per_slot_tests.rs"]
mod era_per_slot_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "era_lent_reprobe_tests.rs"]
mod era_lent_reprobe_tests;

#[cfg(tp3)]
#[cfg(all(test, feature = "a2a"))]
#[path = "a2a_lent_slot_tests.rs"]
mod a2a_lent_slot_tests;

#[cfg(tp3)]
#[cfg(all(test, unix))]
#[path = "frame_limit_start_tests.rs"]
mod frame_limit_start_tests;

#[cfg(tp3)]
#[cfg(all(test, unix))]
#[path = "stop_deadline_tests.rs"]
mod stop_deadline_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "stateless_tools_slot_tests.rs"]
mod stateless_tools_slot_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "websocket_backend_tests.rs"]
mod websocket_backend_tests;

#[cfg(tp3)]
#[cfg(test)]
mod destination_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "publish_order_tests.rs"]
mod publish_order_tests;

#[cfg(tp3)]
#[cfg(test)]
#[path = "started_feed_tests.rs"]
mod started_feed_tests;
#[cfg(tp3)]
#[cfg(test)]
#[path = "stop_race_tests.rs"]
mod stop_race_tests;
