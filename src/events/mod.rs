// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MCP Events (MIK-7630): event types offered to clients as webhook
//! subscriptions (`events/list`, `events/subscribe`, `events/unsubscribe`).
//!
//! Design: the mcp events design. I1 is the
//! protocol surface, the store and callback verification; I2 the delivery
//! pipeline: emission, fan-out, the outbox and the worker. Served over HTTP
//! only: webhook mode needs an authenticated principal, which a stdio
//! session does not carry.

#[cfg_attr(
    not(feature = "webui"),
    allow(
        dead_code,
        reason = "dead-letter administration is served by the web UI router"
    )
)]
mod admin;
mod backend_source;
mod client;
mod dedupe;
mod deferred_warn;
mod delivery;
#[cfg(tp5)]
#[cfg(test)]
mod delivery_tests;
mod fanout;
mod governance;
pub(crate) mod lease;

/// Bumped whenever a gateway credential may have been revoked: a key-server
/// revocation or a config change (an API key removed, an identity provider
/// changed). Every hub re-checks its per-user listeners at once rather than
/// at its next sweep. Process-wide on purpose: a second hub in
/// one process only re-checks once more.
static CREDENTIALS_CHANGED: std::sync::LazyLock<tokio::sync::watch::Sender<u64>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::channel(0).0);

/// A gateway credential may have been revoked: see [`CREDENTIALS_CHANGED`].
pub(crate) fn credentials_changed() {
    CREDENTIALS_CHANGED.send_modify(|n| *n = n.wrapping_add(1));
}

/// Whether `events/stream` is served. Off in this release: the method then
/// answers `-32601` and `events/list` offers no `push` mode. The unit tests
/// run with it on, so the stream code stays exercised; the integration tests
/// build the library as shipped, with it off.
pub(crate) const STREAM_SERVED: bool = cfg!(test);
mod lease_rpc;
mod listener_credential;
pub(crate) use listener_credential::{FenceRead, ListenerGrant, ListenerMint};
mod lifecycle;
pub(crate) mod limiter;
pub(crate) mod observation;
mod operational_source;
pub(crate) use operational_source::{Markers, install_marker_observers};
mod outbox;
mod rate;
mod reconcile;
mod records;
mod reload;
mod rpc;
mod runtime;
mod schedule_source;
mod services;
mod store;
mod stream;
mod stream_frames;
mod stream_limits;
mod stream_loop;
mod stream_open;
mod stream_send;
mod stream_task;
pub(crate) use stream::{Item as StreamItem, Judged, Opened, Place, StreamGate, StreamOpen};
#[cfg(tp5)]
#[cfg(test)]
mod stream_beat_gap_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_caps_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_catalogue_age_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_catalogue_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_clock_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_close_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_cursor_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_gap_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_heartbeat_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_max_age_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_open_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_revoke_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_ring_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_seal_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_slot_tests;
#[cfg(test)]
#[path = "stream_socket_fixture_tests.rs"]
mod stream_socket_fixture;
#[cfg(tp5)]
#[cfg(test)]
mod stream_socket_h2_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stream_socket_tests;
// Test-only, and named as test code so the source scans read it as such:
// it holds a mock event source, not a product one.
#[cfg(test)]
#[path = "stream_support_tests.rs"]
pub(crate) mod stream_test_support;
mod tap;
#[cfg(tp5)]
#[cfg(test)]
mod tap_tests;
mod task_source;
mod types;
mod upstream;
mod upstream_listener;
mod upstream_need;
mod upstream_session;
pub(crate) mod watch_source;
mod webhook_source;
mod worker;

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use parking_lot::RwLock;

#[cfg(feature = "webui")]
pub(crate) use admin::{ReplayRefusal, is_dead_reason};
pub(crate) use fanout::CatalogueScan;
#[cfg(feature = "webui")]
pub(crate) use governance::Actor;
pub(crate) use records::ReadFromOwnStore;
pub(crate) use records::{ApiKeyRef, Credential, LiveBinding};
// Owner-only directory creation and directory sync, shared with the secret
// files store (ADR-028).
pub(crate) use records::sync_dir;
// Path-based private directory creation: the Windows secret files store's
// probe (a create only) and the CLI credential store. The unix secret files
// store holds its directory instead.
pub(crate) use records::create_private_dir;
// The files store's sync through its held directory handle.
pub(crate) use records::sync_with;
// Test seam only: the secret store's unix settle rows count its folder syncs.
#[cfg(all(test, unix))]
pub(crate) use records::sync_fault;
pub(crate) use rpc::Caller;
pub(crate) use services::{LiveCredentials, Services};
pub(crate) use types::CallbackFailure;
pub(crate) use types::{RpcError, Visibility};
pub(crate) use upstream::listener_ineligible as upstream_listener_ineligible;
pub(crate) use upstream::live_ineligible as upstream_live_ineligible;
pub(crate) use webhook_source::Inbound;

use crate::config::EventsConfig;
use crate::gateway::WebhookRegistry;
use types::EventDescriptor;

/// The events core: configuration, store, callback client and catalogue.
pub(crate) struct EventsHub {
    /// This hub, so a synchronous change can post its key reconcile.
    me: std::sync::Weak<EventsHub>,
    config: EventsConfig,
    store: Arc<store::Store>,
    client: client::CallbackClient,
    verify_limit: limiter::HostLimiter,
    sources: RwLock<Vec<Arc<dyn EventSource>>>,
    runtime: runtime::Runtime,
    /// Sources' started lifecycle keys; see [`lifecycle`].
    lifecycle: lifecycle::Started,
    debounce: backend_source::Debounce,
    /// Passthrough tokens held for subscribers' listeners, memory only.
    leases: lease::LeaseStore,
    /// Held while the catalogue changes or is read to delete from it.
    catalogue_gate: parking_lot::Mutex<()>,
    /// The webhook routes, for the payload fields a subscribe records
    /// (MIK-8076). Set once with the webhook source.
    webhook_registry: std::sync::OnceLock<Arc<parking_lot::RwLock<WebhookRegistry>>>,
    /// Held by each burial and dead-letter sweep from its store call through
    /// its last receipt, so a burial's receipt comes before any eviction of
    /// it. Taken before the store's own lock, and never with `lifecycle`.
    receipts: tokio::sync::Mutex<()>,
    /// Recent occurrences per event type, for poll and stream readers.
    tap: tap::Tap,
    /// The open `events/stream` readers: their caps and counts.
    streams: stream::Streams,
    /// Test-only: one subscribe pauses between its commit and its audit.
    #[cfg(test)]
    after_commit: crate::test_pause::Slot,
    /// Test-only: one subscribe pauses after its commit-time re-check, still
    /// holding the catalogue gate, before its store admit (MIK-8038).
    #[cfg(test)]
    before_admit: crate::test_pause::Slot,
    /// Test-only: one burial pauses between its store call and its receipts.
    #[cfg(test)]
    before_receipts: crate::test_pause::Slot,
    /// Test-only: one attempt pauses just before its send admission.
    #[cfg(test)]
    before_send: crate::test_pause::Slot,
    /// Test-only: one attempt pauses right after its claim (MIK-8202 E3).
    #[cfg(test)]
    after_claim: crate::test_pause::Slot,
    /// Test-only: one attempt pauses just before its last retry-window read
    /// (MIK-8202 E3b).
    #[cfg(test)]
    before_window: crate::test_pause::Slot,
    /// Test-only: one attempt pauses just before its access is checked again
    /// after the attempt is on record (MIK-8202).
    #[cfg(test)]
    before_recheck: crate::test_pause::Slot,
    /// Test-only: one withdraw pauses between judging its rows and deleting
    /// them (reconcile table T07).
    #[cfg(test)]
    before_withdraw: crate::test_pause::Slot,
}

/// One producer of events (design §4). The core knows sources only through
/// this trait; crate-private, so a source is added inside the crate and the
/// public surface does not widen (I4 build notes).
#[async_trait::async_trait]
pub(crate) trait EventSource: Send + Sync {
    /// What kind of producer this is.
    fn kind(&self) -> types::SourceKind;
    /// The event types this source offers now.
    fn descriptors(&self) -> Vec<EventDescriptor>;
    /// Whether this source offers event type `name`.
    fn offers(&self, name: &str) -> bool {
        self.descriptors().iter().any(|d| d.name == name)
    }
    /// May an event of type `name` be sent now? Asked synchronously at the
    /// send boundary, under the live config's admission gate, so a reload
    /// that has returned is always seen (MIK-7907). The default admits.
    fn admits_now(&self, _name: &str) -> bool {
        true
    }
    /// May `principal` hold this subscription? Called at subscribe and at
    /// every fan-out. The default admits: visibility is the catalogue's.
    async fn authorize(
        &self,
        _principal: &str,
        _name: &str,
        _arguments: &serde_json::Value,
    ) -> Result<(), RpcError> {
        Ok(())
    }
    /// [`Self::authorize`] for a stored subscription, at delivery: a source
    /// that judges against a catalogue read can tell a grant the read did not
    /// cover (MIK-8194). The default asks [`Self::authorize`].
    async fn authorize_row(&self, sub: &records::Subscription) -> Result<(), RpcError> {
        self.authorize(&sub.principal, &sub.name, &sub.arguments)
            .await
    }
    /// Whether an occurrence matches a subscription's `arguments`.
    fn matches(
        &self,
        principal: &str,
        arguments: &serde_json::Value,
        event: &fanout::SourceEvent,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> bool;
    /// What the core refcounts upstream work on: by default the event name
    /// and canonical arguments, shared across principals.
    fn lifecycle_key(
        &self,
        _principal: &str,
        name: &str,
        arguments: &serde_json::Value,
        _now: chrono::DateTime<chrono::Utc>,
    ) -> String {
        String::from_utf8(rpc::canonical(&serde_json::json!([name, arguments]))).unwrap_or_default()
    }
    /// The lifecycle key a row holds while its type is offered: the one key
    /// subscribe, replay, stop reconciliation and fan-out all compute, so
    /// they cannot disagree. By default
    /// [`Self::lifecycle_key`] of its principal, name and arguments; `None`
    /// when the row holds no key, so nothing is started or delivered for it.
    fn key_of_row(
        &self,
        sub: &records::Subscription,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<String> {
        Some(self.lifecycle_key(&sub.principal, &sub.name, &sub.arguments, now))
    }
    /// The lifecycle key of a stored row this source owns even while it does
    /// not offer the row's type (a held REST watch, MIK-8122): the key comes
    /// from the row, never from a catalogue read. `None` for rows it does not
    /// own; their key comes from the offering source.
    fn row_key(&self, _sub: &records::Subscription) -> Option<String> {
        None
    }
    /// The sharing class a new REST watch of type `name` is admitted under;
    /// `None` for any other source (MIK-8122).
    fn watch_class(&self, _name: &str) -> Option<records::WatchClass> {
        None
    }
    /// Before the stored keys are replayed: record what each row this source
    /// owns needs so its key never changes afterwards (a REST watch written
    /// before its class was recorded takes the class it has now, MIK-8122).
    fn pin_rows(&self, _store: &store::Store) {}
    /// The first live subscription for `key` appeared. A refusal fails that
    /// subscribe with the refusal's code.
    async fn on_first_subscriber(
        &self,
        _key: &str,
        _principal: &str,
        _name: &str,
        _arguments: &serde_json::Value,
    ) -> Result<(), RpcError> {
        Ok(())
    }
    /// The last subscription for `key` went away (unsubscribe, expiry,
    /// revocation or withdrawal).
    async fn on_last_subscriber(&self, _key: &str) {}
    /// Whether a delivery of event type `name` is charged to a budget. A
    /// source reporting on budgets answers `false`, so exhausting a budget
    /// does not charge the event that reports it (event-sources design §3).
    fn charges(&self, _name: &str) -> bool {
        true
    }
    /// Backend `backend`'s registration or configuration changed: wake
    /// whatever upstream work was waiting on it (design r3 L2).
    fn backend_changed(&self, _backend: &str) {}
    /// The upstream listeners this source owns, for session-level tests.
    #[cfg(test)]
    fn upstream_listeners(&self) -> Option<Arc<upstream_listener::UpstreamListeners>> {
        None
    }
    /// Upstream listener tasks this source spawned, so a hub-level test can
    /// see upstream work start (reconcile table, design r3 section 6).
    #[cfg(test)]
    fn upstream_starts(&self) -> usize {
        0
    }
}

/// Distinct callback hosts the verification limiter tracks before it sheds
/// idle ones; past it, after shedding, a new host is refused.
const MAX_TRACKED_HOSTS: usize = 10_000;

impl std::fmt::Debug for EventsHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Opaque on purpose: the store and client hold subscriber secrets.
        f.debug_struct("EventsHub").finish_non_exhaustive()
    }
}

impl EventsHub {
    /// Test-only: the queue of emitted occurrences, taken so a test outside
    /// this module can read what was emitted (MIK-8202 E2-http).
    #[cfg(test)]
    pub(crate) fn take_intake(&self) -> tokio::sync::mpsc::Receiver<fanout::SourceEvent> {
        self.runtime.intake.lock().take().expect("intake")
    }

    /// Open the hub on `store_dir` (already `~`-expanded).
    ///
    /// # Errors
    /// The store directory cannot be created or read, or the client fails
    /// to build.
    pub(crate) fn open(config: &EventsConfig, store_dir: &Path) -> crate::Result<Arc<Self>> {
        let client = client::CallbackClient::new(allowed_networks(config))?;
        Self::open_with(config, store_dir, client)
    }

    /// As [`Self::open`], trusting `root` for callback TLS (tests only).
    #[cfg(test)]
    pub(crate) fn open_trusting(
        config: &EventsConfig,
        store_dir: &Path,
        root: rustls::pki_types::CertificateDer<'static>,
    ) -> crate::Result<Arc<Self>> {
        let client = client::CallbackClient::trusting(allowed_networks(config), root)?;
        Self::open_with(config, store_dir, client)
    }

    /// Test-only: the store holds a share of the temporary directory it
    /// lives in until its last handle drops, so a delivery or burial still
    /// writing when its test ends never recreates a removed directory.
    #[cfg(test)]
    pub(crate) fn keep_test_dir(&self, dir: Arc<tempfile::TempDir>) {
        self.store.keep_test_dir(dir);
    }

    /// Test-only: hold the ownership acquired before this hub's store opened.
    #[cfg(test)]
    pub(crate) fn attach_registered(&self, found: crate::test_dir_keep::Found) {
        self.store.attach_registered(found);
    }

    /// Test-only: check the store's ownership before starting the hub.
    #[cfg(test)]
    pub(crate) fn assert_test_dir_kept(&self, worker: &str) {
        self.store.assert_test_dir_kept(worker);
    }

    fn open_with(
        config: &EventsConfig,
        store_dir: &Path,
        client: client::CallbackClient,
    ) -> crate::Result<Arc<Self>> {
        // The startup sweep removes expired rows and opt-in tails: retention,
        // which skips its pass on a clock before 1970 rather than delete what
        // it cannot date; every lease check refuses on its own read of the
        // clock (MIK-8202).
        let store = store::Store::open(store_dir, crate::clock::utc_now(), tail_policy(config))
            .map_err(|e| {
                crate::Error::Config(format!("events store {}: {e}", store_dir.display()))
            })?;
        let tap = tap::Tap::new()
            .ok_or_else(|| crate::Error::Config("events tap: no randomness for its key".into()))?;
        Ok(Arc::new_cyclic(|me| Self {
            me: me.clone(),
            config: config.clone(),
            store: Arc::new(store),
            client,
            verify_limit: limiter::HostLimiter::new(
                config.verification_per_host_per_minute,
                limiter::WINDOW,
                MAX_TRACKED_HOSTS,
            ),
            sources: RwLock::new(Vec::new()),
            runtime: runtime::Runtime::new(config, store_dir),
            lifecycle: lifecycle::Started::default(),
            debounce: backend_source::Debounce::default(),
            leases: lease::LeaseStore::for_hub(),
            catalogue_gate: parking_lot::Mutex::new(()),
            webhook_registry: std::sync::OnceLock::new(),
            receipts: tokio::sync::Mutex::new(()),
            tap,
            streams: stream::Streams::default(),
            #[cfg(test)]
            after_commit: crate::test_pause::Slot::default(),
            #[cfg(test)]
            before_admit: crate::test_pause::Slot::default(),
            #[cfg(test)]
            before_receipts: crate::test_pause::Slot::default(),
            #[cfg(test)]
            before_send: crate::test_pause::Slot::default(),
            #[cfg(test)]
            after_claim: crate::test_pause::Slot::default(),
            #[cfg(test)]
            before_window: crate::test_pause::Slot::default(),
            #[cfg(test)]
            before_recheck: crate::test_pause::Slot::default(),
            #[cfg(test)]
            before_withdraw: crate::test_pause::Slot::default(),
        }))
    }

    /// Register `source`, replacing any earlier source of the same kind. Its
    /// descriptors join the catalogue; lifecycle hooks follow (I4).
    pub(crate) fn register_source(self: &Arc<Self>, source: Arc<dyn EventSource>) {
        // Only the gateway signs an ended notice.
        if source
            .descriptors()
            .iter()
            .any(|d| d.name == outbox::ENDED_NAME)
        {
            tracing::warn!(
                name = outbox::ENDED_NAME,
                "events: a source offering a reserved event name was refused"
            );
            return;
        }
        let mut sources = self.sources.write();
        let position = sources.iter().position(|s| s.kind() == source.kind());
        let replaced = position.map(|at| sources.remove(at));
        sources.push(source);
        drop(sources);
        // A source joining a running hub starts what the store already holds;
        // one it replaces first stops what it had started.
        if self.runtime.services.get().is_some()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let hub = Arc::clone(self);
            runtime.spawn(async move {
                match replaced {
                    Some(old) => hub.replace_source(old).await,
                    None => hub.replay_starts().await,
                }
            });
        }
    }

    /// Attach the gateway's audited listener mint. Without
    /// one, no per-user listener of a minting backend runs.
    pub(crate) fn set_listener_mint(&self, mint: Arc<dyn ListenerMint>) {
        let _ = self.runtime.listener_mint.set(mint);
    }

    /// Attach the webhook registry whose `event:` routes are a source.
    pub(crate) fn set_webhook_registry(
        self: &Arc<Self>,
        registry: Arc<parking_lot::RwLock<WebhookRegistry>>,
    ) {
        let _ = self.webhook_registry.set(Arc::clone(&registry));
        self.register_source(Arc::new(webhook_source::WebhookSource { registry }));
    }

    /// Take one verification slot for `host`.
    fn host_admitted(&self, host: &str) -> bool {
        self.verify_limit.admit(host, std::time::Instant::now())
    }

    /// Every descriptor any source offers now, sorted by name.
    fn catalogue(&self) -> Vec<EventDescriptor> {
        let mut all: Vec<EventDescriptor> = self
            .sources
            .read()
            .iter()
            .flat_map(|source| source.descriptors())
            // A source's offer can change after it registered.
            .filter(|d| d.name != outbox::ENDED_NAME)
            .collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    /// Whether some source offers an event type now (design §6.1): the hub's
    /// half of the Events extension offer. Advertised with an empty settings
    /// object, which SEP-3415 reads as `listChanged` false: nothing pushes a
    /// catalogue change, so a client re-reads `events/list` (MIK-7803).
    pub(crate) fn offers_events(&self) -> bool {
        !self.catalogue().is_empty()
    }
}

fn allowed_networks(config: &EventsConfig) -> Vec<(IpAddr, u8)> {
    config
        .callback_allow_private
        .iter()
        .filter_map(|c| crate::config::parse_cidr(c))
        .collect()
}

fn tail_policy(config: &EventsConfig) -> store::TailPolicy {
    store::TailPolicy {
        ttl: config.verified_tail_ttl,
        max: config.max_verified_tail,
        max_per_principal: config.max_verified_tail_per_principal,
    }
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;
/// The per-user stored row the stored-identity rows share.
#[cfg(test)]
pub(crate) mod stored_identity_fixture;

#[cfg(tp5)]
#[cfg(test)]
#[path = "handle_alias_tests.rs"]
mod handle_alias_tests;

#[cfg(tp5)]
#[cfg(test)]
#[path = "clock_entry_tests.rs"]
mod clock_entry_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "iso_revoke_tests.rs"]
mod iso_revoke_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "listener_scan_tests.rs"]
mod listener_scan_tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "sources_tests.rs"]
mod sources_tests;
#[cfg(tp5)]
#[cfg(test)]
mod stored_identity_trust_tests;
