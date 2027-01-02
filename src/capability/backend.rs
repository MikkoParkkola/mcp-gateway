// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Capability backend - integrates capabilities with the gateway
//!
//! This module provides a bridge between the capability system and the
//! gateway's backend infrastructure, allowing capabilities to appear
//! as tools via the Meta-MCP interface.
//!
//! # Hot Reload
//!
//! The backend supports hot-reloading of capabilities. When capability
//! files change, call `reload()` to refresh the registry without
//! restarting the gateway.
//!
//! # O(1) Lookup
//!
//! Capability lookup by name is O(1) via a `HashMap<String, usize>` index
//! that maps tool names to positions in the ordered `Vec`.  The tool MCP
//! representation is pre-built once and cached so `get_tools()` is a cheap
//! `Vec::clone()` rather than N calls to `to_mcp_tool()`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::RwLock;
use serde_json::Value;
use tracing::{debug, info, warn};

use super::hash::compute_capability_hash;
use super::schema_validator::validate_arguments;
use super::{
    CapabilityDefinition, CapabilityExecutionContext, CapabilityExecutor, CapabilityLoader,
    validate_capability_account_binding, validate_cli_templates, validate_oauth_isolation,
    validate_personal_capability_identity,
};
use crate::Result;
use crate::config_reload::revision::{CapabilityPart, PartDigest, part_digest};
use crate::protocol::{Content, Tool, ToolsCallResult};

mod definition_access;
mod findings_part;
mod handoff;
mod indexed;
mod initial_scan;
mod lock_part;
#[cfg(feature = "webui")]
mod owner_part;
mod path_selector;
mod revision_part;
#[cfg(feature = "webui")]
mod sweep_part;

use indexed::{IndexedCapabilities, OperationUnread, ServedSource, definition_changed, part_from};
use path_selector::path_selector_type_error;
#[cfg(test)]
use revision_part::{DeliveryObserver, take_delivery_observer};

// ============================================================================
// CapabilityBackend
// ============================================================================

/// The outcome of loading one capability directory.
///
/// `rejected` holds one rendered refusal per capability the account admission
/// gate turned away, so a caller that must not serve a partially admitted
/// catalogue can fail instead of only logging.
#[derive(Debug, Default, Clone)]
pub struct DirectoryLoad {
    /// Capabilities that entered the tool surface.
    pub admitted: usize,
    /// `"<capability>: <error>"` for each refused capability, in load order.
    pub rejected: Vec<String>,
    /// Files in this directory that could not be read or parsed, in walk order.
    ///
    /// The directory itself being unreadable is not here: that is the `Err`
    /// the load returned. The catalogue still serves the files it read. The
    /// caller records both with [`CapabilityBackend::note_unreadable`], which
    /// is what makes the served part partial.
    pub unreadable: Vec<String>,
}

/// What the staged startup load did with its roots.
pub(crate) enum StartupLoad {
    /// Installed. Each root's report in order, or the reason it could not be
    /// read; the others installed anyway.
    Installed(Vec<(String, std::result::Result<DirectoryLoad, String>)>),
    /// The lock changed while the roots were read: nothing was installed, and
    /// neither the lock state nor the findings were written.
    Discarded,
}

/// Backend that exposes capabilities as MCP tools
///
/// This backend is thread-safe and supports hot-reloading via the
/// `reload()` method.
pub struct CapabilityBackend {
    /// Backend name (for gateway integration)
    pub name: String,
    /// Executor for running capabilities
    executor: Arc<CapabilityExecutor>,
    /// Indexed capability store — O(1) name lookup + pre-built tool cache.
    capabilities: RwLock<IndexedCapabilities>,
    /// Directories to load capabilities from
    directories: RwLock<Vec<String>>,
    /// Rug-pull records by capability file, from a detection event.
    ///
    /// Populated by the file watcher when an on-disk YAML's `sha256:` pin no
    /// longer matches its content. A quarantined capability is removed from
    /// the active tool set. This map does not keep it out: `reload()` never
    /// reads it, and the loader's own pin check is what skips the file until
    /// its pin matches again (e.g. after `mcp-gateway cap pin`).
    /// Each record sits under the mark it was stored with, so a clear can
    /// tell the mark it judged from a newer one of the same bytes.
    rug_pull_state: RwLock<HashMap<String, (u64, RugPullRecord)>>,
    /// The name each file was last loaded under, its pin having matched.
    loaded_from: RwLock<HashMap<String, String>>,
    /// Declares whether the owning gateway serves more than one principal
    /// (ADR-008 INV-2 parity, MIK-6751). Mirrors `MetaMcp::multi_user`;
    /// `MetaMcp::set_multi_user`/`set_capabilities` keep the two in sync since
    /// they may be set in either order at startup. Read by
    /// [`validate_oauth_isolation`] inside `call_tool_with_context`.
    multi_user: std::sync::atomic::AtomicBool,
    initial_scan: Arc<std::sync::atomic::AtomicU8>,
    /// Derived revision key for capability-file digests. Absent on a backend
    /// that is not the HTTP or stdio startup catalogue: the load still runs,
    /// and the source map then has a path and no digest.
    revision_key: Option<[u8; 32]>,
    /// The config file the gateway started with; the lock sits beside it.
    config_path: Option<std::path::PathBuf>,
    /// The lock in force (last good) and what the disk holds now.
    lock: RwLock<super::lock_state::LockState>,
    /// One lock refresh at a time: a read taken earlier never lands over one
    /// taken later.
    lock_refresh: tokio::sync::Mutex<()>,
    /// Each file's verdict and admission from the last load of its root, while
    /// a lock is in force. Replaced root by root; read by the To-do surface
    /// and the startup summary.
    findings: parking_lot::Mutex<Vec<super::verify::Finding>>,
    /// The catalogue operation now recording unreadable paths. Not what a
    /// snapshot reads: that reads the set stored on the catalogue.
    recording: parking_lot::Mutex<OperationUnread>,
    /// Park, attach and publish share this mutex. Nothing is called while
    /// that mutex is held.
    handoff: handoff::Handoff,
    /// The one lock a catalogue operation holds for its whole load, swap and
    /// publish. Released when the operation returns, after the delivery is
    /// recorded, so a second operation cannot publish an older catalogue
    /// over a newer one.
    operation: tokio::sync::Mutex<()>,
    /// The next load sequence. Zero until the first operation takes one, so
    /// that operation publishes seq 1. Taken under the catalogue write lock
    /// together with the snapshot, after the catalogue it names is installed.
    revision_seq: std::sync::atomic::AtomicU64,
    /// Installed by a row that must try the catalogue lock from inside a
    /// delivery.
    #[cfg(test)]
    delivery_observer: parking_lot::Mutex<Option<DeliveryObserver>>,
    /// Moves at every catalogue write, under the write lock (MIK-8037).
    catalogue_generation: std::sync::atomic::AtomicU64,
    /// This backend's key for its declarations in the process-wide pacing
    /// map. Unique per instance, unlike `name`: two backends sharing a name
    /// never withdraw each other's declarations.
    pacing_owner: u64,
    /// What was listed when a listing change was last announced.
    listing: parking_lot::Mutex<Option<Vec<String>>>,
    /// Wakes the listing watch when the catalogue changes.
    listing_wake: tokio::sync::Notify,
    /// Startup scan attempts that failed (a panic or a join failure) since the
    /// scan began: readiness changes its reason at five.
    scan_failures: std::sync::atomic::AtomicU32,
    /// The retry span a reload gives a root that fails to open is used: set
    /// when a span starts, cleared when an install commits with every root
    /// read whole. A reload that finds it set reads each root once.
    retry_span_used: std::sync::atomic::AtomicBool,
    /// Test-only: the HTTP startup scan panics after its first directory,
    /// once, so a row can prove the owner retries it.
    #[cfg(test)]
    pub(crate) scan_panics_after_first_dir: std::sync::atomic::AtomicBool,
    /// Test-only: how many pin-mismatch records existed at the moment the
    /// initial scan was marked complete, so a row can prove the startup
    /// check ran before readiness without racing it.
    #[cfg(test)]
    pub(crate) records_at_scan_complete: std::sync::OnceLock<usize>,
    /// How many times the scan was marked complete. The flag cannot tell one
    /// completion from two. Shared with the handoff, which completes a scan
    /// the startup function does not.
    #[cfg(test)]
    scan_completions: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for CapabilityBackend {
    /// Withdraw this backend's pacing declarations: the hosts it paced keep
    /// their buckets, at the strictest interval a surviving backend declares.
    fn drop(&mut self) {
        crate::capability::pacing::seed(self.pacing_owner, &HashMap::new());
    }
}

/// The next record mark: a process-wide count that rises with every store.
fn next_mark() -> u64 {
    static MARKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    MARKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// Record of a detected rug-pull event for a single capability.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RugPullRecord {
    /// Capability name that was quarantined.
    pub capability: String,
    /// File that failed hash verification.
    pub file: String,
    /// Pinned hash that was expected.
    pub expected: String,
    /// Hash actually observed on disk at detection time.
    pub actual: String,
    /// The name this file was last loaded under while its pin matched, when
    /// it ever was: `capability` comes from the changed bytes and is not.
    pub loaded_as: Option<String>,
    /// Why the file was refused. Not part of the serialised record.
    #[serde(skip)]
    pub(crate) reason: RugPullReason,
    /// The root exactly as configured, and the path below it: the lock's keys.
    /// Empty for a record made without a lock. Read only by the web UI's
    /// reconcile, so a build without it never reads them.
    #[serde(skip)]
    #[cfg_attr(not(feature = "webui"), expect(dead_code))]
    pub(crate) root: String,
    #[serde(skip)]
    #[cfg_attr(not(feature = "webui"), expect(dead_code))]
    pub(crate) relative: String,
    /// The digest of the lock this record was last judged by: the one a load
    /// or scan marked it under, or the one the web UI's reconcile rebuilt the
    /// listed copy under.
    #[serde(skip)]
    #[cfg_attr(not(feature = "webui"), expect(dead_code))]
    pub(crate) lock_digest: String,
    /// The key of the lock entry that judged a rebuilt record, when it is not
    /// `root` and `relative` (an entry under another root reaching the same
    /// file): what an accept writes at. The file is still read at its own.
    #[serde(skip)]
    #[cfg_attr(not(feature = "webui"), expect(dead_code))]
    pub(crate) accept_at: Option<(String, String)>,
}

/// Why a rug-pull record exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum RugPullReason {
    /// The in-file pin no longer matches the bytes (no lock in force).
    #[default]
    PinMismatch,
    /// A listed file's bytes differ from its approved digest.
    Mismatch,
    /// An unlisted file carries a name some lock entry reserves.
    Shadowing,
}

impl CapabilityBackend {
    /// Create a new capability backend
    pub fn new(name: &str, executor: Arc<CapabilityExecutor>) -> Self {
        // Each backend's pacing owner: process-unique, unlike its name.
        static NEXT_PACING_OWNER: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        // One set, shared, until an operation replaces it. A note before any
        // operation has started is on the catalogue a snapshot would read.
        let unread = OperationUnread::default();
        let catalogue = IndexedCapabilities {
            unread: unread.clone(),
            ..IndexedCapabilities::default()
        };
        // Shared with the handoff: it marks a scan complete, and the bit the
        // rest of the backend reads has to be this one.
        let initial_scan = Arc::new(std::sync::atomic::AtomicU8::new(1));
        let handoff = handoff::Handoff::new(Arc::clone(&initial_scan));
        #[cfg(test)]
        let scan_completions = handoff.share_completions();
        Self {
            name: name.to_string(),
            executor,
            capabilities: RwLock::new(catalogue),
            directories: RwLock::new(Vec::new()),
            rug_pull_state: RwLock::new(HashMap::new()),
            loaded_from: RwLock::new(HashMap::new()),
            multi_user: std::sync::atomic::AtomicBool::new(false),
            initial_scan,
            revision_key: None,
            config_path: None,
            lock: RwLock::new(super::lock_state::LockState::default()),
            lock_refresh: tokio::sync::Mutex::new(()),
            findings: parking_lot::Mutex::new(Vec::new()),
            recording: parking_lot::Mutex::new(unread),
            handoff,
            operation: tokio::sync::Mutex::new(()),
            revision_seq: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            delivery_observer: parking_lot::Mutex::new(take_delivery_observer()),
            catalogue_generation: std::sync::atomic::AtomicU64::new(0),
            pacing_owner: NEXT_PACING_OWNER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            listing: parking_lot::Mutex::new(None),
            listing_wake: tokio::sync::Notify::new(),
            scan_failures: std::sync::atomic::AtomicU32::new(0),
            retry_span_used: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            scan_panics_after_first_dir: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            records_at_scan_complete: std::sync::OnceLock::new(),
            #[cfg(test)]
            scan_completions,
        }
    }

    /// Declare whether the owning gateway serves more than one principal
    /// (ADR-008 INV-2 parity, MIK-6751). Called by
    /// `MetaMcp::set_multi_user`/`set_capabilities` to keep this backend's
    /// view in sync with `MetaMcp::multi_user` regardless of setter order.
    pub fn set_multi_user(&self, multi_user: bool) {
        self.multi_user
            .store(multi_user, std::sync::atomic::Ordering::Relaxed);
        self.executor.set_multi_user(multi_user);
    }

    /// The cached answers of this backend's capabilities.
    pub(crate) fn answers(&self) -> &crate::cache::ResponseCache {
        &self.executor.cache
    }

    /// Whether the capability backend is currently considered healthy by its
    /// outbound-transport health tracker (owned by the executor).
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.executor.is_healthy()
    }

    /// Remove a capability from the live tool set.
    ///
    /// Used by the file watcher when a rug-pull is detected so that the
    /// tampered capability is no longer callable until the operator
    /// explicitly re-pins it.
    ///
    /// A removal is a live-policy mutation, so it bumps the shared policy
    /// epoch while the write lock is still held — exactly as `reload()` does.
    /// Without that, outer and inner cache entries for the quarantined
    /// capability stay servable under the unchanged epoch; the watcher happens
    /// to call `reload()` immediately afterwards, but this method is `pub` and
    /// no caller is obliged to.
    pub fn unload_capability(&self, name: &str) -> bool {
        let mut caps = self.capabilities.write();
        let removed = self.remove_locked(&mut caps, name);
        drop(caps);
        self.after_unload(name);
        removed
    }

    /// The part of [`Self::unload_capability`] done under the catalogue's
    /// write lock: remove `name` and publish the removal under a new epoch.
    fn remove_locked(
        &self,
        caps: &mut parking_lot::RwLockWriteGuard<'_, IndexedCapabilities>,
        name: &str,
    ) -> bool {
        let Some(&pos) = caps.index.get(name) else {
            return false;
        };
        caps.entries.remove(pos);
        caps.tools.remove(pos);
        caps.sources.remove(pos);
        caps.index.remove(name);
        caps.unloaded.insert(name.to_owned());
        // Shift remaining indices down.
        for idx in caps.index.values_mut() {
            if *idx > pos {
                *idx -= 1;
            }
        }
        // Published, and the lock still held: no reader can observe the
        // removal under the old epoch.
        self.executor.bump_policy_epoch();
        self.executor.bump_mcp_generation(name);
        self.bump_catalogue_generation(caps);
        true
    }

    /// The part of [`Self::unload_capability`] done after the lock is
    /// released.
    fn after_unload(&self, name: &str) {
        self.catalogue_changed();
        // After the epoch bump: a call that started before it is stopped here,
        // and one that starts after it is refused at `acquire`.
        self.executor.stop_unloaded_mcp(&|loaded| loaded != name);
    }

    /// Mark a capability as quarantined by a rug-pull event.
    ///
    /// Records the expected vs. actual hashes so operators have an audit
    /// trail when they come to review the incident.
    pub fn mark_rug_pull(&self, record: RugPullRecord) {
        self.rug_pull_state
            .write()
            .insert(record.file.clone(), (next_mark(), record));
    }

    /// Check whether a capability is currently quarantined.
    pub fn is_rug_pulled(&self, name: &str) -> bool {
        let state = self.rug_pull_state.read();
        state
            .values()
            .any(|(_, r)| r.loaded_as.as_deref().unwrap_or(&r.capability) == name)
    }

    /// Snapshot all active rug-pull records (e.g. for status / observability).
    pub fn rug_pull_records(&self) -> Vec<RugPullRecord> {
        self.rug_pull_state
            .read()
            .values()
            .map(|(_, record)| record.clone())
            .collect()
    }

    /// Every record with the mark it was stored under.
    #[cfg(feature = "webui")]
    pub(crate) fn rug_pull_marks(&self) -> Vec<(u64, RugPullRecord)> {
        self.rug_pull_state.read().values().cloned().collect()
    }

    /// Execute a capability (call a tool).
    ///
    /// Arguments are validated against the capability's input schema before
    /// any HTTP request is made.  Unknown parameters, wrong types, missing
    /// required parameters, and invalid enum values are all rejected with an
    /// LLM-friendly error message returned as a tool error content block.
    ///
    /// # Errors
    ///
    /// Returns an error if the capability is not found or execution fails.
    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<ToolsCallResult> {
        self.call_tool_with_context(name, arguments, CapabilityExecutionContext::default())
            .await
    }

    /// Execute a capability with request-scoped identity context.
    ///
    /// # Errors
    ///
    /// Returns an error if the capability is not found, identity validation
    /// fails, or execution fails.
    pub async fn call_tool_with_context(
        &self,
        name: &str,
        arguments: Value,
        mut context: CapabilityExecutionContext,
    ) -> Result<ToolsCallResult> {
        debug!(capability = %name, "Executing capability");

        // O(1) lookup; clone releases the read lock before the async executor call.
        let (capability, generation) = self
            .get_with_generation(name)
            .ok_or_else(|| crate::Error::Config(format!("Capability not found: {name}")))?;
        context.mcp_generation = Some(generation);
        // The read-only refusal is the call's answer: its record says so.
        super::read_only_call::refuse_unless_read_only(&capability)
            .inspect_err(|_| crate::gateway::delivery_facts::refused_while_vouched())?;
        // U12: a web UI call is judged by the definition about to run, so a
        // reload after the dispatch gate cannot turn it into a write.
        #[cfg(feature = "webui")]
        crate::gateway::ui_call::gate_capability(capability.metadata.read_only)?;
        validate_personal_capability_identity(&capability, &context)?;

        let multi_user = self.multi_user.load(std::sync::atomic::Ordering::Relaxed);
        // A capability bound to an account descriptor is the one shape whose
        // per-user OAuth isolation cannot be decided before the account is
        // resolved: whether a per-caller credential exists at all is the
        // registry's answer, not the YAML's. Every OTHER shape keeps the guard
        // exactly where it has always been — first, ahead of argument
        // validation — so no unbound call's error changes or moves.
        let descriptor_bound = capability.auth.account.is_some();
        if !(multi_user && descriptor_bound) {
            validate_oauth_isolation(&capability, &context, multi_user)?;
        }

        // Selector values choose an outbound URL path, so preserve their
        // declared string type instead of allowing generic schema coercion
        // (for example, JSON `1` becoming the string `"1"`).
        if let Some(error_result) = path_selector_type_error(&capability, &arguments) {
            return Ok(error_result);
        }

        // Validate arguments against the YAML schema before making any HTTP call.
        let input_schema = &capability.schema.input;
        let validation = validate_arguments(&arguments, input_schema);
        if !validation.is_valid() {
            let error_text = validation.format_error(input_schema);
            tracing::warn!(
                capability = %name,
                violations = validation.violations.len(),
                "Schema validation failed for capability call"
            );
            return Ok(ToolsCallResult {
                content: vec![Content::Text {
                    text: error_text,
                    annotations: None,
                }],
                structured_content: None,
                is_error: true,
            });
        }

        // THE ACCOUNT IS RESOLVED ONLY ONCE THE CALL IS WELL FORMED (a lease for a
        // rejected call would spend a real credential), through the executor's
        // own `prepare_account_context`, on EVERY descriptor-bound call so this
        // site still holds the managed lease when a 401 comes back (A11-e′). The
        // isolation guard stays multi-user only; the context it consented to is
        // the one the inner cache key and the egress are keyed on.
        let context = if descriptor_bound {
            let context = self
                .executor
                .prepare_account_context(&capability, context)
                .await?;
            if multi_user {
                validate_oauth_isolation(&capability, &context, multi_user)?;
            }
            context
        } else {
            context
        };

        // Coerced arguments; the executor records transport health (MIK-5080).
        let held = context.account_credential.clone();
        let result = match self
            .executor
            .execute_with_context(&capability, validation.coerced, context)
            .await
        {
            // A11-c: a 401 on a managed credential forces at most one refresh.
            Err(e) if crate::security::http_diagnostics::is_upstream_unauthorized(&e) => {
                return Err(match held {
                    Some(held) => held.after_upstream_401(e).await,
                    None => e,
                });
            }
            result => result?,
        };

        Ok(build_success_tool_result(&capability, result))
    }

    /// Register one capability through the account-binding admission gate.
    ///
    /// A capability whose `auth.account` does not name a configured descriptor,
    /// or whose `auth.key` is not `oauth:<descriptor.provider>`, never enters
    /// the tool surface. Descriptorless capabilities are unaffected.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Config`] naming the unresolved reference, or the key the
    /// descriptor's provider requires.
    ///
    /// Replacing a definition of the same name ends its `mcp` children's
    /// process trees at once, from any thread and without a Tokio runtime,
    /// even when the runtime that started them is idle or gone and a call
    /// still holds the child; that call fails, uncertain if it was already
    /// sent (MIK-7923).
    pub fn register_capability(&self, capability: CapabilityDefinition) -> Result<()> {
        self.register_capabilities(vec![capability])
    }

    /// [`Self::register_capability`] for a whole list, as one change: when one
    /// is refused, none is registered. Of two with one name the last wins, and
    /// it replaces the first as a later registration would.
    pub(crate) fn register_capabilities(
        &self,
        capabilities: Vec<CapabilityDefinition>,
    ) -> Result<()> {
        for capability in &capabilities {
            validate_capability_account_binding(capability, self.executor.account_strategies())?;
            validate_cli_templates(capability)?;
            // The loader's rules for rate_limit and attribution hold for a
            // definition registered directly too, before the catalogue changes.
            super::definition::maps_rules::check_parsed(
                std::path::Path::new(&capability.name),
                capability,
            )?;
        }
        let mut caps = self.capabilities.write();
        // A GraphQL or JSON-RPC provider on a host this catalogue, with these
        // definitions, or the process paces is refused, as the loader refuses it.
        let intervals = {
            let names: HashSet<&str> = capabilities.iter().map(|c| c.name.as_str()).collect();
            let kept = caps.entries.iter();
            let kept = kept.filter(|c| !names.contains(c.name.as_str()));
            crate::capability::pacing::declared_intervals(kept.chain(&capabilities))
        };
        for capability in &capabilities {
            if let Some(reason) =
                crate::capability::pacing::unpaced_protocol_refusal(capability, &intervals)
            {
                let name = &capability.name;
                return Err(crate::Error::Config(format!("{name}: {reason}")));
            }
        }
        // Only a definition that paces a host can put others on a paced one.
        let paces = !crate::capability::pacing::declared_intervals(&capabilities).is_empty();
        let mut replaced = Vec::new();
        for capability in capabilities {
            let name = capability.name.clone();
            let known = caps.contains(&name);
            caps.upsert(capability);
            caps.unloaded.remove(&name);
            if known {
                replaced.push(name);
            }
        }
        // The host policy is the whole catalogue's.
        crate::capability::pacing::seed_from(self.pacing_owner, &caps.entries);
        self.bump_catalogue_generation(&caps);
        for name in replaced {
            // A replacement is a live-policy change (MIK-7814): children
            // started under the old definition stop, and its cached answers
            // are stranded. The cache key also carries the definition's
            // fingerprint, which covers a first registration on a shared
            // executor; this bump is defence in depth. Under the lock, as in
            // unload.
            self.executor.bump_policy_epoch();
            self.executor.bump_mcp_generation(&name);
            self.executor.stop_mcp(&name);
        }
        drop(caps);
        // A paced REST definition can put a GraphQL or JSON-RPC provider
        // registered earlier on a paced host, as a directory load can. Swept
        // before subscribers hear of the change, so none sees a doomed tool.
        if paces {
            self.unload_unpaced_protocols();
        }
        self.catalogue_changed();
        Ok(())
    }

    /// Check if a capability exists — O(1) via the name index.
    pub fn has_capability(&self, name: &str) -> bool {
        self.capabilities.read().contains(name)
    }

    /// Get capability count: one per name, the definitions a call can reach.
    pub fn len(&self) -> usize {
        self.capabilities.read().index.len()
    }

    /// Check if backend has no capabilities.
    pub fn is_empty(&self) -> bool {
        self.capabilities.read().index.is_empty()
    }

    /// Get backend status.
    pub fn status(&self) -> CapabilityBackendStatus {
        let caps = self.capabilities.read();
        let health = self.executor.health_metrics();
        let capabilities: Vec<String> = caps.winners().map(|(c, _)| c.name.clone()).collect();
        CapabilityBackendStatus {
            name: self.name.clone(),
            capabilities_count: capabilities.len(),
            capabilities,
            healthy: health.healthy,
            consecutive_failures: health.consecutive_failures,
            latency_p95_ms: health.latency_p95_ms,
            loaded: self.initial_scan_complete(),
        }
    }

    /// Get watched directories.
    pub fn watched_directories(&self) -> Vec<String> {
        self.directories.read().clone()
    }
}

fn build_success_tool_result(capability: &CapabilityDefinition, result: Value) -> ToolsCallResult {
    let result = super::apply_attribution(capability, result);
    let text = serde_json::to_string_pretty(&result).unwrap_or_else(|_| result.to_string());
    ToolsCallResult {
        content: vec![Content::Text {
            text,
            annotations: None,
        }],
        structured_content: (!capability.schema.output.is_null())
            .then(|| super::published_output(&capability.schema.output, result)),
        is_error: false,
    }
}

#[path = "backend_listing.rs"]
mod listing;
#[cfg(all(test, feature = "webui"))]
pub(crate) use listing::catalogue_copies;
#[cfg(test)]
pub(crate) use listing::{FILE_WATCHERS, listing_watches_started};
#[path = "backend_loading.rs"]
mod loading;
#[path = "backend_reload_roots.rs"]
mod reload_roots;
#[path = "backend_rug_pull.rs"]
mod rug_pull;

#[path = "backend_status.rs"]
mod status;
pub use status::CapabilityBackendStatus;

#[cfg(tp1)]
#[cfg(test)]
#[path = "backend_tests.rs"]
mod tests;

#[cfg(tp1)]
#[cfg(test)]
#[path = "backend_pin_tests.rs"]
mod pin_tests;

#[cfg(tp1)]
#[cfg(test)]
#[path = "backend_output_root_tests.rs"]
mod output_root_tests;

#[cfg(tp1)]
#[cfg(test)]
#[path = "backend_snapshot_tests.rs"]
mod snapshot_tests;
