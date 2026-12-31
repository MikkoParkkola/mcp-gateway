// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `MetaMcp` accessor helpers used by sibling modules.

use super::{
    Arc, CapabilityBackend, MetaMcp, ReloadContext, ToolRegistry, TransitionTracker,
    WebhookRegistry, session_key,
};
#[cfg(feature = "spec-preview")]
use super::{debug, session_fp};

// ============================================================================
// Accessor helpers (pub(super) — used by sub-modules)
// ============================================================================

impl MetaMcp {
    /// This boot's recent-write counter, fed by the dispatch hooks.
    pub(in crate::gateway) fn recent_writes(
        &self,
    ) -> &Arc<crate::gateway::recent_writes::RecentWrites> {
        &self.recent_writes
    }

    /// A write is leaving for `server`: count it for the restart warning, and
    /// strand that backend's cached reads when the returned guard drops.
    pub(in crate::gateway) fn sending_write(
        &self,
        server: &str,
    ) -> Option<crate::cache::WriteGuard<'_>> {
        self.recent_writes().note(std::time::Instant::now());
        self.cache.as_deref().map(|cache| cache.wrote(server))
    }

    /// Free every cached answer past its lifetime, the capabilities' own
    /// included: nobody asks for most keys again (the 60 s sweep).
    pub(in crate::gateway) fn drop_expired_answers(&self) {
        if let Some(cache) = &self.cache {
            cache.evict_expired();
        }
        if let Some(capabilities) = self.get_capabilities() {
            capabilities.answers().evict_expired();
        }
    }

    /// A write `server` settled after its call returned (its own task): strand
    /// that backend's cached reads now.
    pub(in crate::gateway) fn settled_write(&self, server: &str) {
        if let Some(cache) = &self.cache {
            cache.note_write(server);
        }
    }

    /// This boot's restart status board.
    #[cfg_attr(
        not(feature = "webui"),
        allow(
            dead_code,
            reason = "the web UI status reads it; the restart coordinator will in every build"
        )
    )]
    pub(in crate::gateway) fn restart_board(
        &self,
    ) -> &Arc<crate::gateway::restart_status::RestartBoard> {
        self.restart_slot.board()
    }

    /// This boot's restart slot, over the same board.
    #[allow(
        dead_code,
        reason = "the admin restart route, a later slice, is the slot's only caller"
    )]
    pub(in crate::gateway) fn restart_slot(&self) -> &crate::gateway::restart_slot::RestartSlot {
        &self.restart_slot
    }

    pub(in crate::gateway) fn get_webhook_registry(
        &self,
    ) -> Option<Arc<parking_lot::RwLock<WebhookRegistry>>> {
        self.webhook_registry.read().clone()
    }

    pub(in crate::gateway) fn get_reload_context(&self) -> Option<Arc<ReloadContext>> {
        self.reload_context.read().clone()
    }

    /// The live config, for a record's config revision: the one startup
    /// built, else the reload context's; `None` only before startup sets it.
    pub(crate) fn live_config(&self) -> Option<Arc<crate::config_reload::LiveConfig>> {
        let from_reload = self
            .reload_context
            .read()
            .as_ref()
            .map(|context| Arc::clone(&context.live_config));
        // One live config: a reload context built at startup shares it.
        debug_assert!(
            match (self.startup_live_config.get(), from_reload.as_ref()) {
                (Some(startup), Some(reload)) => Arc::ptr_eq(startup, reload),
                _ => true,
            },
            "the reload context publishes a different live config than startup's"
        );
        self.startup_live_config.get().cloned().or(from_reload)
    }

    /// The generation published now: the answer side's P beside the request's
    /// pinned one, and the only one for a check no request is behind (task
    /// settlement, a poll, a requestless notification). `None` only before
    /// startup sets the live config. Every production reader is a firewall
    /// check; tests also read it to pin a stdio line (`authz::test_line`).
    #[cfg(any(test, feature = "firewall"))]
    pub(crate) fn current_generation(&self) -> Option<Arc<crate::config_reload::Generation>> {
        self.live_config().map(|live| live.generation())
    }

    /// Startup's live config; a second call keeps the first.
    pub(crate) fn set_live_config(&self, live: Arc<crate::config_reload::LiveConfig>) {
        // A name a publication starts budgeting takes its starting figure
        // before any request can judge with the new budgets (ADR-023).
        // invariant: every name a published generation budgets is owned, and
        // a figure is stored only with ownership; the seed relies on it to
        // take a figure exactly once. Pinned by
        // `every_budgeted_name_is_owned_through_reloads`.
        #[cfg(feature = "cost-governance")]
        if let Some(enforcer) = &self.budget_enforcer {
            let enforcer = Arc::clone(enforcer);
            live.on_publish(Arc::new(move |incoming| {
                enforcer.seed_estimates(&enforcer.governance(Some(&incoming)).budgets);
            }));
        }
        let _ = self.startup_live_config.set(live);
    }

    /// Public accessor for the reload context — used by UI management endpoints.
    pub fn reload_context(&self) -> Option<Arc<ReloadContext>> {
        self.reload_context.read().clone()
    }

    /// The generation a gateway would publish for the configuration this
    /// Meta-MCP's firewall was built from.
    #[cfg(all(test, feature = "firewall"))]
    pub(crate) fn paired_generation_for_test(
        &self,
    ) -> std::sync::Arc<crate::config_reload::Generation> {
        if let Some(fw) = self.firewall.as_ref() {
            return fw.paired_generation_for_test();
        }
        crate::config_reload::LiveConfig::new(crate::config::Config::default()).generation()
    }

    /// The firewall the Meta-MCP records relay evidence into, for a fixture
    /// that pairs its live config with it.
    #[cfg(all(test, feature = "firewall"))]
    pub(crate) fn firewall_for_test(&self) -> Option<Arc<crate::security::firewall::Firewall>> {
        self.firewall.clone()
    }

    pub(in crate::gateway) fn get_transition_tracker(&self) -> Option<Arc<TransitionTracker>> {
        self.transition_tracker.read().clone()
    }

    pub(in crate::gateway) fn get_tool_registry(&self) -> Option<std::sync::Arc<ToolRegistry>> {
        self.tool_registry.clone()
    }

    pub(in crate::gateway) fn get_capabilities(&self) -> Option<Arc<CapabilityBackend>> {
        self.capabilities.read().clone()
    }

    /// The live capability slot, shared with the firewall's folder check.
    #[cfg(feature = "firewall")]
    pub(in crate::gateway) fn capability_slot(
        &self,
    ) -> Arc<parking_lot::RwLock<Option<Arc<CapabilityBackend>>>> {
        Arc::clone(&self.capabilities)
    }

    /// The session profile's check of `(server, tool)` for this request's
    /// caller. The profile judges a name by name alone, registered or not,
    /// so a name hidden from the caller meets exactly what an unregistered
    /// name does here: the profile's refusal when the profile leaves it out,
    /// else the dispatch's miss, which routes by the caller's view
    /// (`super::hiding`). Never skipped for a hidden name.
    pub(in crate::gateway) fn caller_profile_check(
        &self,
        session_id: Option<&str>,
        (server, tool): (&str, &str),
    ) -> crate::Result<()> {
        self.active_profile(session_id)
            .check(server, tool)
            .map_err(crate::Error::Protocol)
    }

    /// The capability provider as this request's caller sees it: `None` when
    /// it is hidden from the caller, as for a gateway with none
    /// (`super::hiding`). Per-caller paths read this; a judgment of hiding
    /// itself reads [`Self::get_capabilities`].
    pub(in crate::gateway) fn caller_capabilities(&self) -> Option<Arc<CapabilityBackend>> {
        self.get_capabilities()
            .filter(|cap| !super::hiding::hidden(&cap.name))
    }

    /// Return the full `Tool` objects for all dynamically promoted tools in a session.
    ///
    /// Promotion entries are stored as `"server:tool"` strings.  Each is resolved
    /// against the backend cache; entries whose backend has gone offline (cache empty)
    /// are silently omitted.
    ///
    /// Returns an empty `Vec` when the caller has no session — no id, or the
    /// empty id a modern sessionless connection presents (`session_key`) — and
    /// when the session has no promoted tools.
    ///
    /// The `session_key` filter lives here rather than at the three call sites
    /// (`mod.rs:1266`, `mod.rs:1330`, `spec_preview.rs:112`) so that a future
    /// list-shaping caller inherits it: promotions written under the shared
    /// empty key would otherwise be read back by every other modern connection
    /// (`MIK-7272.ORDER.2`).
    #[cfg(feature = "spec-preview")]
    pub(in crate::gateway) fn promoted_tools_for_session(
        &self,
        session_id: Option<&str>,
    ) -> Vec<(String, crate::protocol::Tool)> {
        let Some(sid) = session_key(session_id) else {
            return Vec::new();
        };
        let Some(entry) = self.session_promoted.get(sid) else {
            return Vec::new();
        };
        entry
            .iter()
            .filter_map(|key| {
                let (server, tool) = key.split_once(':')?;
                let backend = self.backends.get_for(
                    crate::gateway::meta_mcp::scoped_backends::Unscoped::Visibility,
                    server,
                )?;
                // INV-2 (MIK-6742): never surface an OAuth-isolated backend's cached
                // tool to another user on a multi-user gateway. Omit (fail closed).
                if self.meta_route_isolation_refused(&backend) {
                    return None;
                }
                Some((server.to_string(), backend.get_cached_tool(tool)?))
            })
            .collect()
    }

    /// Remove all promoted tools for a session (called on session disconnect).
    #[cfg(feature = "spec-preview")]
    pub fn clear_session_promoted(&self, session_id: &str) {
        self.session_promoted.remove(session_id);
        debug!(
            session_id = %session_fp(session_id),
            "Cleared spec-preview promoted tools for session"
        );
    }

    /// Resolve the active `RoutingProfile` for a session.
    ///
    /// A caller with no session gets the default and cannot be given anything
    /// else: see [`session_key`] for why an empty id is no session at all.
    /// This is the one site `surfaced`, `invoke` and `spec_preview` read the
    /// profile through, so closing it closes the read for all three.
    pub(in crate::gateway) fn active_profile(
        &self,
        session_id: Option<&str>,
    ) -> std::sync::Arc<crate::routing_profile::RoutingProfile> {
        session_key(session_id)
            .and_then(|sid| self.session_profiles.chosen(sid))
            .map_or_else(
                || self.profile_registry.default_shared(),
                |name| self.profile_registry.get_shared(&name),
            )
    }
}

#[cfg(feature = "webui")]
impl MetaMcp {
    /// Attach the decision set. Called once by the HTTP server; a second call
    /// is ignored.
    pub(crate) fn set_decisions(&self, decisions: Arc<crate::decisions::Shared>) {
        let _ = self.decisions.set(decisions);
    }

    /// Attach the shared discovery cache. Called once by the HTTP server; a
    /// second call is ignored.
    pub(crate) fn set_discovery_cache(
        &self,
        cache: Arc<crate::discovery::listing::DiscoveryCache>,
    ) {
        let _ = self.discovery_cache.set(cache);
    }

    /// The shared discovery cache, when the server attached one: read at
    /// request time, so a router built before it (or without it) answers
    /// "unavailable" rather than scanning on its own.
    pub(crate) fn discovery_cache(
        &self,
    ) -> Option<&Arc<crate::discovery::listing::DiscoveryCache>> {
        self.discovery_cache.get()
    }

    /// The decision set, when the server attached one.
    pub(crate) fn decisions(&self) -> Option<&Arc<crate::decisions::Shared>> {
        self.decisions.get()
    }

    /// Attach the health history the server records into. Called once by the
    /// HTTP server; a second call is ignored.
    pub(crate) fn set_health_history(&self, history: Arc<crate::health_history::HealthHistory>) {
        let _ = self.health_history.set(history);
    }

    /// The health history, when the server attached one: a handle on this
    /// gateway, not a process-wide one, so a test that builds a router without
    /// one gets the route's 503 whatever else ran in the process.
    pub(crate) fn health_history(&self) -> Option<&Arc<crate::health_history::HealthHistory>> {
        self.health_history.get()
    }

    /// Every live grant row, copied: what the decision set closes against.
    pub(crate) fn grant_rows(&self) -> Vec<crate::identity_grants::IdentityGrant> {
        self.identity_grants.read().values().cloned().collect()
    }
}

#[allow(dead_code)]
fn break_probe_creation_sites() {
    let _ = std::fs::write("break_probe", "x");
}

#[allow(dead_code)]
fn break_probe_presend_exits() {
    enum Probe {
        Refused,
    }
    fn note_pre_send(_: Probe) {}
    note_pre_send(Probe::Refused);
}

#[allow(dead_code)]
fn break_probe_allow_inventory() {
    #[allow(clippy::disallowed_methods, reason = "Lifecycle: break probe")]
    let _ = 1;
}

#[allow(dead_code)]
fn break_probe_allow_ops() {
    struct Registry;
    impl Registry {
        fn new() -> Self {
            Self
        }
    }
    let _ = Registry::new();
}

#[allow(dead_code)]
fn break_probe_live_config() {
    struct Probe;
    impl Probe {
        fn check_response(&self) {}
    }
    Probe.check_response();
}

#[allow(dead_code)]
fn break_probe_secret_writers() {
    struct Probe;
    impl Probe {
        fn mutate_locked(&self) {}
    }
    Probe.mutate_locked();
}
