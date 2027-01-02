// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What the capability backend lists, and the one place a change of it is
//! announced: a reload's env overlay, or a login that expired (MIK-7940).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use super::{CapabilityBackend, CapabilityDefinition, Tool};
use crate::backend::BackendRegistry;
use crate::capability::executor::SeenLogins;
use crate::demo::check::{Stage, Subject};

/// A stored token can change on disk without a notice: the watch looks again
/// at least this often.
const RECHECK: Duration = Duration::from_secs(300);

impl CapabilityBackend {
    /// Get the tools clients are shown (pre-built MCP tool representations).
    ///
    /// A capability whose required login is missing is left out until it is
    /// supplied: the catalogue is a library, and a tool that can only fail is
    /// noise in every listing.
    pub fn get_tools(&self) -> Vec<Tool> {
        let caps = self.capabilities.read();
        let mut oauth_seen = HashMap::new();
        caps.winners()
            .filter(|(entry, _tool)| self.executor.missing_key(entry, &mut oauth_seen).is_none())
            .map(|(_entry, tool)| tool.clone())
            .collect()
    }

    /// How many tools [`Self::get_tools`] has, and the bytes of that list as
    /// JSON. Each is written on its own, so a large one is not held twice.
    pub(crate) fn tools_size(&self) -> (usize, usize) {
        let caps = self.capabilities.read();
        let mut oauth_seen = HashMap::new();
        // The list's two brackets less the comma that the last tool has not.
        caps.winners()
            .filter(|(entry, _tool)| self.executor.missing_key(entry, &mut oauth_seen).is_none())
            .filter_map(|(_entry, tool)| serde_json::to_vec(tool).ok())
            .fold((0, 1), |(count, bytes), text| {
                (count + 1, bytes + text.len() + 1)
            })
    }

    /// Get tools visible in `current_state`.
    ///
    /// A capability is included when its `visible_in_states` list is **empty**
    /// (always visible — backward compat) or when it contains `current_state`.
    ///
    /// Also leaves out a capability whose required login is missing, as
    /// [`Self::get_tools`] does.
    pub fn get_tools_for_state(&self, current_state: &str) -> Vec<Tool> {
        let caps = self.capabilities.read();
        let mut oauth_seen = HashMap::new();
        caps.winners()
            .filter(|(entry, _tool)| {
                (entry.visible_in_states.is_empty()
                    || entry.visible_in_states.iter().any(|s| s == current_state))
                    && self.executor.missing_key(entry, &mut oauth_seen).is_none()
            })
            .map(|(_entry, tool)| tool.clone())
            .collect()
    }

    /// Whether clients are shown the capability `name`: it exists and its
    /// required login (if any) is in place. A name this backend does not hold
    /// is not its to hide, so it counts as listed.
    pub fn is_listed(&self, name: &str) -> bool {
        self.is_listed_in(name, &mut HashMap::new())
    }

    /// [`Self::is_listed`] for a pass over many names: `seen` memoises the
    /// lookups, so one listing or search reads each variable once, and a token
    /// once per provider, with and without a refresh endpoint, however many
    /// capabilities use it.
    pub(crate) fn is_listed_in(&self, name: &str, seen: &mut SeenLogins) -> bool {
        self.capabilities
            .read()
            .get(name)
            .is_none_or(|entry| self.executor.missing_key(entry, seen).is_none())
    }

    /// Get a specific capability by name — O(1) via the name index.
    pub fn get(&self, name: &str) -> Option<CapabilityDefinition> {
        self.capabilities.read().get(name).cloned()
    }

    /// The demo's check on calling `name`, asked before anything stored can be
    /// returned. Outside the demo, and for a name not served, it asks nothing.
    pub(crate) fn demo_admits(&self, name: &str) -> crate::Result<()> {
        let Some(demo) = &self.executor.demo else {
            return Ok(());
        };
        self.get(name).map_or(Ok(()), |tool| {
            demo.admits(Stage::BeforeCache, name, &Subject::Definition(&tool))
        })
    }

    /// List the served capability names in insertion order.
    pub fn list(&self) -> Vec<String> {
        self.capabilities
            .read()
            .winners()
            .map(|(c, _)| c.name.clone())
            .collect()
    }

    /// List the served capability definitions (cloned, insertion order).
    pub fn list_capabilities(&self) -> Vec<CapabilityDefinition> {
        #[cfg(all(test, feature = "webui"))]
        CATALOGUE_COPIES.with(|n| n.set(n.get() + 1));
        self.capabilities
            .read()
            .winners()
            .map(|(c, _)| c.clone())
            .collect()
    }

    /// Definitions shown in `current_state`, read and judged under one lock.
    /// Visibility in the state is checked before the login, the order search
    /// has always used, so a hidden definition costs no token lookup; and a
    /// reload cannot slip between a definition and its login verdict.
    pub(crate) fn listed_capabilities(
        &self,
        current_state: &str,
        seen: &mut SeenLogins,
    ) -> Vec<CapabilityDefinition> {
        self.capabilities
            .read()
            .winners()
            .filter(|(entry, _)| {
                let shown = entry.visible_in_states.is_empty()
                    || entry
                        .visible_in_states
                        .iter()
                        .any(|state| state == current_state);
                shown && self.executor.missing_key(entry, seen).is_none()
            })
            .map(|(entry, _)| entry.clone())
            .collect()
    }

    /// The names clients are shown now, sorted. A change between two calls is
    /// a change of what `tools/list` answers.
    pub fn listed_names(&self) -> Vec<String> {
        let mut seen = HashMap::new();
        let mut names: Vec<String> = self
            .capabilities
            .read()
            .winners()
            .filter(|(entry, _)| self.executor.missing_key(entry, &mut seen).is_none())
            .map(|(entry, _)| entry.name.clone())
            .collect();
        names.sort();
        names
    }

    /// Run `change` (for example publishing a new env overlay) and announce
    /// `tools/list_changed` when what is listed now differs from what was last
    /// announced. One lock covers the comparison, `change` and the record, so a
    /// transition seen by two observers is announced once.
    pub(crate) fn announce_listing_change(
        &self,
        registry: &BackendRegistry,
        change: impl FnOnce(),
    ) -> bool {
        let mut last = self.listing.lock();
        let before = last.take().unwrap_or_else(|| self.listed_names());
        change();
        let now = self.listed_names();
        let changed = now != before;
        *last = Some(now);
        if changed {
            #[allow(
                clippy::disallowed_methods,
                reason = "Lifecycle: the capability catalogue announcing its own listing"
            )]
            registry.nudge_catalogue(&self.name);
        }
        changed
    }

    /// The catalogue changed (a load, reload or removal): what is listed now is
    /// what clients are told next, so it is the baseline, and the watch plans
    /// again for the new entries' expiries. The change itself is announced by
    /// its path: the watcher after a reload (a quarantine unload is followed by
    /// one), the scan's own publish for the startup scan.
    pub(super) fn catalogue_changed(&self) {
        *self.listing.lock() = Some(self.listed_names());
        self.listing_wake.notify_one();
    }

    /// Announce the startup scan's catalogue, once the scan is complete: by
    /// the scan's own publish, or by the
    /// attach that delivers a parked scan's part.
    pub(crate) fn announce_scanned(&self, registry: &BackendRegistry) {
        #[allow(
            clippy::disallowed_methods,
            reason = "Lifecycle: the capability catalogue announcing its own listing"
        )]
        registry.nudge_catalogue_scanned(&self.name);
    }

    /// When the earliest listed `oauth:` login stops counting, if any.
    fn next_listing_expiry(&self) -> Option<u64> {
        self.capabilities
            .read()
            .winners()
            .filter_map(|(entry, _)| self.executor.listing_expires_at(&entry.auth))
            .min()
    }

    /// Watch for logins that expire with no reload, which change the listing
    /// as surely as a key edit does (MIK-7940 #1), until `shutdown` fires.
    pub(crate) fn spawn_listing_watch(
        self: &Arc<Self>,
        registry: Arc<BackendRegistry>,
        mut shutdown: tokio::sync::broadcast::Receiver<()>,
    ) {
        #[cfg(test)]
        LISTING_WATCHES.with(|started| started.set(started.get() + 1));
        let backend = Arc::clone(self);
        // The baseline an expiry is compared with: what is listed now.
        backend
            .listing
            .lock()
            .get_or_insert_with(|| backend.listed_names());
        tokio::spawn(async move {
            loop {
                // One second past the flip, so it has happened. A clock before
                // 1970 cannot place the flip: recheck on the usual interval.
                let wait = backend.next_listing_expiry().map_or(RECHECK, |at| {
                    crate::clock::unix_secs().map_or(RECHECK, |now| {
                        Duration::from_secs(at.saturating_sub(now) + 1).min(RECHECK)
                    })
                });
                tokio::select! {
                    _ = shutdown.recv() => return,
                    // A new entry may expire sooner: plan again.
                    () = backend.listing_wake.notified() => continue,
                    () = tokio::time::sleep(wait) => {}
                }
                if backend.announce_listing_change(&registry, || {}) {
                    tracing::info!(
                        backend = %backend.name,
                        "capability listing changed with no reload (a login expired)"
                    );
                }
            }
        });
    }
}

#[cfg(test)]
thread_local! {
    /// Listing watches started on this thread (MIK-8278 T3 wiring row).
    static LISTING_WATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Capability file watchers started on this thread.
    pub(crate) static FILE_WATCHERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Listing watches started on this thread so far.
#[cfg(test)]
pub(crate) fn listing_watches_started() -> usize {
    LISTING_WATCHES.with(std::cell::Cell::get)
}

#[cfg(all(test, feature = "webui"))]
thread_local! {
    /// Times this thread copied the whole catalogue's definitions.
    static CATALOGUE_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Times this thread copied the whole catalogue's definitions so far.
#[cfg(all(test, feature = "webui"))]
pub(crate) fn catalogue_copies() -> usize {
    CATALOGUE_COPIES.with(std::cell::Cell::get)
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "backend_listing_tests.rs"]
mod tests;
