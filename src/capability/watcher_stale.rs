// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The stale-check tick and the heal start, split out of the watcher's
//! reload loop; the loop state and tuning live in the parent module.

use std::time::Duration;

use tracing::{debug, trace};

use super::{CapabilityBackend, CapabilityWatcher, LoopState};

impl CapabilityWatcher {
    /// The first check of the armed baseline's lock against the lock the
    /// backend holds (stub: does nothing).
    #[cfg(test)]
    pub(super) fn check_built_under(
        _state: &mut LoopState,
        _backend: &CapabilityBackend,
        _debounce: Duration,
    ) {
    }
    /// Queue a reload due on the next 100 ms tick, when none is pending or
    /// in flight. Both stale paths share the one guarded start in `on_tick`.
    pub(super) fn queue_heal(state: &mut LoopState, debounce: Duration) {
        if state.pending_reload || state.in_flight.is_some() {
            return;
        }
        state.pending_reload = true;
        let now = tokio::time::Instant::now();
        state.last_event = Some(now.checked_sub(debounce).unwrap_or(now));
    }

    /// One stale-check tick: retry an incomplete reload, or start the one
    /// fingerprint walk when none is running. A finished walk is compared
    /// when polled on the 100 ms tick.
    pub(super) fn on_stale_tick(
        state: &mut LoopState,
        backend: &CapabilityBackend,
        debounce: Duration,
    ) {
        trace!("Capability stale check tick");
        state.stale_ticks += 1;
        // Due on the next tick for a first failure, then 2, 4 .. 32 ticks apart
        // while the same result keeps coming back (see `Backoff`).
        if state.retry_incomplete
            && !state.pending_reload
            && state.in_flight.is_none()
            && state.backoff.due(state.stale_ticks)
        {
            debug!("capability reload incomplete; retrying");
            Self::queue_heal(state, debounce);
            return;
        }
        if state.pending_reload
            || state.in_flight.is_some()
            || state.fingerprint_state.awaiting_before
            || state.fingerprint_walk.is_some()
        {
            return;
        }
        state.start_walk(backend);
    }
}
