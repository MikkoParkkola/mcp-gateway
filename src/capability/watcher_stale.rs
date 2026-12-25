// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The stale-check tick and the heal start, split out of the watcher's
//! reload loop; the loop state and tuning live in the parent module.

use std::time::Duration;

use tracing::{debug, trace, warn};

use super::{CapabilityBackend, CapabilityWatcher, LoopState};

/// Whether the one check of the armed baseline's lock against the backend's
/// has been made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum LockBasis {
    #[default]
    Unchecked,
    Checked,
}

impl CapabilityWatcher {
    /// Once the startup scan is complete and the baseline is armed, compare the
    /// lock the baseline saw on disk with the lock the backend holds, the one
    /// its catalogue was built under. A lock edited between the backend's read
    /// and the arming would otherwise become the baseline unnoticed; here it
    /// queues one reload. It runs once: later edits are drift, caught by the
    /// ordinary comparison. While a reload is pending or in flight it waits,
    /// since `queue_heal` would queue nothing and the one check would be lost;
    /// the reload re-reads the lock anyway, and the next tick checks again.
    pub(super) fn check_built_under(
        state: &mut LoopState,
        backend: &CapabilityBackend,
        debounce: Duration,
    ) {
        if state.fingerprint_state.built_under == LockBasis::Checked
            || !backend.initial_scan_complete()
            || state.pending_reload
            || state.in_flight.is_some()
        {
            return;
        }
        let Some(disk) = state.baseline.as_ref().map(|base| base.lock.clone()) else {
            return;
        };
        state.fingerprint_state.built_under = LockBasis::Checked;
        // Knock-out: the lock the catalogue was built under is not compared.
        if disk.is_some_and(|disk| disk != backend.lock_observed()) && debounce.is_zero() {
            warn!("capability lock changed after the catalogue was built; reloading");
            Self::queue_heal(state, debounce);
        }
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
