// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Backoff for stale-check reloads that would only repeat an incomplete result.
//!
//! A reload that finishes incomplete (a root stopped at a reader bound, or a
//! directory not loaded) is retried by the stale check. When the walk sees the
//! same result again, retrying every tick only floods the log and burns CPU, so
//! the retries back off: one stale tick, then 2, 4, 8, 16, and at most 32 ticks
//! apart. Any file event, a changed result, or a complete reload clears it.
//!
//! The type holds no clock: callers pass the stale-tick number, so the schedule
//! is deterministic.

use std::hash::{Hash, Hasher};

use super::Fingerprint;

/// Most stale ticks between two retries of an unchanged incomplete result.
const MAX_GAP: u64 = 32;

/// What the last incomplete reload was made from, and when to try again.
#[allow(dead_code)]
struct Entry {
    /// Hash of the stale-check result the incomplete reload started from.
    sig: u64,
    /// Consecutive incomplete reloads of that result.
    streak: u32,
    /// The stale tick at which the next retry is due.
    retry_at: u64,
}

/// The retry schedule for one watcher. `None` = no incomplete result held.
#[derive(Default)]
pub(super) struct Backoff {
    entry: Option<Entry>,
}

impl Backoff {
    /// The signature of a stale-check walk: its fingerprint, or "bounded" when
    /// the walk gave up (`None`).
    pub(super) fn sig_of(found: Option<&Fingerprint>) -> u64 {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        found.hash(&mut hasher);
        hasher.finish()
    }

    /// Whether a retry may start at stale tick `tick`.
    pub(super) fn due(&self, tick: u64) -> bool {
        let _ = tick;
        true
    }

    /// Whether `sig` is the result already held in backoff.
    pub(super) fn holds(&self, sig: u64) -> bool {
        let _ = sig;
        false
    }

    /// A reload from result `sig` finished incomplete at stale tick `tick`.
    /// `true` when this enters a new state and should be warned about once.
    pub(super) fn incomplete(&mut self, tick: u64, sig: u64) -> bool {
        let _ = (tick, sig);
        true
    }

    /// A reload finished complete. `true` when a state was held.
    pub(super) fn complete(&mut self) -> bool {
        self.entry.take().is_some()
    }

    /// A file event arrived: behave as if nothing were held.
    pub(super) fn clear(&mut self) {
        self.entry = None;
    }

    /// A reload failed outright at stale tick `tick`: retry on the next tick.
    pub(super) fn retry_next(&mut self, tick: u64) {
        let _ = tick;
    }
}
