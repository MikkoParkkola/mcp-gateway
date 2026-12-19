// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Backoff for stale-check reloads that would only repeat an incomplete result.
//!
//! A reload that stopped at a reader bound, or left a directory unloaded, is
//! incomplete and is retried by the stale check. When the walk sees the same
//! result again, retrying every tick only floods the log and burns CPU, so the
//! retries back off: one stale tick, then 2, 4, 8, 16, and at most 32 ticks
//! apart, each gap counted from the stale tick at which the previous retry
//! finished (so two retries can be a tick or so further apart than the gap if a
//! retry is slow). A hard reload failure is not a bound and is never backed
//! off. Any file event, a changed result, or a complete reload clears it.
//!
//! The type holds no clock: callers pass the stale-tick number, so the schedule
//! is deterministic.

use std::borrow::Borrow;

use super::Snapshot;

/// What the stale check saw when an incomplete reload started: `None` when no
/// snapshot came back (the walk timed out or gave up).
pub(super) type Key = Option<Snapshot>;

/// A key as the backoff compares it: a snapshot that saw nothing (no tree and
/// no lock) is the same state as no snapshot.
fn canon(key: &Key) -> Option<&Snapshot> {
    key.as_ref().filter(|seen| !seen.is_empty())
}

/// The gap doubles per consecutive incomplete reload up to `2^MAX_STEP` stale
/// ticks (32).
const MAX_STEP: u32 = 5;

/// What the last incomplete reload was made from, and when to try again.
struct Entry {
    /// The stale-check result the incomplete reload started from. Compared
    /// whole: the lock has no hash, and a change of either part is a new state.
    key: Key,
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
    /// Whether a retry may start at stale tick `tick`: nothing is held, or its
    /// retry tick has come. It stays due until a reload runs.
    pub(super) fn due(&self, tick: u64) -> bool {
        self.entry.as_ref().is_none_or(|held| tick >= held.retry_at)
    }

    /// Whether `key` is the result already held in backoff.
    pub(super) fn holds(&self, key: impl Borrow<Key>) -> bool {
        self.entry
            .as_ref()
            .is_some_and(|held| canon(&held.key) == canon(key.borrow()))
    }

    /// A reload from result `key` finished incomplete at stale tick `tick`.
    /// `true` when this enters a new state and should be warned about once: a
    /// different result from the held one restarts at a gap of one tick.
    pub(super) fn incomplete(&mut self, tick: u64, key: impl Borrow<Key>) -> bool {
        let key = key.borrow();
        let streak = match &self.entry {
            Some(held) if canon(&held.key) == canon(key) => held.streak.saturating_add(1),
            _ => 1,
        };
        let gap = 1_u64 << (streak - 1).min(MAX_STEP);
        self.entry = Some(Entry {
            key: key.clone(),
            streak,
            retry_at: tick.saturating_add(gap),
        });
        streak == 1
    }

    /// A reload finished complete. `true` when a state was held.
    pub(super) fn complete(&mut self) -> bool {
        self.entry.take().is_some()
    }

    /// A file event arrived: behave as if nothing were held.
    pub(super) fn clear(&mut self) {
        self.entry = None;
    }

    /// A reload failed outright (not at a bound) at stale tick `tick`: it is
    /// retried on the next tick, as it always was, whatever the schedule says.
    /// The held result, its streak and its warned state are kept, so the next
    /// reload that stops at a bound continues the schedule where it was. Only
    /// shortens a retry; never extends one.
    pub(super) fn retry_next(&mut self, tick: u64) {
        if let Some(held) = self.entry.as_mut() {
            held.retry_at = held.retry_at.min(tick.saturating_add(1));
        }
    }
}
