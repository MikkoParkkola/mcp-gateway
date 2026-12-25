// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Which cache entry leaves next, answered without reading the cache.
//!
//! A full cache used to read every entry on every store to find the expired
//! ones and then the oldest. This index holds both orders, so each answer costs
//! the depth of a tree instead of the size of the cache. Its lock is taken
//! before any lock of the cache's map, never while one is held.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

/// One entry's key and when it expires; `None` when that is past the clock's
/// range, so it never does.
type Held = (Arc<str>, Option<Instant>);

/// Every entry of one cache, by age and by expiry. An entry is named by its
/// store number: stores count up, so the smallest number is the oldest.
#[derive(Default)]
pub(super) struct EntryOrder {
    by_age: BTreeMap<u64, Held>,
    by_expiry: BTreeSet<(Instant, u64)>,
    next: u64,
}

impl EntryOrder {
    /// How many entries are held.
    pub(super) fn len(&self) -> usize {
        self.by_age.len()
    }

    /// Adds an entry as the newest and returns its number.
    pub(super) fn add(&mut self, key: Arc<str>, expires: Option<Instant>) -> u64 {
        let number = self.next;
        self.next += 1;
        self.by_age.insert(number, (key, expires));
        self.by_expiry.extend(expires.map(|at| (at, number)));
        number
    }

    /// Drops the entry numbered `number` from both orders.
    pub(super) fn forget(&mut self, number: u64) {
        if let Some((_, Some(at))) = self.by_age.remove(&number) {
            self.by_expiry.remove(&(at, number));
        }
    }

    /// Takes out one entry whose expiry lies before `now`, when there is one.
    pub(super) fn take_expired(&mut self, now: Instant) -> Option<Arc<str>> {
        let (at, number) = *self.by_expiry.first()?;
        if at >= now {
            return None;
        }
        self.by_expiry.pop_first();
        self.by_age.remove(&number).map(|(key, _)| key)
    }

    /// Takes out the oldest entry.
    pub(super) fn take_oldest(&mut self) -> Option<Arc<str>> {
        let (number, (key, expires)) = self.by_age.pop_first()?;
        if let Some(at) = expires {
            self.by_expiry.remove(&(at, number));
        }
        Some(key)
    }

    /// Test seam: the entry numbered `number` now expires `by` earlier.
    #[cfg(test)]
    pub(super) fn expire_earlier(&mut self, number: u64, by: std::time::Duration) {
        if let Some((_, expires)) = self.by_age.get_mut(&number)
            && let Some(at) = *expires
        {
            self.by_expiry.remove(&(at, number));
            *expires = at.checked_sub(by);
            self.by_expiry.extend(expires.map(|at| (at, number)));
        }
    }
}
