// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a [`ResponseCache`] may keep in memory: expired answers leave on the
//! gateway's 60 s sweep or when room is needed, and a full cache drops its
//! oldest eighth in one pass. An answer is freed after its map lock is
//! released, so a lookup never waits for a large one to be taken apart.

use std::sync::atomic::Ordering;
use std::time::Instant;

use serde_json::Value;

use super::{CachedResponse, ResponseCache};

/// The most one cache holds, by [`heap_bytes`]. Fixed: `cache.max_entries`
/// counts answers, and ten thousand large ones are gigabytes.
pub(super) const MAX_BYTES: usize = 64 * 1024 * 1024;

/// About what `value` holds on the heap. A JSON object is a B-tree whose nodes
/// take 640 bytes for up to 11 members, about 8 when they arrive unsorted.
pub(super) fn heap_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(text) => text.len(),
        Value::Array(items) => {
            items.len() * size_of::<Value>() + items.iter().map(heap_bytes).sum::<usize>()
        }
        Value::Object(members) => {
            members.len().div_ceil(8) * 640
                + members
                    .iter()
                    .map(|(name, member)| name.len() + heap_bytes(member))
                    .sum::<usize>()
        }
    }
}

impl ResponseCache {
    /// Every insert goes through here, so `bytes` counts what is stored. Added
    /// before the insert: a removal in between must not take it below zero.
    pub(super) fn insert_counted(&self, key: &str, entry: CachedResponse) {
        self.bytes.fetch_add(entry.bytes, Ordering::Relaxed);
        if let Some(replaced) = self.entries.insert(key.to_owned(), entry) {
            self.bytes.fetch_sub(replaced.bytes, Ordering::Relaxed);
        }
    }

    /// Remove `key` when `when` holds for its entry, and count the eviction.
    pub(super) fn evict_if(&self, key: &str, when: impl FnOnce(&CachedResponse) -> bool) {
        // The guard is gone when `remove_if` returns: the answer is freed here.
        if let Some((_, gone)) = self.entries.remove_if(key, |_, entry| when(entry)) {
            self.bytes.fetch_sub(gone.bytes, Ordering::Relaxed);
            self.stats.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Evict expired entries. The gateway's 60 s sweep calls it, so a gateway
    /// nobody uses gives the memory back too.
    pub fn evict_expired(&self) {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|entry| entry.is_expired())
            .map(|entry| entry.key().clone())
            .collect();
        for key in expired {
            // Judged again: an answer stored under the key since is kept.
            self.evict_if(&key, CachedResponse::is_expired);
        }
    }

    /// Make room for one more entry of `incoming` bytes: expired entries go
    /// first. If a limit is still passed, the oldest go until an eighth of
    /// each limit is free, so the pass over the cache is paid once per eighth
    /// and not on every store.
    pub(super) fn make_room(&self, incoming: usize) {
        if !self.is_full_for(incoming) {
            return;
        }
        self.evict_expired();
        if !self.is_full_for(incoming) {
            return;
        }
        let keep_entries = match self.max_entries {
            0 => usize::MAX,
            max => max - (max / 8).max(1),
        };
        let keep_bytes = self.max_bytes - self.max_bytes / 8;
        let mut oldest: Vec<(Instant, String)> = self
            .entries
            .iter()
            .map(|entry| (entry.cached_at, entry.key().clone()))
            .collect();
        oldest.sort_unstable();
        let mut left = oldest.len();
        for (_, key) in oldest {
            let bytes = self.bytes.load(Ordering::Relaxed);
            if left <= keep_entries && bytes.saturating_add(incoming) <= keep_bytes {
                break;
            }
            self.evict_if(&key, |_| true);
            left -= 1;
        }
    }

    fn is_full_for(&self, incoming: usize) -> bool {
        (self.max_entries > 0 && self.entries.len() >= self.max_entries)
            || self.bytes.load(Ordering::Relaxed).saturating_add(incoming) > self.max_bytes
    }
}
