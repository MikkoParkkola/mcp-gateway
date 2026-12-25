// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What a [`ResponseCache`] may keep in memory: expired answers leave on the
//! gateway's 60 s sweep or when room is needed, and a full cache drops its
//! oldest eighth in one pass. An answer is freed after its map lock is
//! released, so a lookup never waits for a large one to be taken apart.
//!
//! `bytes` is what is stored plus what is about to be. A store adds its answer
//! first ([`ResponseCache::reserve`]) and goes on only once it has read a total
//! within the limit, its own answer included. Of the answers stored at any
//! moment, the one whose store read that total last read all the others in it,
//! so together they are within the limit too: parallel stores need no lock.

use std::sync::atomic::Ordering;
use std::time::Instant;

use serde_json::Value;

use super::{CachedResponse, ReadAttribution, ResponseCache, WriteRecord};

/// The most one cache holds, by [`weight`]. Fixed: `cache.max_entries` counts
/// answers, and ten thousand large ones are gigabytes.
pub(super) const MAX_BYTES: usize = 64 * 1024 * 1024;

/// What the allocator takes for `bytes`: whole blocks of 16.
fn block(bytes: usize) -> usize {
    bytes.next_multiple_of(16)
}

/// About what an entry holds, its key and what is stored beside it included.
pub(super) fn weight(
    key: &str,
    value: &Value,
    read: Option<&ReadAttribution>,
    writes: &WriteRecord,
) -> usize {
    let tenants = read.map_or(0, |read| {
        // Each in a set's node, about half of which is empty.
        let each = |tenant: &String| 48 + block(tenant.capacity());
        read.tenants.iter().map(each).sum()
    });
    size_of::<CachedResponse>() + block(key.len()) + heap_bytes(value) + tenants + writes.weight()
}

/// About what `value` holds on the heap. A JSON object is a B-tree whose nodes
/// take 640 bytes for up to 11 members, about 8 when they arrive unsorted.
fn heap_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
        Value::String(text) => block(text.capacity()),
        Value::Array(items) => {
            block(items.capacity() * size_of::<Value>())
                + items.iter().map(heap_bytes).sum::<usize>()
        }
        Value::Object(members) => {
            members.len().div_ceil(8) * 640
                + members
                    .iter()
                    .map(|(name, member)| block(name.capacity()) + heap_bytes(member))
                    .sum::<usize>()
        }
    }
}

impl ResponseCache {
    /// Count `bytes` before they are stored, and make room for them. `false`,
    /// and nothing counted, when they do not fit: other stores are under way,
    /// and there is nothing left to evict for this one.
    pub(super) fn reserve(&self, bytes: usize) -> bool {
        self.bytes.fetch_add(bytes, Ordering::Relaxed);
        let fits = self.make_room();
        if !fits {
            self.bytes.fetch_sub(bytes, Ordering::Relaxed);
        }
        fits
    }

    /// Remove `key` when `when` holds for its entry. The map's lock is gone
    /// when `remove_if` returns: the answer is freed here.
    pub(super) fn take_if(&self, key: &str, when: impl FnOnce(&CachedResponse) -> bool) -> bool {
        let taken = self.entries.remove_if(key, |_, entry| when(entry));
        if let Some((_, gone)) = &taken {
            self.bytes.fetch_sub(gone.bytes, Ordering::Relaxed);
        }
        taken.is_some()
    }

    /// [`Self::take_if`], counted as an eviction.
    pub(super) fn evict_if(&self, key: &str, when: impl FnOnce(&CachedResponse) -> bool) -> bool {
        let taken = self.take_if(key, when);
        self.stats
            .evictions
            .fetch_add(u64::from(taken), Ordering::Relaxed);
        taken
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

    /// Bring the cache within its limits: expired entries go first. If a limit
    /// is still passed, the oldest go until an eighth of each limit is free, so
    /// the pass over the cache is paid once per eighth and not on every store.
    /// Whether `bytes` was read within its limit.
    fn make_room(&self) -> bool {
        if self.is_full() {
            self.evict_expired();
        }
        if self.is_full() {
            self.evict_oldest(self.by_age());
        }
        self.bytes.load(Ordering::Relaxed) <= self.max_bytes
    }

    fn is_full(&self) -> bool {
        (self.max_entries > 0 && self.entries.len() >= self.max_entries)
            || self.bytes.load(Ordering::Relaxed) > self.max_bytes
    }

    /// Every entry's store time and key, oldest first.
    pub(super) fn by_age(&self) -> Vec<(Instant, String)> {
        let mut entries: Vec<(Instant, String)> = self
            .entries
            .iter()
            .map(|entry| (entry.cached_at, entry.key().clone()))
            .collect();
        entries.sort_unstable();
        entries
    }

    pub(super) fn evict_oldest(&self, oldest: Vec<(Instant, String)>) {
        let keep_entries = match self.max_entries {
            0 => usize::MAX,
            max => max - (max / 8).max(1),
        };
        let keep_bytes = self.max_bytes - self.max_bytes / 8;
        for (stored, key) in oldest {
            // Asked of the cache each time: other stores may be evicting too,
            // and one eighth between them is enough.
            if self.entries.len() <= keep_entries
                && self.bytes.load(Ordering::Relaxed) <= keep_bytes
            {
                break;
            }
            // An answer stored under the key since is newer: it stays.
            self.evict_if(&key, |entry| entry.cached_at == stored);
        }
    }
}
