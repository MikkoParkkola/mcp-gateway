// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Response caching with TTL, for `gateway_invoke` results and capability
//! payloads
//!
//! Provides a thread-safe, TTL-based cache. The Meta-MCP response cache keys
//! tool invocation responses through `ResponseCache::response_key` (server,
//! tool, a SHA-256 digest of the canonical JSON arguments, the projection, the
//! principal and the routing context) and stores through `set_read`. The
//! capability executor keeps its own instance, with its own bound, for REST,
//! CLI, GraphQL, JSON-RPC and MCP-protocol capability results, and
//! stores through `set_payload` (MIK-8661). Both instances insert through the
//! same code, so expiry and eviction behave the same in each.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use serde_json::Value;
use tracing::debug;

use crate::gateway::gateway_writes::WriteRecord;
use crate::hashing::canonical_json_sha256;
use crate::security::tenant_reads::ReadAttribution;

/// Thread-safe response cache with TTL expiry and max-size eviction
pub struct ResponseCache {
    /// Cache entries keyed by `server:tool:args_hash`
    entries: DashMap<String, CachedResponse>,
    /// Cache statistics
    stats: CacheStats,
    /// Maximum number of entries before eviction (0 = unlimited)
    max_entries: usize,
    /// Writes seen per scope (a backend name). Every key mixes in its
    /// scope's count, so a write strands that scope's entries; kept here so
    /// the count cannot reset while old entries survive.
    writes: DashMap<String, u64>,
}

/// Counts one write against its scope when dropped: after the write's
/// dispatch ends, however it ends, so a read that raced it stored under the
/// count it started with, which no later read computes.
pub(crate) struct WriteGuard<'a> {
    cache: &'a ResponseCache,
    scope: String,
}

impl Drop for WriteGuard<'_> {
    fn drop(&mut self) {
        self.cache.note_write(&self.scope);
    }
}

/// Who reads an entry back: the one caller whose key it is, or every caller
/// that shares the key. Only one caller's entry names the call that stored
/// it, so one caller's trace id never reaches another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryOwner {
    /// The key names one caller.
    OneCaller,
    /// Callers without an identity of their own share the key.
    Shared,
}

/// What a hit says about itself: when its entry was stored, and the call that
/// stored it when the entry is the caller's own. The age is read when the
/// answer is shaped, so slow later steps cannot make it look younger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HitMarker {
    pub(crate) stored_at: Instant,
    pub(crate) stored_by: Option<String>,
}

impl HitMarker {
    /// The `_meta` member a served hit carries.
    pub(crate) const MEMBER: &'static str = "io.mcp-gateway/cache";

    /// The member's value now: `age_secs` (whole seconds since the entry
    /// was stored), and `stored_by` when known.
    pub(crate) fn to_value(&self) -> Value {
        let mut member = serde_json::Map::new();
        let age = self.stored_at.elapsed().as_secs();
        member.insert("age_secs".to_owned(), age.into());
        if let Some(stored_by) = &self.stored_by {
            member.insert("stored_by".to_owned(), stored_by.clone().into());
        }
        Value::Object(member)
    }
}

/// A served entry: the value, what was stored beside it, and its marker.
pub(crate) struct CacheHit {
    pub(crate) value: Value,
    pub(crate) read: Option<ReadAttribution>,
    pub(crate) writes: WriteRecord,
    pub(crate) marker: HitMarker,
}

/// A cached response with TTL metadata
struct CachedResponse {
    /// The cached JSON value
    value: Value,
    /// MIK-7116.MIN.2: what the dispatch that produced `value` read before
    /// any transform; `None` when stored with attribution off.
    read: Option<ReadAttribution>,
    /// MIK-7991: what the gateway wrote into `value` on the call that
    /// stored it, restored on a hit so the hit's receipt leaves it out.
    writes: WriteRecord,
    /// The trace id of the call that stored this entry, kept only for an
    /// entry of one caller.
    stored_by: Option<String>,
    /// When this entry was cached
    cached_at: Instant,
    /// Time-to-live duration
    ttl: Duration,
}

impl CachedResponse {
    /// Check if this entry has expired
    fn is_expired(&self) -> bool {
        Instant::now().duration_since(self.cached_at) > self.ttl
    }
}

/// Cache statistics tracked atomically
#[derive(Debug)]
pub struct CacheStats {
    /// Total cache hits (entries served from cache)
    pub hits: AtomicU64,
    /// Total cache misses (entries not found or expired)
    pub misses: AtomicU64,
    /// Total evictions (expired entries removed)
    pub evictions: AtomicU64,
}

impl CacheStats {
    /// Create new statistics with all counters at zero
    fn new() -> Self {
        Self {
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    /// Get current cache hit count
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Get current cache miss count
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Get current eviction count
    pub fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    /// Calculate hit rate as a percentage (0.0-1.0)
    #[allow(clippy::cast_precision_loss)]
    pub fn hit_rate(&self) -> f64 {
        let hits = self.hits();
        let total = hits + self.misses();
        if total == 0 {
            0.0
        } else {
            hits as f64 / total as f64
        }
    }
}

/// The routing and policy context a cached response depends on but the call's
/// own `{server, tool, arguments}` never name.
///
/// A response assembled under one routing profile, protocol revision or policy
/// generation is not interchangeable with one assembled under another, so these
/// belong to the key even though no caller writes them down.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyContext<'a> {
    /// Name of the routing profile the call was admitted under.
    pub routing_profile: &'a str,
    /// Negotiated protocol revision, or `None` when the caller declared none.
    pub protocol_revision: Option<&'a str>,
    /// Generation of the policy the response was assembled under. Bumping it
    /// must strand every entry assembled under the previous generation.
    pub policy_epoch: u64,
}

impl KeyContext<'_> {
    /// Digest of the routing and policy inputs, hashed for the same reason the
    /// principal is: a profile name is caller-controlled and must not reach the
    /// key verbatim, and a fixed-width digest keeps the key bounded.
    fn digest(&self) -> String {
        canonical_json_sha256(&serde_json::json!({
            "routing_profile": self.routing_profile,
            "protocol_revision": self.protocol_revision,
            "policy_epoch": self.policy_epoch,
        }))
    }
}

impl ResponseCache {
    /// Create a new empty cache with no size limit
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_entries(0)
    }

    /// Create a new cache with a maximum entry count.
    ///
    /// When the cache exceeds `max_entries`, the oldest expired entries
    /// are evicted first, then the oldest entries by insertion time.
    #[must_use]
    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: DashMap::new(),
            stats: CacheStats::new(),
            max_entries,
            writes: DashMap::new(),
        }
    }

    /// The writes `scope` has seen; a key built with it is stranded by the
    /// next one.
    pub(crate) fn writes_seen(&self, scope: &str) -> u64 {
        self.writes.get(scope).map_or(0, |count| *count)
    }

    /// Count one write against `scope` now.
    pub(crate) fn note_write(&self, scope: &str) {
        *self.writes.entry(scope.to_owned()).or_insert(0) += 1;
    }

    /// Count one write against `scope` when the returned guard drops.
    pub(crate) fn wrote(&self, scope: &str) -> WriteGuard<'_> {
        WriteGuard {
            cache: self,
            scope: scope.to_owned(),
        }
    }

    /// Get a cached response if it exists and hasn't expired
    ///
    /// Returns `None` if the key doesn't exist or the entry has expired.
    /// Expired entries are automatically evicted.
    pub fn get(&self, key: &str) -> Option<Value> {
        self.get_read(key).map(|hit| hit.value)
    }

    /// [`Self::get`] with the reading (MIN.2) and the gateway's write record
    /// (MIK-7991) stored beside the value, and what the hit says about itself.
    pub(crate) fn get_read(&self, key: &str) -> Option<CacheHit> {
        if let Some(entry) = self.entries.get(key) {
            if entry.is_expired() {
                // Entry expired - evict it
                drop(entry);
                self.entries.remove(key);
                self.stats.evictions.fetch_add(1, Ordering::Relaxed);
                self.stats.misses.fetch_add(1, Ordering::Relaxed);
                None
            } else {
                // Cache hit
                self.stats.hits.fetch_add(1, Ordering::Relaxed);
                Some(CacheHit {
                    value: entry.value.clone(),
                    read: entry.read.clone(),
                    writes: entry.writes.clone(),
                    marker: HitMarker {
                        stored_at: entry.cached_at,
                        stored_by: entry.stored_by.clone(),
                    },
                })
            }
        } else {
            // Cache miss
            self.stats.misses.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// Test seam: every entry was stored `by` earlier than it was, so a row
    /// reads a known age without sleeping. Returns how far the entries moved.
    #[cfg(test)]
    pub(crate) fn backdate_for_test(&self, by: Duration) -> Duration {
        // A monotonic clock younger than `by` (a freshly booted host) cannot
        // go back that far: nothing moves, and the row reads the real age.
        // Every entry is checked before any moves, so none is moved alone.
        let reachable = self
            .entries
            .iter()
            .all(|entry| entry.cached_at.checked_sub(by).is_some());
        if !reachable {
            return Duration::ZERO;
        }
        for mut entry in self.entries.iter_mut() {
            if let Some(earlier) = entry.cached_at.checked_sub(by) {
                entry.cached_at = earlier;
            }
        }
        by
    }

    /// Store a value in the cache with the given TTL.
    ///
    /// When `max_entries` is set and the cache is full, expired entries
    /// are evicted first. If still over capacity, the oldest entry
    /// (by insertion time) is evicted.
    ///
    /// # Arguments
    ///
    /// * `key` - Cache key (typically `server:tool:args_hash`)
    /// * `value` - JSON value to cache. A non-final MCP result (one whose
    ///   `resultType` is anything other than `complete`) is refused, because
    ///   serving it from cache would replay a request for input instead of an
    ///   answer. So is an error (`isError: true`), which would outlive its
    ///   cause for the whole TTL.
    /// * `ttl` - Time-to-live duration
    ///
    /// Returns whether the value was stored, so a caller cannot log a write
    /// that a refusal silently skipped.
    pub fn set(&self, key: &str, value: Value, ttl: Duration) -> bool {
        let beside = (None, WriteRecord::default(), EntryOwner::Shared);
        self.set_read(key, value, beside, ttl)
    }

    /// [`Self::set`] with the reading of the dispatch that produced `value`
    /// and what the gateway wrote into it (MIK-7991)
    /// kept beside it, in the same entry (MIN.2), and who the entry is for.
    pub(crate) fn set_read(
        &self,
        key: &str,
        value: Value,
        beside: (Option<ReadAttribution>, WriteRecord, EntryOwner),
        ttl: Duration,
    ) -> bool {
        // A result the backend has not finished producing is not stored:
        // replaying an `input_required` from the cache returns the request for
        // input rather than the answer, so the exchange could never complete.
        // `is_final` defaults a missing `resultType` to complete, so every
        // pre-2026 backend's result stays cacheable.
        if !crate::protocol::cacheable::is_final(&value) {
            debug!("Refused to cache a non-final result");
            return false;
        }
        self.set_payload(key, value, beside, ttl)
    }

    /// Store a capability's REST payload (MIK-8661). The payload is the
    /// upstream's own JSON, so a `resultType` in it is the upstream's field,
    /// not MCP's: only the error refusal applies. The capability executor also
    /// stores decoded CLI, GraphQL, JSON-RPC and MCP-protocol capability
    /// results here, as it always has. Every entry of either cache is inserted
    /// here.
    pub(crate) fn set_payload(
        &self,
        key: &str,
        value: Value,
        (read, writes, owner): (Option<ReadAttribution>, WriteRecord, EntryOwner),
        ttl: Duration,
    ) -> bool {
        // Nor is an error: replayed, a transient refusal or tool error outlives
        // its cause for the whole TTL (F26).
        if crate::protocol::cacheable::is_error(&value) {
            debug!("Refused to cache an error result");
            return false;
        }

        // ponytail: check, evict and insert are not one atomic step, so
        // concurrent writers can hold up to `max_entries` + (writers - 1)
        // entries; the next store evicts back (lead ruling MIK-8661 D4). Put one
        // admission mutex over these three steps if an exact cap is ever needed.
        if self.max_entries > 0 && self.entries.len() >= self.max_entries {
            self.enforce_max_entries();
        }

        let entry = CachedResponse {
            value,
            read,
            writes,
            // The storing call is this task's; a shared entry names none.
            stored_by: match owner {
                EntryOwner::OneCaller => crate::gateway::trace::current(),
                EntryOwner::Shared => None,
            },
            cached_at: Instant::now(),
            ttl,
        };
        self.entries.insert(key.to_string(), entry);
        true
    }

    /// Enforce the maximum entry limit by evicting expired then oldest entries.
    fn enforce_max_entries(&self) {
        // First pass: evict expired entries
        self.evict_expired();

        // If still over limit, evict oldest by insertion time
        while self.entries.len() >= self.max_entries {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|entry| entry.value().cached_at)
                .map(|entry| entry.key().clone());

            if let Some(key) = oldest_key {
                self.entries.remove(&key);
                self.stats.evictions.fetch_add(1, Ordering::Relaxed);
            } else {
                break;
            }
        }
    }

    /// Get cache statistics
    pub fn stats(&self) -> CacheStatsSnapshot {
        CacheStatsSnapshot {
            hits: self.stats.hits(),
            misses: self.stats.misses(),
            evictions: self.stats.evictions(),
            size: self.entries.len(),
            hit_rate: self.stats.hit_rate(),
        }
    }

    /// Build a cache key from server, tool name, and arguments
    ///
    /// The key format is `{server}:{tool}:{args_hash}` where `args_hash`
    /// is the SHA-256 hex digest of the canonical JSON representation.
    #[must_use]
    pub fn build_key(server: &str, tool: &str, arguments: &Value) -> String {
        let args_hash = Self::hash_arguments(arguments);
        format!("{server}:{tool}:{args_hash}")
    }

    /// The key an entry is stored under and read back by.
    ///
    /// [`build_key`](Self::build_key) covers the three inputs a call names for
    /// itself. This adds the two it does not name and the response still varies
    /// by: the projection the reply was shaped for, and the principal it was
    /// assembled for. Both call sites go through here, because a key built in
    /// two places is two keys the day one of them is edited.
    ///
    /// The principal is hashed rather than appended: a subject is caller-
    /// supplied text, and appending it raw lets one spell another's suffix.
    ///
    /// `None` is a caller the gateway could not identify. Two of those are the
    /// same caller as far as the cache can tell, and they share an entry.
    ///
    /// `context` carries the routing and policy inputs the call does not name:
    /// the routing profile that chose which backends answer, the protocol
    /// revision the reply was shaped for, and the policy epoch it was
    /// authorized under. They are mixed in as one digest for the same reason
    /// the principal is hashed, and unconditionally: a suffix that is empty
    /// for a default context is a dimension that is only sometimes keyed.
    #[must_use]
    pub fn response_key(
        server: &str,
        tool: &str,
        arguments: &Value,
        projection_suffix: &str,
        principal: Option<&str>,
        context: KeyContext<'_>,
    ) -> String {
        let base = Self::build_key(server, tool, arguments);
        let principal = principal.map_or_else(String::new, |subject| {
            let digest = canonical_json_sha256(&Value::String(subject.to_string()));
            format!("|sub:{digest}")
        });
        let context = context.digest();
        format!("{base}{projection_suffix}{principal}|ctx:{context}")
    }

    /// Compute SHA-256 hash of arguments in canonical JSON form
    fn hash_arguments(arguments: &Value) -> String {
        canonical_json_sha256(arguments)
    }

    /// Clear all cached entries
    pub fn clear(&self) {
        self.entries.clear();
    }

    /// Evict expired entries (background maintenance)
    pub fn evict_expired(&self) {
        let keys_to_remove: Vec<String> = self
            .entries
            .iter()
            .filter_map(|entry| {
                if entry.value().is_expired() {
                    Some(entry.key().clone())
                } else {
                    None
                }
            })
            .collect();

        let count = keys_to_remove.len();
        for key in keys_to_remove {
            self.entries.remove(&key);
        }

        if count > 0 {
            self.stats
                .evictions
                .fetch_add(count as u64, Ordering::Relaxed);
        }
    }
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Snapshot of cache statistics
#[derive(Debug, Clone, serde::Serialize)]
pub struct CacheStatsSnapshot {
    /// Total cache hits
    pub hits: u64,
    /// Total cache misses
    pub misses: u64,
    /// Total evictions
    pub evictions: u64,
    /// Current number of entries
    pub size: usize,
    /// Hit rate (0.0-1.0)
    pub hit_rate: f64,
}

#[cfg(tp3)]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_cache_hit() {
        let cache = ResponseCache::new();
        let value = json!({"result": "success"});

        cache.set("test_key", value.clone(), Duration::from_secs(60));
        let retrieved = cache.get("test_key");

        assert_eq!(retrieved, Some(value));
        assert_eq!(cache.stats().hits, 1);
        assert_eq!(cache.stats().misses, 0);
    }

    #[test]
    fn test_cache_miss() {
        let cache = ResponseCache::new();
        let retrieved = cache.get("nonexistent");

        assert_eq!(retrieved, None);
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn test_cache_expiry() {
        let cache = ResponseCache::new();
        let value = json!({"result": "expired"});

        // Set with 1ms TTL
        cache.set("test_key", value, Duration::from_millis(1));

        // Wait for expiry
        std::thread::sleep(Duration::from_millis(5));

        // Should be expired and evicted
        let retrieved = cache.get("test_key");
        assert_eq!(retrieved, None);
        assert_eq!(cache.stats().evictions, 1);
    }

    #[test]
    fn test_build_key() {
        let args = json!({"param": "value", "number": 42});
        let key = ResponseCache::build_key("my_server", "my_tool", &args);

        // Should have format server:tool:hash
        assert!(key.starts_with("my_server:my_tool:"));
        // Hash should be 64 hex chars (SHA-256)
        let parts: Vec<&str> = key.split(':').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[2].len(), 64);
    }

    #[test]
    fn test_hash_deterministic() {
        let args1 = json!({"a": 1, "b": 2});
        let args2 = json!({"b": 2, "a": 1}); // Same keys, different order

        let hash1 = ResponseCache::hash_arguments(&args1);
        let hash2 = ResponseCache::hash_arguments(&args2);

        // Hashes should be identical for equivalent objects
        assert_eq!(hash1, hash2);
    }

    #[test]
    fn test_hit_rate() {
        let cache = ResponseCache::new();
        cache.set("key1", json!(1), Duration::from_secs(60));
        cache.set("key2", json!(2), Duration::from_secs(60));

        // 2 hits
        cache.get("key1");
        cache.get("key2");
        // 1 miss
        cache.get("key3");

        let stats = cache.stats();
        assert_eq!(stats.hits, 2);
        assert_eq!(stats.misses, 1);
        assert!((stats.hit_rate - 0.666).abs() < 0.01);
    }

    #[test]
    fn test_clear() {
        let cache = ResponseCache::new();
        cache.set("key1", json!(1), Duration::from_secs(60));
        cache.set("key2", json!(2), Duration::from_secs(60));

        assert_eq!(cache.stats().size, 2);

        cache.clear();
        assert_eq!(cache.stats().size, 0);
        assert_eq!(cache.get("key1"), None);
    }

    #[test]
    fn test_evict_expired() {
        let cache = ResponseCache::new();
        cache.set("short", json!(1), Duration::from_millis(1));
        cache.set("long", json!(2), Duration::from_secs(60));

        std::thread::sleep(Duration::from_millis(5));

        cache.evict_expired();

        assert_eq!(cache.stats().size, 1);
        assert_eq!(cache.get("long"), Some(json!(2)));
        assert_eq!(cache.stats().evictions, 1);
    }

    #[test]
    fn test_default_impl() {
        let cache = ResponseCache::default();
        assert_eq!(cache.stats().hits, 0);
        assert_eq!(cache.stats().misses, 0);
    }

    #[test]
    fn test_multiple_hits_and_misses() {
        let cache = ResponseCache::new();
        cache.set("key", json!({"data": "value"}), Duration::from_secs(60));

        // Multiple hits
        for _ in 0..5 {
            assert_eq!(cache.get("key"), Some(json!({"data": "value"})));
        }

        // Multiple misses
        for _ in 0..3 {
            assert_eq!(cache.get("nonexistent"), None);
        }

        let stats = cache.stats();
        assert_eq!(stats.hits, 5);
        assert_eq!(stats.misses, 3);
        assert_eq!(stats.size, 1);
    }

    #[test]
    fn test_cache_key_with_complex_args() {
        let args = json!({
            "nested": {
                "array": [1, 2, 3],
                "object": {"key": "value"}
            },
            "string": "test"
        });

        let key1 = ResponseCache::build_key("server", "tool", &args);
        let key2 = ResponseCache::build_key("server", "tool", &args);

        assert_eq!(key1, key2);
        assert!(key1.starts_with("server:tool:"));
    }

    // ── max_entries eviction ──────────────────────────────────────────

    #[test]
    fn test_max_entries_evicts_oldest() {
        let cache = ResponseCache::with_max_entries(3);

        cache.set("key1", json!(1), Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(1));
        cache.set("key2", json!(2), Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(1));
        cache.set("key3", json!(3), Duration::from_secs(60));

        assert_eq!(cache.stats().size, 3);

        // Adding a 4th should evict key1 (oldest)
        cache.set("key4", json!(4), Duration::from_secs(60));

        assert_eq!(cache.stats().size, 3);
        assert_eq!(cache.get("key1"), None); // evicted
        assert_eq!(cache.get("key2"), Some(json!(2)));
        assert_eq!(cache.get("key3"), Some(json!(3)));
        assert_eq!(cache.get("key4"), Some(json!(4)));
    }

    #[test]
    fn test_max_entries_evicts_expired_first() {
        let cache = ResponseCache::with_max_entries(3);

        // key1 with very short TTL
        cache.set("key1", json!(1), Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(5));
        cache.set("key2", json!(2), Duration::from_secs(60));
        cache.set("key3", json!(3), Duration::from_secs(60));

        // key1 should be expired now, so adding key4 should evict key1 (expired)
        cache.set("key4", json!(4), Duration::from_secs(60));

        assert_eq!(cache.stats().size, 3);
        assert_eq!(cache.get("key2"), Some(json!(2))); // still alive
        assert_eq!(cache.get("key3"), Some(json!(3))); // still alive
        assert_eq!(cache.get("key4"), Some(json!(4))); // new
    }

    #[test]
    fn test_max_entries_zero_means_unlimited() {
        let cache = ResponseCache::new();
        for i in 0..100 {
            cache.set(&format!("key{i}"), json!(i), Duration::from_secs(60));
        }
        assert_eq!(cache.stats().size, 100);
    }

    #[test]
    fn test_max_entries_one() {
        let cache = ResponseCache::with_max_entries(1);
        cache.set("key1", json!(1), Duration::from_secs(60));
        cache.set("key2", json!(2), Duration::from_secs(60));

        assert_eq!(cache.stats().size, 1);
        assert_eq!(cache.get("key1"), None);
        assert_eq!(cache.get("key2"), Some(json!(2)));
    }

    #[test]
    fn test_with_max_entries_constructor() {
        let cache = ResponseCache::with_max_entries(50);
        assert_eq!(cache.stats().size, 0);
        assert_eq!(cache.stats().hits, 0);
    }

    #[test]
    fn test_ttl_boundary() {
        let cache = ResponseCache::new();
        cache.set("key", json!(1), Duration::from_millis(10));

        // Should be valid immediately
        assert_eq!(cache.get("key"), Some(json!(1)));

        // Wait for expiry
        std::thread::sleep(Duration::from_millis(15));

        // Should be expired
        assert_eq!(cache.get("key"), None);
        assert_eq!(cache.stats().evictions, 1);
    }

    /// MIK-8661 T4b (PR4.4): finality is the MCP door's rule, not the shared
    /// store's. The same non-final value is refused by `set_read` and stored by
    /// the capability payload door.
    #[test]
    fn finality_is_refused_only_on_the_mcp_door() {
        let cache = ResponseCache::new();
        let pending = json!({"resultType": "input_required"});
        let ttl = Duration::from_secs(60);
        let beside = || (None, WriteRecord::default(), EntryOwner::Shared);
        assert!(!cache.set_read("mcp", pending.clone(), beside(), ttl));
        assert!(
            cache.get_read("mcp").is_none(),
            "a refused result is not stored"
        );
        assert!(cache.set_payload("rest", pending.clone(), beside(), ttl));
        let stored = cache.get_read("rest").expect("the payload is stored").value;
        assert_eq!(stored, pending);
    }
}
