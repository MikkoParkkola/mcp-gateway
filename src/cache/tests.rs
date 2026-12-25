// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The response cache's expiry, bound and keys.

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
