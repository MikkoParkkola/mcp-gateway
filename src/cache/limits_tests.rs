// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The two limits of a [`ResponseCache`]: how many answers, and how many
//! bytes. What an answer really holds is measured in `tests/cache_memory.rs`.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::{Value, json};

use super::ResponseCache;

const LIVES: Duration = Duration::from_secs(3600);

fn answer(chars: usize) -> Value {
    json!({"text": "x".repeat(chars)})
}

/// Keys sort in store order, so answers stored in one clock tick still go
/// oldest first.
fn fill(cache: &ResponseCache, count: usize, value: &Value) {
    for i in 0..count {
        assert!(cache.set(&format!("k{i:04}"), value.clone(), LIVES));
    }
}

fn held(cache: &ResponseCache) -> usize {
    cache.bytes.load(Ordering::Relaxed)
}

#[test]
fn a_full_cache_drops_its_oldest_eighth() {
    let cache = ResponseCache::with_max_entries(16);
    fill(&cache, 17, &json!(1));

    assert_eq!(cache.stats().size, 15, "two of 16 left, one came");
    for gone in ["k0000", "k0001"] {
        assert!(cache.get(gone).is_none(), "{gone} was the oldest");
    }
    for kept in ["k0002", "k0016"] {
        assert!(cache.get(kept).is_some(), "{kept} is newer");
    }
}

#[test]
fn the_bytes_are_bounded_when_the_count_is_not() {
    let max = 100_000;
    let cache = ResponseCache::with_limits(0, max);
    for i in 0..500 {
        assert!(cache.set(&format!("k{i:04}"), answer(1_000), LIVES));
        assert!(held(&cache) <= max, "after answer {i}: {}", held(&cache));
    }
    assert!(held(&cache) > max / 2, "it still caches: {}", held(&cache));
    assert!(cache.get("k0000").is_none(), "the oldest left");
    assert!(cache.get("k0499").is_some(), "the newest stayed");
}

#[test]
fn an_answer_over_the_whole_limit_is_refused_and_drops_nothing() {
    let cache = ResponseCache::with_limits(0, 100_000);
    fill(&cache, 10, &answer(1_000));
    assert!(!cache.set("huge", answer(100_000), LIVES));
    assert!(cache.get("huge").is_none());
    assert_eq!(cache.stats().size, 10);
}

#[test]
fn every_way_out_of_the_cache_is_counted() {
    let cache = ResponseCache::with_limits(0, 100_000);
    let baseline = held(&cache);
    assert_eq!(baseline, 0);

    fill(&cache, 1, &answer(5_000));
    fill(&cache, 1, &answer(10));
    assert!(held(&cache) < 5_000, "a replaced answer no longer counts");
    cache.clear();
    assert_eq!(held(&cache), 0, "cleared");

    assert!(cache.set("asked", answer(10), Duration::ZERO));
    assert!(cache.get("asked").is_none());
    assert_eq!(held(&cache), 0, "expired, and asked for");

    assert!(cache.set("swept", answer(10), Duration::ZERO));
    cache.evict_expired();
    assert_eq!(held(&cache), 0, "expired, and swept");
    assert_eq!(cache.stats().evictions, 2);
}
