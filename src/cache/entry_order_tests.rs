// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The eviction index must agree with the map it orders: the same victims the
//! old full scan chose, an exact bound under concurrent writers, and nothing
//! left behind for an entry that is gone.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;

use super::ResponseCache;

const LONG: Duration = Duration::from_secs(600);

/// Both orders name exactly the entries the map holds.
fn assert_in_step(cache: &ResponseCache) {
    assert_eq!(cache.order.lock().len(), cache.entries.len());
}

#[test]
fn an_expired_newer_entry_leaves_before_the_oldest_live_one() {
    let cache = ResponseCache::with_max_entries(3);
    cache.set("oldest", json!(1), LONG);
    cache.set("brief", json!(2), Duration::ZERO);
    cache.set("newest", json!(3), LONG);
    // Two reads of the clock in one tick would leave `brief` unexpired.
    // timing: precondition
    std::thread::sleep(Duration::from_millis(20));
    cache.set("one more", json!(4), LONG);
    for kept in ["oldest", "newest", "one more"] {
        assert!(cache.get(kept).is_some(), "{kept}");
    }
    assert_eq!(cache.stats().size, 3);
    assert_in_step(&cache);
}

#[test]
fn storing_a_key_again_makes_it_the_newest_and_evicts_nobody() {
    let cache = ResponseCache::with_max_entries(2);
    cache.set("a", json!(1), LONG);
    cache.set("b", json!(2), LONG);
    cache.set("a", json!(3), LONG);
    assert_eq!((cache.stats().size, cache.stats().evictions), (2, 0));
    cache.set("c", json!(4), LONG);
    assert_eq!(cache.get("b"), None, "b is now the oldest");
    assert_eq!(cache.get("a"), Some(json!(3)));
    assert_in_step(&cache);
}

#[test]
fn an_expired_read_a_sweep_and_a_clear_leave_nothing_in_the_index() {
    let cache = ResponseCache::with_max_entries(10);
    for key in ["read", "swept", "cleared"] {
        cache.set(key, json!(1), Duration::from_secs(1));
    }
    cache.set("kept", json!(2), LONG);
    let moved = cache.backdate_for_test(Duration::from_secs(2));
    if moved.is_zero() {
        return; // a clock too young to move back, as the seam documents
    }
    assert_eq!(cache.get("read"), None);
    assert_in_step(&cache);
    cache.evict_expired();
    assert_eq!((cache.stats().size, cache.stats().evictions), (1, 3));
    assert_in_step(&cache);
    cache.clear();
    assert_in_step(&cache);
}

#[test]
fn a_lifetime_past_the_clocks_range_never_expires_and_still_leaves_by_age() {
    let cache = ResponseCache::with_max_entries(1);
    cache.set("forever", json!(1), Duration::MAX);
    cache.evict_expired();
    assert!(cache.get("forever").is_some());
    cache.set("next", json!(2), LONG);
    assert_eq!(cache.get("forever"), None);
    assert_in_step(&cache);
}

#[test]
fn concurrent_writers_never_pass_the_bound() {
    let cache = Arc::new(ResponseCache::with_max_entries(50));
    let writers: Vec<_> = (0..4)
        .map(|writer| {
            let cache = Arc::clone(&cache);
            std::thread::spawn(move || {
                for i in 0..2_000 {
                    // Half the keys are shared, so stores also replace.
                    let owner = if i % 2 == 0 { writer } else { 9 };
                    cache.set(&format!("{owner}-{i}"), json!(i), LONG);
                    // Counted between two stores: the map adds up its shards one
                    // by one, so a count taken during a store can see the entry
                    // coming in and miss the one going out.
                    let between_stores = cache.order.lock();
                    assert!(cache.entries.len() <= 50);
                    drop(between_stores);
                    cache.get(&format!("9-{i}"));
                }
            })
        })
        .collect();
    for writer in writers {
        writer.join().expect("a writer panicked");
    }
    assert_eq!(cache.stats().size, 50);
    assert_in_step(&cache);
}

/// The scan this index replaced made a store on a full cache cost the whole
/// cache: 40 times the entries, 40 times the time. Comparing two sizes on one
/// machine needs no limit in seconds.
#[test]
fn a_store_on_a_full_cache_costs_the_same_at_any_size() {
    let time_at = |size: usize| {
        let cache = ResponseCache::with_max_entries(size);
        for i in 0..size {
            cache.set(&format!("fill-{i}"), json!(i), LONG);
        }
        let mut best = Duration::MAX;
        for round in 0..5 {
            let start = Instant::now();
            for i in 0..500 {
                cache.set(&format!("{round}-{i}"), json!(i), LONG);
            }
            best = best.min(start.elapsed());
        }
        best
    };
    let (small, large) = (time_at(500), time_at(20_000));
    assert!(large < small * 12, "{small:?} at 500, {large:?} at 20,000");
}
