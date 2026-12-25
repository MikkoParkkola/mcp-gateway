// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The two limits of a [`ResponseCache`]: how many answers, and how many
//! bytes. What an answer really holds is measured in `tests/cache_memory.rs`.

use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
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

fn stored(cache: &ResponseCache) -> usize {
    cache.entries.iter().map(|entry| entry.bytes).sum()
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

/// Eight calls store a large answer at the same moment, and nothing comes
/// after them to evict: what stays must fit by itself.
#[test]
fn parallel_stores_never_leave_more_than_the_limit() {
    const WRITERS: usize = 8;
    let max = 100_000;
    let cache = ResponseCache::with_limits(0, max);
    let (together, most) = (Barrier::new(WRITERS), AtomicUsize::new(0));
    std::thread::scope(|threads| {
        for writer in 0..WRITERS {
            let (cache, together, most) = (&cache, &together, &most);
            threads.spawn(move || {
                for _ in 0..100 {
                    let large = answer(40_000);
                    together.wait();
                    cache.set(&format!("w{writer}"), large, LIVES);
                    // Read by one, while the others wait for the next round. No
                    // assertion here: a panic would leave them waiting.
                    if together.wait().is_leader() {
                        most.fetch_max(stored(cache), Ordering::Relaxed);
                        cache.clear();
                    }
                    together.wait();
                }
            });
        }
    });
    let most = most.load(Ordering::Relaxed);
    // One: over all rounds together, some store was let in.
    assert!((1..=max).contains(&most), "at most {most} bytes stayed");
}

/// An answer refreshed after its age was read is not the old one any more.
#[test]
fn an_answer_refreshed_while_room_is_made_stays() {
    let cache = ResponseCache::with_max_entries(8);
    fill(&cache, 8, &json!("old"));
    let judged = cache.by_age();
    // Another call stores k0000 again. The pause makes its time differ on
    // every clock.
    std::thread::sleep(Duration::from_millis(20)); // timing: precondition
    cache.evict_if("k0000", |_| true);
    assert!(cache.set("k0000", json!("new"), LIVES));

    cache.evict_oldest(judged);
    assert_eq!(cache.get("k0000"), Some(json!("new")), "it was refreshed");
    assert!(cache.get("k0001").is_none(), "the oldest left instead");
    assert_eq!(cache.stats().size, 7);
}

/// Eight stores find the cache full by count at once: together they drop one
/// eighth, not one each.
#[test]
fn parallel_evictions_drop_one_eighth_between_them() {
    let cache = ResponseCache::with_max_entries(800);
    fill(&cache, 800, &json!(1));
    let (judged, together) = (cache.by_age(), Barrier::new(8));
    std::thread::scope(|threads| {
        for _ in 0..8 {
            let (cache, judged, together) = (&cache, judged.clone(), &together);
            threads.spawn(move || {
                together.wait();
                cache.evict_oldest(judged);
            });
        }
    });
    // By reasoning, not from a run: at 701 all eight may ask, then each drops one.
    let left = cache.stats().size;
    assert!((693..=700).contains(&left), "{left} answers stay");
}

/// Stores, lookups, sweeps and clears at once; the count ends at zero.
#[test]
fn the_count_survives_everything_at_once() {
    let cache = ResponseCache::with_limits(40, 60_000);
    std::thread::scope(|threads| {
        for worker in 0..4_usize {
            let cache = &cache;
            threads.spawn(move || {
                for i in 0..1_500 {
                    let key = format!("k{}", (i * 7 + worker) % 60);
                    let lives = if i % 3 == 0 { Duration::ZERO } else { LIVES };
                    cache.set(&key, answer(i % 4_000), lives);
                    cache.get(&key);
                    match i % 100 {
                        0 => cache.evict_expired(),
                        50 => cache.clear(),
                        _ => {}
                    }
                }
            });
        }
    });
    assert_eq!(stored(&cache), held(&cache), "the count is what is stored");
    cache.clear();
    assert_eq!((cache.stats().size, held(&cache)), (0, 0));
}

#[test]
fn every_way_out_of_the_cache_is_counted() {
    let cache = ResponseCache::with_limits(0, 100_000);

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
