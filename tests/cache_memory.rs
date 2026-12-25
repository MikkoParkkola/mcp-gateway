// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! What a response cache really holds. The cache weighs an answer by an
//! estimate, so its 64 MiB limit is checked here against the heap itself. This
//! file holds a single test: a neighbour's memory would be counted too.
#![allow(unsafe_code)] // an allocator cannot be written without it

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering::Relaxed};
use std::time::Duration;

use mcp_gateway::cache::ResponseCache;
use serde_json::{Value, json};

/// The system allocator, with a running total of the bytes handed out, in the
/// blocks of 16 that allocators keep.
struct Tally(AtomicIsize);

impl Tally {
    fn note(&self, size: usize, sign: isize) {
        let size = isize::try_from(size.next_multiple_of(16)).unwrap_or(isize::MAX);
        self.0.fetch_add(sign * size, Relaxed);
    }
}

unsafe impl GlobalAlloc for Tally {
    unsafe fn alloc(&self, wanted: Layout) -> *mut u8 {
        self.note(wanted.size(), 1);
        unsafe { System.alloc(wanted) }
    }
    unsafe fn dealloc(&self, block: *mut u8, was: Layout) {
        self.note(was.size(), -1);
        unsafe { System.dealloc(block, was) }
    }
}

#[global_allocator]
static HEAP: Tally = Tally(AtomicIsize::new(0));

const MIB: isize = 1024 * 1024;
const LONG: Duration = Duration::from_secs(3600);

/// A search-like answer of about 28 KB: 20 hits, each with a nested object.
fn answer(i: usize) -> Value {
    let hits: Vec<Value> = (0..20)
        .map(|n| {
            json!({
                "id": format!("doc-{i}-{n}"),
                "title": format!("Title {n} of answer {i}"),
                "url": format!("https://example.invalid/{i}/{n}"),
                "score": 0.5,
                "meta": {"lang": "en", "kind": "page", "year": 2026},
            })
        })
        .collect();
    json!({"count": 20, "results": hits})
}

#[test]
fn a_cache_holds_at_most_its_limit_and_gives_it_all_back() {
    let cache = ResponseCache::with_max_entries(10_000);
    let start = HEAP.0.load(Relaxed);
    let held = || HEAP.0.load(Relaxed) - start;

    // The control: one stored answer shows.
    assert!(cache.set("one", answer(0), LONG));
    assert!(held() > 20_000, "one answer shows as {} bytes", held());

    // About 140 MB of answers that all live: the count alone would keep them.
    for i in 0..5_000 {
        assert!(cache.set(&format!("live{i}"), answer(i), LONG));
    }
    let full = held();
    println!("full: {} answers, {full} bytes", cache.stats().size);
    assert!(full <= 80 * MIB, "a full cache holds {full} bytes");
    assert!(full >= 40 * MIB, "and still caches: {full} bytes");

    // Shapes that hold far more than their text, as the parser leaves them:
    // 90 answers each, 90 MB and more together.
    for (shape, item, count) in [
        ("arrays of one number", "[1]", 7_000),
        ("one-byte strings", "\"a\"", 21_000),
        ("objects of one member", "{\"a\":1}", 1_500),
    ] {
        let text = format!("[{}]", vec![item; count].join(","));
        cache.clear();
        for i in 0..90 {
            let parsed: Value = serde_json::from_str(&text).expect("valid JSON");
            assert!(cache.set(&format!("{shape}{i}"), parsed, LONG));
        }
        let full = held();
        println!("{shape}: {} answers, {full} bytes", cache.stats().size);
        assert!(full <= 80 * MIB, "{shape}: {full} bytes");
        assert!(full >= 40 * MIB, "{shape}: only {full} bytes");
    }

    // Answers whose lifetime is over stay until the sweep, then all go.
    cache.clear();
    for i in 0..1_000 {
        assert!(cache.set(&format!("gone{i}"), answer(i), Duration::ZERO));
    }
    assert!(held() > 20 * MIB, "before the sweep: {} bytes", held());
    cache.evict_expired();
    let left = held();
    println!("after the sweep: {left} bytes");
    assert_eq!(cache.stats().size, 0);
    // The map keeps the size of its own table.
    assert!(left <= 4 * MIB, "{left} bytes stay after the sweep");
}
