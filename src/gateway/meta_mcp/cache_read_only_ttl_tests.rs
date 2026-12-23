// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A capability's own `cache:` block reaches the outer response cache: one
//! that declares no caching (`ttl: 0`, or `strategy: none`) is never stored
//! there, so two identical calls both reach its endpoint. Before, the outer
//! cache stored every read-only capability for the gateway default (300 s),
//! and a read after a write was answered with the pre-write copy.
//!
//! Each row holds its own outer cache, so it can read what was stored and
//! served there, apart from the executor's inner cache.

use std::sync::atomic::Ordering;

use super::*;

/// The `metadata` argument of `counting_capability` is spliced raw into the
/// YAML before `providers:`, so a top-level `cache:` block can ride in it.
fn declaring(cache: &str) -> String {
    format!("  read_only: true\n{cache}")
}

/// Two identical calls to the capability `name` declaring `cache`; returns
/// the endpoint's hit count and the outer cache's stats.
async fn twice(name: &str, cache: &str) -> (usize, crate::cache::CacheStatsSnapshot) {
    let fx = backend("unrelated", "search", ann(READ_ONLY), false).await;
    let outer = Arc::new(crate::cache::ResponseCache::new());
    let meta = MetaMcp::with_features(
        Arc::clone(&fx.registry),
        Some(Arc::clone(&outer)),
        None,
        None,
        Duration::from_secs(300),
    );
    let hits = counting_capability(&meta, name, &declaring(cache)).await;
    invoke(&meta, "capabilities", name).await;
    invoke(&meta, "capabilities", name).await;
    (hits.load(Ordering::SeqCst), outer.stats())
}

/// Row a1, the reported shape (`linear_get_issue`: `strategy: exact`,
/// `ttl: 0`): both calls reach the endpoint and nothing is stored outside.
/// The executor's inner cache is off at ttl 0, so a second endpoint hit can
/// only come from the outer cache declining. Fails with no gate in
/// `store_response`, and with a gate that reads only `strategy == "none"`.
#[tokio::test]
async fn a_capability_declaring_ttl_zero_is_never_served_from_the_outer_cache() {
    let (hits, outer) = twice("get_issue", "cache:\n  strategy: exact\n  ttl: 0\n").await;
    assert_eq!(
        hits, 2,
        "a ttl 0 capability must reach its endpoint each call"
    );
    assert_eq!(outer.size, 0, "a ttl 0 capability's answer was stored");
}

/// Row a2: `strategy: none` declines caching whatever its ttl says. The ttl
/// is positive here so a gate that reads only `ttl == 0` fails this row;
/// so does no gate at all.
#[tokio::test]
async fn a_capability_declaring_strategy_none_is_never_served_from_the_outer_cache() {
    let (hits, outer) = twice("pull", "cache:\n  strategy: none\n  ttl: 60\n").await;
    assert_eq!(
        hits, 2,
        "a strategy none capability must reach its endpoint"
    );
    assert_eq!(
        outer.size, 0,
        "a strategy none capability's answer was stored"
    );
}

/// Row b, control: a positive ttl is still cached outside. The executor's
/// inner cache is on here too, so the endpoint count proves nothing; the
/// outer cache's own hit does. Fails with a gate that declines every
/// capability with a `cache:` block.
#[tokio::test]
async fn a_capability_declaring_a_positive_ttl_is_still_served_from_the_outer_cache() {
    let (hits, outer) = twice("lookup", "cache:\n  strategy: exact\n  ttl: 60\n").await;
    assert_eq!(hits, 1, "premise: the first call reached the endpoint");
    assert_eq!(outer.size, 1, "a positive ttl answer is stored outside");
    assert_eq!(outer.hits, 1, "the second call is the outer cache's hit");
}

/// Row d, the reload: call 1 stores while the capability declares a positive
/// ttl; the capability is then replaced by one declaring `ttl: 0` (a fresh
/// executor, so no inner cache carries over). The outer entry is still there,
/// so only a gated lookup sends call 2 to the new endpoint. Fails with the
/// gate on the store alone (row a1 fails with it on the serve alone).
#[tokio::test]
async fn a_capability_reloaded_to_ttl_zero_is_not_served_its_cached_answer() {
    let fx = backend("unrelated", "search", ann(READ_ONLY), false).await;
    let outer = Arc::new(crate::cache::ResponseCache::new());
    let meta = MetaMcp::with_features(
        Arc::clone(&fx.registry),
        Some(Arc::clone(&outer)),
        None,
        None,
        Duration::from_secs(300),
    );
    let positive = "cache:\n  strategy: exact\n  ttl: 60\n";
    let before = counting_capability(&meta, "get_issue", &declaring(positive)).await;
    invoke(&meta, "capabilities", "get_issue").await;
    assert_eq!(before.load(Ordering::SeqCst), 1, "premise: call 1 ran");
    assert_eq!(outer.stats().size, 1, "premise: call 1 was stored");
    let zero = "cache:\n  strategy: exact\n  ttl: 0\n";
    let after = counting_capability(&meta, "get_issue", &declaring(zero)).await;
    invoke(&meta, "capabilities", "get_issue").await;
    assert_eq!(
        after.load(Ordering::SeqCst),
        1,
        "a capability now declaring ttl 0 was served its cached answer"
    );
}

/// Row c, control: no `cache:` block keeps the gateway default; the inner
/// cache is off, so one endpoint hit is the outer cache's. Fails with a gate
/// that treats the absent block (empty strategy, ttl 0) as a declared ttl 0.
#[tokio::test]
async fn a_capability_with_no_cache_block_keeps_the_default() {
    let (hits, outer) = twice("search_docs", "").await;
    assert_eq!(hits, 1, "an undeclared capability keeps the default cache");
    assert_eq!(outer.hits, 1, "the second call is the outer cache's hit");
}
