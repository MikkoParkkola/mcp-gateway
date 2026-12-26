// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Cached answers past their lifetime leave both caches on the 60 s sweep,
//! with no call that asks for them again.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use super::spawn_idle_reaper;
use crate::backend::BackendRegistry;
use crate::cache::ResponseCache;
use crate::capability::{CapabilityBackend, CapabilityExecutor};
use crate::gateway::meta_mcp::MetaMcp;

/// One answer that has expired by the time anything runs, and one that lives.
fn fill(cache: &ResponseCache) {
    assert!(cache.set("expired", json!({"a": 1}), Duration::ZERO));
    assert!(cache.set("live", json!({"a": 1}), Duration::from_secs(3600)));
}

#[tokio::test(start_paused = true)]
async fn expired_answers_leave_both_caches_without_a_call() {
    let backends = Arc::new(BackendRegistry::new());
    let responses = Arc::new(ResponseCache::with_max_entries(10));
    let meta_mcp = Arc::new(MetaMcp::with_features(
        Arc::clone(&backends),
        Some(Arc::clone(&responses)),
        None,
        None,
        Duration::from_secs(60),
    ));
    let capabilities = Arc::new(CapabilityBackend::new(
        "capabilities",
        Arc::new(CapabilityExecutor::new()),
    ));
    meta_mcp.set_capabilities(Arc::clone(&capabilities));

    let sweep = spawn_idle_reaper(&backends, &meta_mcp, None);
    // The first tick is due at once. Let it pass, so the answers below can
    // only leave on a later one.
    tokio::time::sleep(Duration::from_secs(1)).await;
    fill(&responses);
    fill(capabilities.answers());

    // The paused clock runs ahead to the next sweep; nothing is waited for.
    tokio::time::sleep(Duration::from_secs(60)).await;
    sweep.abort();

    for (name, cache) in [
        ("response", &*responses),
        ("capability", capabilities.answers()),
    ] {
        assert_eq!(cache.stats().size, 1, "{name} cache: the expired one left");
        assert!(
            cache.get("live").is_some(),
            "{name} cache: the live one stayed"
        );
    }
}
