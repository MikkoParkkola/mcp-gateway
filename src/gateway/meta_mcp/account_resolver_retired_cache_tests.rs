// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A cached result is answered for a prepared binding only while the pool
//! fence still admits that binding's authorization generation.

use std::sync::Arc;

use super::account_resolver_fixture::{
    ALICE_WORK_TOKEN, Bind, Descriptors, WORK, account_key, custody_with, execute,
    expected_identity_key, gateway_with_cache, grant, identity,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_generation_is_not_served_from_the_response_cache() {
    // GIVEN: alice's first call is answered and cached
    let custody = custody_with(&[(
        account_key("alice", WORK),
        grant(ALICE_WORK_TOKEN, u64::MAX),
    )]);
    let slots = vec![expected_identity_key("alice", WORK)];
    let (meta, _dispatches) = gateway_with_cache(
        &[("mail", Bind::Account(WORK))],
        &Descriptors::same(&[WORK]),
        &custody.installed(),
        &slots,
        Some(Arc::new(crate::cache::ResponseCache::new())),
    );
    Box::pin(execute(&meta, "mail", Some(&identity("alice"))))
        .await
        .expect("the first call is served");
    // WHEN: the fence retires her generation after her next credential was
    // prepared, which is the window between custody's release and the hit
    let fence = meta.backends.get("mail").and_then(|b| b.retirements());
    let digest = account_key("alice", WORK).digest().expect("digest");
    fence
        .expect("a managed backend is fenced")
        .retire(&digest, u64::MAX);
    let again = Box::pin(execute(&meta, "mail", Some(&identity("alice")))).await;
    // THEN: refused rather than answered from the cache
    let refusal = again
        .expect_err("a retired binding is not served")
        .to_string();
    assert!(refusal.contains("retired"), "{refusal}");
}
