// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A cached result is answered for a prepared binding only while the pool
//! fence still admits that binding's authorization generation.

use std::sync::Arc;

use super::account_resolver_fixture::{
    ALICE_WORK_TOKEN, Bind, Descriptors, WORK, account_key, custody_with, execute,
    execute_retrying, expected_identity_key, gateway, gateway_with_cache, grant, identity,
};
use super::account_rest_fixture::{
    CAPABILITIES, cacheable_base_url, cacheable_capability, caching_executor, capture_endpoint,
    installed_gateway, managed, meta_execute,
};
use crate::capability::CapabilityBackend;
use crate::idempotency::GuardOutcome;
use crate::protocol::mrtr::RetryFields;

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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_generation_is_not_replayed_from_the_idempotency_cache() {
    // GIVEN: alice's keyed call is answered once, and its retry is replayed
    let custody = custody_with(&[(
        account_key("alice", WORK),
        grant(ALICE_WORK_TOKEN, u64::MAX),
    )]);
    let slots = vec![expected_identity_key("alice", WORK)];
    let (mut meta, dispatches) = gateway(
        &[("mail", Bind::Account(WORK))],
        &Descriptors::same(&[WORK]),
        &custody.installed(),
        &slots,
    );
    let replays = Arc::new(crate::idempotency::IdempotencyCache::new());
    meta.enable_idempotency(replays, std::time::Duration::from_secs(3600));
    let retry = RetryFields {
        idempotency_key: Some("retry-7".into()),
        ..RetryFields::default()
    };
    let alice = identity("alice");
    for call in ["first", "replayed retry"] {
        Box::pin(execute_retrying(&meta, "mail", Some(&alice), &retry))
            .await
            .expect(call);
    }
    assert_eq!(dispatches.count(), 1, "the retry must come from the cache");
    // WHEN: the fence retires her generation, then she retries again
    let digest = account_key("alice", WORK).digest().expect("digest");
    let fence = meta.backends.get("mail").and_then(|b| b.retirements());
    fence.expect("fenced").retire(&digest, u64::MAX);
    let again = Box::pin(execute_retrying(&meta, "mail", Some(&alice), &retry)).await;
    // THEN: refused rather than replayed
    let refusal = again.expect_err("a retired binding is not replayed");
    assert!(refusal.to_string().contains("retired"), "{refusal}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_route_does_not_replay_a_retired_generation() {
    // GIVEN: the direct route's own resolution binds alice to her account, and
    // her keyed call settles, so a retry is replayed rather than dispatched
    let custody = custody_with(&[(
        account_key("alice", WORK),
        grant(ALICE_WORK_TOKEN, u64::MAX),
    )]);
    let slots = vec![expected_identity_key("alice", WORK)];
    let (mut meta, _dispatches) = gateway(
        &[("mail", Bind::Account(WORK))],
        &Descriptors::same(&[WORK]),
        &custody.installed(),
        &slots,
    );
    let replays = Arc::new(crate::idempotency::IdempotencyCache::new());
    meta.enable_idempotency(replays, std::time::Duration::from_secs(3600));
    let alice = identity("alice");
    let (_, binding) = Box::pin(meta.resolve_propagation_credential("mail", Some(&alice)))
        .await
        .expect("the direct route resolves alice's account");
    let binding = binding.expect("an account-bound backend yields a binding");
    assert!(
        crate::personal_accounts::is_account_binding(&binding),
        "{binding}"
    );
    let params = serde_json::json!({ "name": "send", "arguments": {} });
    let guard = || {
        meta.direct_route_idempotency(
            Some("retry-7"),
            "mail",
            Some(&binding),
            Some(&alice),
            Some(&params),
        )
    };
    let Ok(Some(GuardOutcome::Proceed(mut first))) = guard() else {
        panic!("the first call proceeds");
    };
    first.complete(&serde_json::json!({ "content": [] }));
    assert!(
        matches!(guard(), Ok(Some(GuardOutcome::CachedResult(_)))),
        "control: replayed"
    );
    // WHEN: the fence retires her generation, then she retries again
    let digest = account_key("alice", WORK).digest().expect("digest");
    let fence = meta.backends.get("mail").and_then(|b| b.retirements());
    fence.expect("fenced").retire(&digest, u64::MAX);
    // THEN: refused rather than replayed
    let refusal = guard().expect_err("a retired binding is not replayed");
    assert!(refusal.to_string().contains("retired"), "{refusal}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_generation_is_not_served_a_cached_capability_result() {
    // GIVEN: alice's capability call is answered, and her repeat is cached
    let (port, captured) = capture_endpoint().await;
    let custody = custody_with(&[(
        account_key("alice", WORK),
        grant(ALICE_WORK_TOKEN, u64::MAX),
    )]);
    let installed = custody.installed();
    let (mut meta, registry) = installed_gateway(&[(WORK, managed(WORK))], &installed);
    let answers = Arc::new(crate::cache::ResponseCache::new());
    Arc::get_mut(&mut meta).expect("unshared").cache = Some(Arc::clone(&answers));
    let capability = cacheable_capability(&cacheable_base_url(port), "oauth:google", Some(WORK));
    let backend = CapabilityBackend::new(CAPABILITIES, Arc::new(caching_executor(&registry, None)));
    backend.register_capability(capability).expect("registers");
    meta.set_capabilities(Arc::new(backend));
    for call in ["first", "cached repeat"] {
        Box::pin(meta_execute(&meta, Some("alice")))
            .await
            .expect(call);
    }
    assert_eq!(captured.count(), 1, "the repeat must come from a cache");
    assert_eq!(answers.stats().hits, 1, "the gateway's cache answered it");
    // WHEN: custody's fence retires her generation
    let digest = account_key("alice", WORK).digest().expect("digest");
    custody.handle.retirements().retire(&digest, u64::MAX);
    let again = Box::pin(meta_execute(&meta, Some("alice"))).await;
    // THEN: refused rather than served from the cache
    let refusal = again.expect_err("a retired binding is not served");
    assert!(refusal.to_string().contains("retired"), "{refusal}");
}
