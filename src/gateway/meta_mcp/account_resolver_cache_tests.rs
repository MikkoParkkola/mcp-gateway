// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The production response cache across a refresh, through the real dispatch
//! entry and real custody. A routine refresh keeps the binding, so the second
//! call is a cache hit; a scope narrowing moves it, so the wider grant's entry
//! is never served to the narrowed one.

use std::sync::Arc;

use super::account_resolver_fixture::{
    ALICE_WORK_TOKEN, Bind, Custody, Descriptors, WORK, account_key, custody_always_refreshing,
    custody_with, execute, expected_identity_key, expected_identity_key_at, gateway,
    gateway_with_cache, grant, identity, revoke_and_reconnect,
};

/// Expired at any clock, and the scripted rotation expires at once too, so
/// every dispatch commits a fresh refresh first.
const EXPIRED: u64 = 0;
const WIDE: [&str; 2] = [
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/drive.readonly",
];

async fn two_calls(
    narrow: Option<(usize, Vec<String>)>,
) -> (Custody, Vec<Option<String>>, Vec<String>) {
    let mut seeded = grant(ALICE_WORK_TOKEN, EXPIRED);
    seeded.scopes = WIDE.iter().map(|scope| (*scope).to_owned()).collect();
    let custody = custody_always_refreshing(&[(account_key("alice", WORK), seeded)], narrow);
    let slots = vec![
        expected_identity_key("alice", WORK),
        expected_identity_key_at("alice", WORK, 2),
    ];
    let (meta, dispatches) = gateway_with_cache(
        &[("mail", Bind::Account(WORK))],
        &Descriptors::same(&[WORK]),
        &custody.installed(),
        &slots,
        Some(Arc::new(crate::cache::ResponseCache::new())),
    );
    let mut answers = Vec::new();
    for _ in 0..2 {
        let answer = Box::pin(execute(&meta, "mail", Some(&identity("alice"))))
            .await
            .expect("alice's connected account must dispatch");
        // The content only: each response carries its own trace id.
        answers.push(answer["content"].to_string());
    }
    let keys = dispatches
        .calls()
        .into_iter()
        .map(|call| call.identity_key)
        .collect();
    (custody, keys, answers)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installed_managed_backend_answers_to_the_custody_fence() {
    // GIVEN: the production install over real custody, alice's slot seeded
    let account = account_key("alice", WORK);
    let seeded = grant(ALICE_WORK_TOKEN, u64::MAX);
    let custody = custody_with(&[(account.clone(), seeded.clone())]);
    let binding = expected_identity_key("alice", WORK);
    let (meta, _dispatches) = gateway(
        &[("mail", Bind::Account(WORK))],
        &Descriptors::same(&[WORK]),
        &custody.installed(),
        std::slice::from_ref(&binding),
    );
    let backend = meta.backends.get("mail").expect("registered");
    let slot = crate::backend::PoolKey::PerUser { binding };
    assert!(
        backend.has_slot_for_test(&slot),
        "the fixture seeds alice's slot"
    );

    // WHEN: custody revokes and reconnects her, advancing the generation
    revoke_and_reconnect(&custody, &account, &seeded, "synthetic-reconnected-access").await;

    // THEN: the install attached the fence, so the old slot was retired
    assert!(
        !backend.has_slot_for_test(&slot),
        "the account install must attach custody's fence to a managed backend"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refresh_serves_the_cached_result_under_one_binding() {
    // GIVEN / WHEN: alice calls twice, and each call first commits a refresh
    let (custody, keys, answers) = two_calls(None).await;

    // THEN: both refreshes ran, yet the second call was answered by the cache
    assert_eq!(
        custody.refreshes(),
        2,
        "each call must have committed a refresh"
    );
    assert_eq!(
        keys,
        vec![Some(expected_identity_key("alice", WORK))],
        "the refreshed call must be a cache hit under the unchanged binding"
    );
    assert_eq!(
        answers[0], answers[1],
        "the cached result is the first call's"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scope_narrowing_misses_the_wider_cache_entry() {
    // GIVEN / WHEN: the second call's refresh narrows alice's grant
    let narrowed = vec![WIDE[1].to_owned()];
    let (custody, keys, _answers) = two_calls(Some((2, narrowed))).await;

    // THEN: the narrowed call reached the backend under a new binding
    assert_eq!(
        custody.refreshes(),
        2,
        "each call must have committed a refresh"
    );
    assert_eq!(
        keys,
        vec![
            Some(expected_identity_key("alice", WORK)),
            Some(expected_identity_key_at("alice", WORK, 2)),
        ],
        "a narrowed grant must miss the wider grant's cache entry"
    );
}
