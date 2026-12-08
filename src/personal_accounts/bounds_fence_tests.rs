// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Fences of keys that hold no grant are tombstones outside the entry cap.
//! They must stop short of the byte limit, so a fence or disconnect of a grant
//! that exists can still be written.

use super::{alice, grant, settings};
use crate::personal_accounts::{AccountError, AccountKey, PersonalAccountStore};

/// A store whose sealed manifest may not exceed `bytes`.
fn small_store(bytes: usize) -> (tempfile::TempDir, PersonalAccountStore) {
    capped_store(bytes, 10_000)
}

/// A store bounded at `bytes` and at `entries` grants or tombstones.
fn capped_store(bytes: usize, entries: usize) -> (tempfile::TempDir, PersonalAccountStore) {
    let root = tempfile::tempdir().expect("temp root");
    let mut config = settings(root.path());
    config.max_authority_bytes = bytes;
    config.max_entries = entries;
    let store = PersonalAccountStore::initialize(config).expect("initialize");
    (root, store)
}

#[test]
fn absent_fences_stop_at_the_entry_cap() {
    // GIVEN: room for any number of bytes but only two tombstones
    let (_root, store) = capped_store(16_777_216, 2);
    // WHEN: fences of keys with no grant pile up
    let refused = fence_strangers(&store);
    // THEN: the third is a capacity answer, and a repeat of the first is not
    assert_eq!(refused, AccountError::CapacityExhausted);
    let first = AccountKey {
        principal_subject: "stranger-0".into(),
        ..alice()
    };
    store
        .fence_authorization(&first)
        .expect("re-fencing adds nothing");
}

/// Fence never-connected keys until the store refuses one.
fn fence_strangers(store: &PersonalAccountStore) -> AccountError {
    (0..10_000)
        .find_map(|n| {
            let stranger = AccountKey {
                principal_subject: format!("stranger-{n}"),
                ..alice()
            };
            store.fence_authorization(&stranger).err()
        })
        .expect("the byte limit is reached")
}

#[test]
fn absent_fences_leave_room_to_fence_an_existing_grant() {
    // GIVEN: a connected grant in a store with a small byte budget
    let (_root, store) = small_store(16_384);
    let mut record = grant("synthetic-small-store-access");
    record.provider_account_id = Some("sub-small".into());
    store.commit_grant(&alice(), &record).expect("seed");
    // WHEN: fences of keys with no grant fill the manifest
    let refused = fence_strangers(&store);
    // THEN: they stop as a capacity answer, and the grant can still be
    // disconnected and fenced
    assert_eq!(refused, AccountError::CapacityExhausted);
    let ticket = store.begin_disconnect(&alice()).expect("disconnect fits");
    assert!(ticket.is_some());
    store
        .fence_authorization(&alice())
        .expect("fencing the existing grant fits");
}
