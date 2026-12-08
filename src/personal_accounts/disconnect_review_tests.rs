// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Disconnect regressions from review round 1: the subject key carries the
//! provider issuer, an unindexed grant is still found, revocation material
//! survives until settle, and settlement fences every earlier capture.

use super::super::generation_tests::{alice, grant, initialized};
use crate::personal_accounts::{AccountKey, AccountLookup, GrantRecord, PersonalAccountStore};

const SUB: &str = "sub-1234";

/// `who` under issuer `iss`, otherwise the shared fixture key.
fn key(who: &str, iss: &str) -> AccountKey {
    AccountKey {
        principal_subject: who.to_owned(),
        oauth_issuer: iss.to_owned(),
        ..alice()
    }
}

/// A grant naming provider subject `sub`.
fn record_for(sub: &str) -> GrantRecord {
    GrantRecord {
        provider_account_id: Some(sub.to_owned()),
        ..grant(sub)
    }
}

fn seed(store: &PersonalAccountStore, account: &AccountKey) {
    store.commit_grant(account, &record_for(SUB)).expect("seed");
}

#[test]
fn same_subject_under_another_issuer_is_not_disconnected() {
    // GIVEN: two providers that happen to mint the same subject string
    let (_root, _config, store) = initialized();
    let google = key("alice", "https://accounts.google.com");
    let elsewhere = key("bob", "https://login.example.com");
    seed(&store, &google);
    seed(&store, &elsewhere);
    // WHEN: the Google holder disconnects
    let ticket = store.begin_disconnect(&google).expect("begin");
    // THEN: a ticket exists, and the other provider's person is untouched
    assert!(ticket.is_some());
    assert!(matches!(
        store.lookup(&elsewhere).expect("lookup"),
        AccountLookup::Connected(_)
    ));
}

/// Drop the manifest's subject index for `account`, as a manifest written
/// before the index existed would carry it. Memory only.
fn forget_subject(store: &PersonalAccountStore, account: &AccountKey) {
    let digest = account.digest().expect("digest");
    let mut held = store.lock_authority();
    let entry = held
        .as_mut()
        .and_then(|authority| authority.entries.get_mut(&digest))
        .expect("an entry");
    entry.provider_subject = None;
}

/// Record files on disk belonging to `account`, by exact path.
fn record_paths(dir: &std::path::Path, account: &AccountKey) -> Vec<std::path::PathBuf> {
    let prefix = format!("{}-", account.digest().expect("digest"));
    std::fs::read_dir(dir)
        .expect("store dir")
        .filter_map(Result::ok)
        .filter(|file| file.file_name().to_string_lossy().starts_with(&prefix))
        .map(|file| file.path())
        .collect()
}

fn records_of(dir: &std::path::Path, account: &AccountKey) -> usize {
    record_paths(dir, account).len()
}

#[test]
fn unindexed_grant_is_disconnected_and_indexed() {
    // GIVEN: a pre-index grant whose sealed record names its subject
    let (_root, _config, store) = initialized();
    let google = key("alice", "https://accounts.google.com");
    let peer = key("bob", "https://accounts.google.com");
    seed(&store, &google);
    seed(&store, &peer);
    forget_subject(&store, &google);
    // WHEN: it disconnects
    let ticket = store.begin_disconnect(&google).expect("begin");
    // THEN: the subject was read from the record, so it and its peer are revoked
    assert!(ticket.is_some());
    for account in [&google, &peer] {
        assert!(matches!(
            store.lookup(account).expect("lookup"),
            AccountLookup::Revoked(_)
        ));
    }
}

#[test]
fn unindexed_grant_with_unreadable_record_refuses_disconnect() {
    // GIVEN: a pre-index grant whose record can no longer be opened
    let (_root, config, store) = initialized();
    let google = key("alice", "https://accounts.google.com");
    seed(&store, &google);
    forget_subject(&store, &google);
    for file in std::fs::read_dir(&config.store_dir).expect("dir").flatten() {
        std::fs::remove_file(file.path()).expect("remove record");
    }
    // WHEN: it disconnects
    let started = store.begin_disconnect(&google);
    // THEN: refused, rather than reported as nothing to disconnect
    assert!(started.is_err(), "{started:?}");
}

#[test]
fn revocation_material_survives_until_settle() {
    // GIVEN: a connected grant
    let (_root, config, store) = initialized();
    let google = key("alice", "https://accounts.google.com");
    seed(&store, &google);
    // WHEN: its disconnect starts
    let ticket = store
        .begin_disconnect(&google)
        .expect("begin")
        .expect("ticket");
    // THEN: the sealed record stays until settle, and is gone after it
    assert_eq!(records_of(&config.store_dir, &google), 1);
    assert!(matches!(
        store.lookup(&google).expect("lookup"),
        AccountLookup::Revoked(_)
    ));
    store.settle_disconnect(&ticket).expect("settle");
    assert_eq!(records_of(&config.store_dir, &google), 0);
}

#[test]
fn offer_captured_while_pending_is_refused_after_settle() {
    use crate::personal_accounts::consent::GuardedCommit;
    // GIVEN: alice's disconnect is pending when bob opens an offer
    let (_root, _config, store) = initialized();
    let google = key("alice", "https://accounts.google.com");
    let bob = key("bob", "https://accounts.google.com");
    seed(&store, &google);
    let ticket = store
        .begin_disconnect(&google)
        .expect("begin")
        .expect("ticket");
    let offer = store.capture_consent(&bob).expect("capture");
    // WHEN: the disconnect settles, then bob's redemption returns the subject
    store.settle_disconnect(&ticket).expect("settle");
    let outcome = store
        .commit_grant_if_unchanged(&bob, &offer, &record_for(SUB))
        .expect("answers");
    // THEN: refused, and a repeated settle still answers Settled
    assert_eq!(outcome, GuardedCommit::Fenced);
    assert_eq!(
        store.settle_disconnect(&ticket).expect("settle again"),
        super::SettleOutcome::Settled
    );
}

#[test]
fn reconsent_over_a_pending_revoke_keeps_its_record() {
    use crate::personal_accounts::consent::GuardedCommit;
    // GIVEN: alice's disconnect is pending, its revoke material on disk
    let (_root, config, store) = initialized();
    let google = key("alice", "https://accounts.google.com");
    seed(&store, &google);
    store
        .begin_disconnect(&google)
        .expect("begin")
        .expect("ticket");
    let retained = record_paths(&config.store_dir, &google);
    assert_eq!(retained.len(), 1, "the revoke keeps one record");
    // WHEN: she re-consents as another Google account, offered after begin
    let offer = store.capture_consent(&google).expect("capture");
    let outcome = store
        .commit_grant_if_unchanged(&google, &offer, &record_for("sub-5678"))
        .expect("answers");
    // THEN: refused, and the exact record the pending revoke posts survives
    assert_eq!(outcome, GuardedCommit::Fenced);
    assert!(retained[0].exists(), "the pending revoke lost its record");
}
