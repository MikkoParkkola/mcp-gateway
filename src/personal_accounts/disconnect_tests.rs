// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Disconnect by provider subject: every holder revoked in one write, a fence
//! no offer can cross, and a settle that turns the revocations into reconnects.

use super::super::generation_tests::{alice, grant, initialized};
use super::{DisconnectTicket, SettleOutcome};
use crate::personal_accounts::consent::GuardedCommit;
use crate::personal_accounts::service::PriorGrant;
use crate::personal_accounts::{
    AccountKey, AccountLookup, ConsentExpectation, GrantRecord, PersonalAccountStore,
};

const SHARED: &str = "google-subject-shared";
const OTHER: &str = "google-subject-other";

fn principal(name: &str) -> AccountKey {
    let mut account = alice();
    account.principal_subject = name.into();
    account
}

fn holding(subject: &str) -> GrantRecord {
    let mut record = grant(subject);
    record.provider_account_id = Some(subject.into());
    record
}

fn connect(store: &PersonalAccountStore, name: &str, subject: &str) {
    store
        .commit_grant(&principal(name), &holding(subject))
        .expect("seed a grant");
}

fn capture(store: &PersonalAccountStore, name: &str) -> ConsentExpectation {
    store
        .capture_consent(&principal(name))
        .expect("capture an offer")
}

fn publish(
    store: &PersonalAccountStore,
    name: &str,
    offer: &ConsentExpectation,
    subject: &str,
) -> GuardedCommit {
    store
        .commit_grant_if_unchanged(&principal(name), offer, &holding(subject))
        .expect("a guarded commit answers, it does not fail")
}

fn disconnect(store: &PersonalAccountStore, name: &str) -> DisconnectTicket {
    store
        .begin_disconnect(&principal(name))
        .expect("begin a disconnect")
        .expect("a grant with a subject yields a ticket")
}

fn is_revoked(store: &PersonalAccountStore, name: &str) -> bool {
    matches!(
        store.lookup(&principal(name)).expect("lookup"),
        AccountLookup::Revoked(_)
    )
}

#[test]
fn publish_refused_after_disconnect_completes() {
    // GIVEN: alice holds the shared subject; bob opens a first-time offer
    let (_root, _config, store) = initialized();
    connect(&store, "alice", SHARED);
    let offer = capture(&store, "bob");
    // WHEN: alice's disconnect starts and settles, then bob's redemption
    // returns the same subject
    let ticket = disconnect(&store, "alice");
    assert_eq!(
        store.settle_disconnect(&ticket).expect("settle"),
        SettleOutcome::Settled
    );
    // THEN: bob's own state never moved, yet the subject's sequence refuses him
    assert!(offer.account_unchanged(&capture(&store, "bob")));
    assert_eq!(
        publish(&store, "bob", &offer, SHARED),
        GuardedCommit::Fenced
    );
    assert_eq!(
        store.lookup(&principal("bob")).expect("lookup"),
        AccountLookup::Absent
    );
}

#[test]
fn unrelated_subject_disconnect_does_not_refuse() {
    // GIVEN: alice holds the shared subject; bob opens an offer
    let (_root, _config, store) = initialized();
    connect(&store, "alice", SHARED);
    let offer = capture(&store, "bob");
    // WHEN: alice disconnects, and bob's redemption returns a different subject
    let ticket = disconnect(&store, "alice");
    store.settle_disconnect(&ticket).expect("settle");
    // THEN: bob publishes; one user's disconnect does not refuse every offer
    assert_eq!(
        publish(&store, "bob", &offer, OTHER),
        GuardedCommit::Committed
    );
}

#[test]
fn publish_refused_while_disconnect_pending() {
    // GIVEN: alice's disconnect has started and not settled
    let (_root, _config, store) = initialized();
    connect(&store, "alice", SHARED);
    disconnect(&store, "alice");
    // WHEN: bob opens an offer AFTER the fence moved, and it returns the subject
    let offer = capture(&store, "bob");
    // THEN: the pending fence alone refuses it
    assert_eq!(
        publish(&store, "bob", &offer, SHARED),
        GuardedCommit::Fenced
    );
}

#[test]
fn disconnect_revokes_every_grant_holding_the_subject() {
    // GIVEN: alice and carol share a subject; dave holds another
    let (_root, _config, store) = initialized();
    connect(&store, "alice", SHARED);
    connect(&store, "carol", SHARED);
    connect(&store, "dave", OTHER);
    // WHEN: alice disconnects
    disconnect(&store, "alice");
    // THEN: both holders are revoked, the other subject is untouched
    assert!(is_revoked(&store, "alice") && is_revoked(&store, "carol"));
    assert!(matches!(
        store.lookup(&principal("dave")).expect("lookup"),
        AccountLookup::Connected(_)
    ));
}

#[test]
fn pending_fence_and_revocations_survive_reopen() {
    // GIVEN: a started, unsettled disconnect
    let (_root, config, store) = initialized();
    connect(&store, "alice", SHARED);
    disconnect(&store, "alice");
    // WHEN: the store restarts
    drop(store);
    let store = PersonalAccountStore::open(config).expect("reopen");
    // THEN: the revocation and the fence were reloaded before any callback
    assert!(is_revoked(&store, "alice"));
    let offer = capture(&store, "bob");
    assert_eq!(
        publish(&store, "bob", &offer, SHARED),
        GuardedCommit::Fenced
    );
}

#[test]
fn settle_turns_revoked_into_reconnect_required() {
    // GIVEN: alice and carol share a subject and alice disconnects
    let (_root, _config, store) = initialized();
    connect(&store, "alice", SHARED);
    connect(&store, "carol", SHARED);
    let first = disconnect(&store, "alice");
    // WHEN: a second disconnect supersedes the first ticket, which settles late
    let second = disconnect(&store, "carol");
    assert_eq!(
        store.settle_disconnect(&first).expect("stale settle"),
        SettleOutcome::Superseded
    );
    // THEN: the stale settle changed nothing; the current one settles both
    assert!(is_revoked(&store, "alice") && is_revoked(&store, "carol"));
    assert_eq!(
        store.settle_disconnect(&second).expect("settle"),
        SettleOutcome::Settled
    );
    for name in ["alice", "carol"] {
        assert!(matches!(
            capture(&store, name).prior,
            PriorGrant::ReconnectRequired(_)
        ));
    }
}

#[test]
fn google_grant_without_subject_is_refused() {
    // GIVEN: a first-time Google offer whose record lost its subject
    let (_root, _config, store) = initialized();
    let offer = capture(&store, "bob");
    let mut record = holding(SHARED);
    record.provider_account_id = None;
    // WHEN: it publishes
    let outcome = store
        .commit_grant_if_unchanged(&principal("bob"), &offer, &record)
        .expect("a guarded commit answers");
    // THEN: refused, so a dropped subject cannot step around a disconnect
    assert_eq!(outcome, GuardedCommit::Fenced);
    assert_eq!(
        store.lookup(&principal("bob")).expect("lookup"),
        AccountLookup::Absent
    );
}

#[test]
fn other_issuer_grant_without_subject_is_refused() {
    // GIVEN: an offer for an account at an issuer other than Google
    let (_root, _config, store) = initialized();
    let mut account = principal("bob");
    account.oauth_issuer = "https://login.example".into();
    let offer = store.capture_consent(&account).expect("capture");
    let mut record = holding(SHARED);
    record.provider_account_id = None;
    // WHEN: it publishes
    let outcome = store
        .commit_grant_if_unchanged(&account, &offer, &record)
        .expect("a guarded commit answers");
    // THEN: no issuer is exempt; a subject-less grant never lands
    assert_eq!(
        outcome,
        GuardedCommit::Fenced,
        "a non-Google grant without a subject must not publish"
    );
    assert_eq!(
        store.lookup(&account).expect("lookup"),
        AccountLookup::Absent
    );
}

#[test]
fn offer_over_revoked_is_refused_after_settle() {
    // GIVEN: alice re-consents while her disconnect is pending
    let (_root, _config, store) = initialized();
    connect(&store, "alice", SHARED);
    let ticket = disconnect(&store, "alice");
    let offer = capture(&store, "alice");
    // WHEN: the fence settles before her offer publishes with a new subject
    store.settle_disconnect(&ticket).expect("settle");
    // THEN: the settle moved her own state, so the offer is refused
    assert_eq!(
        publish(&store, "alice", &offer, OTHER),
        GuardedCommit::Fenced
    );
}
