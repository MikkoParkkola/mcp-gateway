// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Slice 5c store rows: the admit/consume split across a restart and the
//! journey grant commit under one acquisition (design §5.2, §6.2 step 11, §6.3).

use super::super::super::{AccountKey, GrantRecord, PersonalAccountStore, ProviderFamily};
use super::grant::{JourneyCommit, JourneyGrant};
use super::tests::{
    K1, T0, create, fresh, limits, on_disk, owner, refused, reload, request, sealed_grant, start,
};
use super::{ConsentExpectation, Consumed, JourneyReason, JourneyRefusal, JourneyStatus};
use crate::personal_accounts::consent::FenceCause;

fn alice() -> AccountKey {
    owner("alice", "google")
}

fn generation(store: &PersonalAccountStore) -> Option<String> {
    match ConsentExpectation::captured(&store.lookup(&alice()).unwrap()) {
        ConsentExpectation::Connected(version) => Some(version.generation),
        _ => None,
    }
}

fn grant(generation: &str) -> GrantRecord {
    GrantRecord {
        generation: generation.into(),
        ..sealed_grant()
    }
}

/// The journey grant commit for an account whose provider revokes per token.
fn commit_if(
    store: &PersonalAccountStore,
    now: impl Fn() -> Option<u64>,
    limits: &super::JourneyLimits,
    account: &AccountKey,
    expected: &ConsentExpectation,
    record: &GrantRecord,
    journey_id: &str,
) -> Result<JourneyCommit, super::JourneyError> {
    let committing = JourneyGrant {
        account,
        expected,
        record,
        family: ProviderFamily::Other,
    };
    store.commit_journey_grant_if(now, limits, &committing, journey_id)
}

/// Created, started, admitted and consumed: the state the exchange runs in.
fn consumed(store: &PersonalAccountStore, now: u64) -> Consumed {
    let limits = limits();
    let id = create(store, now, &limits, "alice");
    let secrets = start(store, now, &limits, &id, "alice");
    let (state, binding) = (secrets.state.as_str(), Some(secrets.binding.as_str()));
    let admitted = store
        .admit_callback(now + 1, &limits, state, binding)
        .unwrap();
    let key = alice();
    let consumed = store
        .consume_callback(now + 1, &limits, state, binding)
        .unwrap();
    // Everything the handler rebuilds the key from, and checks, comes back.
    assert_eq!(admitted.journey_id, consumed.journey_id);
    assert_eq!(admitted.owner_authority, key.principal_authority);
    assert_eq!(admitted.owner_subject, key.principal_subject);
    assert_eq!(admitted.account_id, key.backend_id);
    assert_eq!(admitted.issuer, key.oauth_issuer);
    assert_eq!(admitted.descriptor_revision, "0".repeat(64));
    assert_eq!(admitted.expected, ConsentExpectation::Absent);
    assert_eq!(admitted.return_path, "/settings/accounts");
    consumed
}

#[cfg(tp1)]
#[test]
fn t_c03d_admit_then_consume_is_durable_so_a_replay_after_restart_is_refused() {
    // GIVEN: admitted and consumed, then a crash before the exchange.
    let (_root, config, store) = fresh();
    let limits = limits();
    let id = create(&store, T0, &limits, "alice");
    let secrets = start(&store, T0, &limits, &id, "alice");
    let (state, binding) = (secrets.state.as_str(), Some(secrets.binding.as_str()));
    store
        .admit_callback(T0 + 1, &limits, state, binding)
        .unwrap();
    store
        .consume_callback(T0 + 1, &limits, state, binding)
        .unwrap();
    // WHEN: the store reopens and the same callback is replayed.
    let (config, store) = reload(store, &config, "k1", &[("k1", K1)]);
    let admit = store.admit_callback(T0 + 2, &limits, state, binding);
    let consume = store.consume_callback(T0 + 2, &limits, state, binding);
    // THEN: both refused as replays; no second consume reached the record.
    assert_eq!(refused(admit), JourneyRefusal::Replay);
    assert_eq!(refused(consume), JourneyRefusal::Replay);
    let record = &on_disk(&store, &config, &limits).journeys[&id];
    assert!(record.consumed && record.pkce_verifier.is_none());
    assert_eq!(record.status, JourneyStatus::Started);
    assert_eq!(record.replay_refusals, 2);
}

#[cfg(tp1)]
#[test]
fn a_consumed_journey_commits_its_grant_and_ends_connected_without_its_owner() {
    // GIVEN
    let (_root, config, store) = fresh();
    let limits = limits();
    let journey = consumed(&store, T0);
    // WHEN
    let outcome = commit_if(
        &store,
        || Some(T0 + 2),
        &limits,
        &alice(),
        &ConsentExpectation::Absent,
        &grant("11".repeat(16).as_str()),
        &journey.journey_id,
    );
    // THEN
    assert_eq!(outcome, Ok(JourneyCommit::Committed));
    assert_eq!(
        generation(&store).as_deref(),
        Some("11".repeat(16).as_str())
    );
    let record = &on_disk(&store, &config, &limits).journeys[&journey.journey_id];
    assert_eq!(record.status, JourneyStatus::Connected);
    assert!(record.owner_authority.is_none() && record.owner_subject.is_none());
}

#[cfg(tp1)]
#[test]
fn t_c05b_a_stale_journey_is_fenced_by_a_newer_generation_and_does_not_overwrite() {
    // GIVEN: an older journey consumed against `Absent`, then a newer grant.
    let (_root, config, store) = fresh();
    let limits = limits();
    let older = consumed(&store, T0);
    let newer = grant(&"22".repeat(16));
    store
        .commit_grant_if_unchanged(&alice(), &ConsentExpectation::Absent, &newer, None)
        .unwrap();
    // WHEN: the older journey's callback commits.
    let outcome = commit_if(
        &store,
        || Some(T0 + 2),
        &limits,
        &alice(),
        &ConsentExpectation::Absent,
        &grant(&"11".repeat(16)),
        &older.journey_id,
    );
    // THEN: fenced by a change, not a disconnect; the newer generation
    // survives; the journey ends failed.
    assert_eq!(outcome, Ok(JourneyCommit::Fenced(FenceCause::Changed)));
    assert_eq!(generation(&store), Some("22".repeat(16)));
    let record = &on_disk(&store, &config, &limits).journeys[&older.journey_id];
    assert_eq!(
        (record.status, record.reason),
        (JourneyStatus::Failed, Some(JourneyReason::SupersededGrant))
    );
}

/// A disconnect while the journey was at the provider is the one fence the
/// callback answers by revoking the fresh tokens, so it is told apart.
#[cfg(tp1)]
#[test]
fn a_journey_fenced_by_a_disconnect_reports_the_disconnect() {
    // GIVEN: a journey consumed against `Absent`, then a grant and its revoke.
    let (_root, _config, store) = fresh();
    let limits = limits();
    let journey = consumed(&store, T0);
    store
        .commit_grant_if_unchanged(
            &alice(),
            &ConsentExpectation::Absent,
            &grant(&"22".repeat(16)),
            None,
        )
        .unwrap();
    store.revoke(&alice()).unwrap();
    // WHEN: the journey's callback commits.
    let outcome = commit_if(
        &store,
        || Some(T0 + 2),
        &limits,
        &alice(),
        &ConsentExpectation::Absent,
        &grant(&"11".repeat(16)),
        &journey.journey_id,
    );
    // THEN
    assert_eq!(outcome, Ok(JourneyCommit::Fenced(FenceCause::Disconnected)));
    assert_eq!(generation(&store), None, "the account stays revoked");
}

#[cfg(tp1)]
#[test]
fn a_journey_swept_or_owned_by_another_is_gone_and_commits_nothing() {
    // GIVEN: one journey expired by the sweep, one committed by a stranger.
    let (_root, config, store) = fresh();
    let limits = limits();
    let swept = consumed(&store, T0);
    let late = T0 + super::CALLBACK_WINDOW + 1;
    let mallory = owner("mallory", "google");
    let expected = ConsentExpectation::Absent;
    let record = grant(&"11".repeat(16));
    // WHEN
    let stranger = commit_if(
        &store,
        || Some(T0 + 2),
        &limits,
        &mallory,
        &expected,
        &record,
        &swept.journey_id,
    );
    let expired = commit_if(
        &store,
        || Some(late),
        &limits,
        &alice(),
        &expected,
        &record,
        &swept.journey_id,
    );
    // THEN
    assert_eq!(stranger, Ok(JourneyCommit::JourneyGone));
    assert_eq!(expired, Ok(JourneyCommit::JourneyGone));
    assert_eq!(generation(&store), None);
    let on_disk = &on_disk(&store, &config, &limits).journeys[&swept.journey_id];
    assert_eq!(on_disk.status, JourneyStatus::Expired, "never resurrected");
}

#[cfg(tp1)]
#[test]
fn t_r2_1_a_journeys_write_failure_after_the_grant_poisons_only_the_journey_slot() {
    use crate::personal_accounts::faults::{Boundary, arm};
    // GIVEN
    let (_root, _config, store) = fresh();
    let limits = limits();
    let journey = consumed(&store, T0);
    let fault = arm(Boundary::JourneysParentSync);
    // WHEN
    let outcome = commit_if(
        &store,
        || Some(T0 + 2),
        &limits,
        &alice(),
        &ConsentExpectation::Absent,
        &grant(&"11".repeat(16)),
        &journey.journey_id,
    );
    // THEN: the grant is durable and readable; the next journey read heals
    // the slot from the renamed file, which already records the connection.
    assert!(fault.fired());
    assert_eq!(outcome, Ok(JourneyCommit::CommittedStatusUnavailable));
    assert_eq!(generation(&store), Some("11".repeat(16)));
    let status = store.journey_status(T0 + 3, &limits, &journey.journey_id);
    assert_eq!(status.map(|view| view.status), Ok(JourneyStatus::Connected));
}

/// A consumed journey for alice over whatever her account holds now: its id
/// and the expectation it captured.
fn reconnecting(store: &PersonalAccountStore, now: u64) -> (String, ConsentExpectation) {
    let limits = limits();
    // The journey captures what the account holds now, as the router does.
    let mut ask = request("alice", "google");
    ask.expected = ConsentExpectation::captured(&store.lookup(&alice()).unwrap());
    let id = store.create_journey(now, &limits, ask).unwrap();
    let secrets = start(store, now, &limits, &id, "alice");
    let (state, binding) = (secrets.state.as_str(), Some(secrets.binding.as_str()));
    let admitted = store
        .admit_callback(now + 1, &limits, state, binding)
        .unwrap();
    store
        .consume_callback(now + 1, &limits, state, binding)
        .unwrap();
    (admitted.journey_id, admitted.expected)
}

/// A grant whose ID token verified as Google account `sub`.
fn verified(generation: &str, sub: &str) -> GrantRecord {
    GrantRecord {
        provider_account_id: Some(sub.into()),
        ..grant(generation)
    }
}

fn commit_at(
    store: &PersonalAccountStore,
    journey: &(String, ConsentExpectation),
    record: &GrantRecord,
    at: u64,
) -> Result<JourneyCommit, super::JourneyError> {
    let (id, expected) = journey;
    commit_if(
        &store,
        || Some(at),
        &limits(),
        &alice(),
        expected,
        record,
        id,
    )
}

/// A reconnect whose live grant the store cannot read is a storage failure,
/// never a first connect: the account check refuses instead of trusting.
#[cfg(tp1)]
#[test]
fn a_reconnect_over_a_grant_the_store_cannot_read_publishes_nothing() {
    // GIVEN: alice's grant names a Google account and awaits a reconnect,
    // and its sealed record no longer authenticates
    let (_root, config, store) = fresh();
    let first = verified(&"11".repeat(16), "sub-a");
    store.commit_grant(&alice(), &first).unwrap();
    store
        .mark_reconnect_required(&alice(), &"1".repeat(64))
        .unwrap();
    let journey = reconnecting(&store, T0);
    for entry in std::fs::read_dir(&config.store_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|suffix| suffix == "json") {
            std::fs::write(&path, b"{\"schema_version\":\"tampered\"}").unwrap();
        }
    }
    // WHEN: a reconnect verified as another Google account commits
    let other = verified(&"22".repeat(16), "sub-b");
    let outcome = commit_at(&store, &journey, &other, T0 + 2);
    // THEN
    assert!(
        !matches!(
            outcome,
            Ok(JourneyCommit::Committed | JourneyCommit::CommittedStatusUnavailable)
        ),
        "an unreadable grant was trusted as absent: {outcome:?}"
    );
}

/// The owner-approved trust-once rule: a grant stored before accounts were
/// recorded adopts the first verified account, and holds it from then on.
#[cfg(tp1)]
#[test]
fn a_grant_with_no_stored_account_adopts_the_first_verified_one_then_holds_it() {
    // GIVEN: a connected grant that names no Google account
    let (_root, _config, store) = fresh();
    store
        .commit_grant(&alice(), &grant(&"11".repeat(16)))
        .unwrap();
    // WHEN: two reconnects, as two different accounts
    let first = reconnecting(&store, T0);
    let adopted = commit_at(&store, &first, &verified(&"22".repeat(16), "sub-a"), T0 + 2);
    let second = reconnecting(&store, T0 + 3);
    let other = commit_at(
        &store,
        &second,
        &verified(&"33".repeat(16), "sub-b"),
        T0 + 5,
    );
    // THEN
    assert_eq!(adopted, Ok(JourneyCommit::Committed));
    assert_eq!(other, Ok(JourneyCommit::AccountMismatch));
    assert_eq!(generation(&store), Some("22".repeat(16)));
}

/// A clock that cannot be read right before publishing cannot judge the
/// deadline: the commit refuses as storage unavailable and publishes nothing.
#[cfg(tp1)]
#[test]
fn a_commit_whose_clock_fails_before_publishing_publishes_nothing() {
    // GIVEN: a consumed journey, and a clock that answers only its first read
    let (_root, config, store) = fresh();
    let limits = limits();
    let journey = consumed(&store, T0);
    let reads = std::cell::Cell::new(0_u32);
    let clock = || {
        reads.set(reads.get() + 1);
        (reads.get() == 1).then_some(T0 + 2)
    };
    // WHEN
    let outcome = commit_if(
        &store,
        clock,
        &limits,
        &alice(),
        &ConsentExpectation::Absent,
        &verified(&"11".repeat(16), "sub-a"),
        &journey.journey_id,
    );
    // THEN
    assert!(outcome.is_err(), "{outcome:?}");
    assert_eq!(generation(&store), None);
    let record = &on_disk(&store, &config, &limits).journeys[&journey.journey_id];
    assert_eq!(record.status, JourneyStatus::Failed);
    assert_eq!(record.reason, Some(JourneyReason::StorageUnavailable));
}
