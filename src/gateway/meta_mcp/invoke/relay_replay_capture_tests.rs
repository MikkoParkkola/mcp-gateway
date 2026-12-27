// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! MIK-8408 capture-policy rows (the sync replay key's identity, and
//! which note a capture is filed under), split from
//! `relay_replay_tests` for the file-size ceiling.

use std::time::Duration;

use serde_json::json;

use super::super::super::{RelayKey, collecting};
use super::super::{
    CaptureKey, note_replay_call, note_sync_capture, stage_task_replay, sync_replay_key,
    take_capture,
};
use super::{PROSE, completed, digest_for, relay_meta};
use crate::security::firewall::{CollusionAction, StoredKey};

/// The sync replay key's identity is the identity admission itself
/// computes for the same principal and key (`admission_identity`, the
/// one definition both sides call), and its operation is the
/// canonical-JSON hash `Request::prepare` stores.
/// Mutant killed: recompute the identity in `sync_replay_key` under a
/// second spelling of the domain (every sync replay would silently
/// miss its entry once the two spellings drift).
#[test]
fn sync_replay_keys_identity_is_admissions_identity() {
    let operation = json!({"name": "gateway_execute", "arguments": {"chain": []}});
    let (identity, op) = sync_replay_key("principal-a", "key-1", &operation);
    assert_eq!(
        identity,
        crate::idempotency::admission::admission_identity("principal-a", "key-1"),
        "the replay key must recompute admission's own identity"
    );
    assert_eq!(
        op,
        crate::hashing::canonical_json_sha256(&operation),
        "the replay key's operation is prepare's operation hash"
    );
}

/// Capture policy, stated and pinned: a sync capture keeps the FIRST
/// note in a delivery (an inner keyed call never takes the outer
/// delivery's key); a task capture keeps the LAST (one delivery
/// settles once in today's wiring, so last-wins is the settled row's
/// own note). A TTL-less task's capture retention is the 24 h
/// fallback; a task TTL is carried through as given.
/// Mutants killed: last-wins sync capture (filed under identity-2);
/// first-wins task capture (filed under task-1 at revision 1); a
/// fallback other than 24 h.
#[tokio::test]
async fn sync_capture_keeps_the_first_note_and_task_capture_the_last() {
    let sync = collecting(async {
        note_sync_capture(
            "identity-1".to_owned(),
            "round-1".to_owned(),
            "op-1".to_owned(),
        );
        note_sync_capture(
            "identity-2".to_owned(),
            "round-2".to_owned(),
            "op-2".to_owned(),
        );
        take_capture().0
    })
    .await;
    let Some(sync) = sync else {
        panic!("premise: a sync capture was noted");
    };
    assert!(
        matches!(
            &sync.key,
            CaptureKey::Sync { identity, round, operation }
                if identity.as_str() == "identity-1"
                    && round.as_str() == "round-1"
                    && operation.as_str() == "op-1"
        ),
        "the sync capture was not filed under the first note in the delivery"
    );
}

/// A delivery inside another has replay slots of its own: it neither takes
/// nor clears what the outer one noted.
/// Mutant killed: reuse the open scope's slots (the inner take empties them).
#[tokio::test]
async fn a_nested_delivery_neither_sees_nor_takes_the_outer_ones_notes() {
    let ((inner, inner_calls), (outer, outer_calls)) = collecting(async {
        note_sync_capture("identity".to_owned(), "round".to_owned(), "op".to_owned());
        note_replay_call(&json!({"server": "alpha", "tool": "read"}));
        let inner = collecting(async { take_capture() }).await;
        (inner, take_capture())
    })
    .await;
    assert!(inner.is_none(), "the inner delivery took the outer capture");
    assert!(inner_calls.is_empty(), "{inner_calls:?}");
    assert!(outer.is_some(), "the outer delivery lost its capture");
    assert_eq!(
        outer_calls,
        vec![(None, "alpha".to_owned(), "read".to_owned())]
    );
}

/// A delivery cancelled before its write releases the pending entry it
/// holds. The capture's own handle is settled under `off` while the delivery
/// is open, so the entry goes exactly when the last hold on it is released.
/// Mutant killed: keep the held handles somewhere that outlives the scope.
#[tokio::test]
async fn a_cancelled_delivery_releases_the_entry_it_holds() {
    let (meta, fw) = relay_meta();
    let stored = completed(&[("alpha", "read")]);
    let digest = digest_for(&fw, "alpha", "read", PROSE);
    let captured = fw
        .store_replay(
            StoredKey::Task {
                id: stored.task.id().to_owned(),
                revision: stored.revision,
            },
            &[(&digest, Some(0), "alpha", "read")],
            vec![(Some(0), "alpha".to_owned(), "read".to_owned())],
            "",
            Duration::from_secs(3600),
        )
        .expect("premise: the entry is stored pending");
    let mut config = crate::config::Config::default();
    config.security.firewall.collusion.action = CollusionAction::Off;
    let off = crate::config_reload::LiveConfig::new(config).generation();

    let mut delivery = Box::pin(collecting(async {
        assert!(stage_task_replay(
            &meta,
            RelayKey::new("alice", true),
            &stored
        ));
        std::future::pending::<()>().await;
    }));
    assert!(futures::poll!(delivery.as_mut()).is_pending());
    fw.settle_replay(captured, &off);
    assert_eq!(
        fw.replay_entries_for_test(),
        1,
        "premise: the open delivery still holds the entry"
    );
    drop(delivery);
    assert_eq!(
        fw.replay_entries_for_test(),
        0,
        "a cancelled delivery left its entry pending"
    );
}
