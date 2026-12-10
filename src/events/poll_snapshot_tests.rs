// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/poll` reads one ring snapshot per request, fails rather than
//! guess, and audits what its look-ahead withholds.

use serde_json::json;

use super::tests::{HOOK, alice, poller};

// One poll takes one ring snapshot, also when it reads past withheld ones.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn one_poll_takes_one_snapshot_reading_past_withheld() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, _log) = super::tests::guarded(dir.path());
    let cursor = super::tests::after_acme(&p).await;
    for (n, repo) in [(1, "other"), (2, "other"), (3, "acme")] {
        p.emit(HOOK, json!({"n": n, "repo": repo})).await;
    }
    let before = p.hub.tap_snapshots();
    let params = json!({"name": HOOK, "cursor": cursor, "maxEvents": 1});
    let page = p.ok(&alice(), params).await;
    assert_eq!(super::tests::ns(&page), [3]);
    assert_eq!(p.hub.tap_snapshots() - before, 1, "one snapshot");
}

// A maxAgeMs restart judges what it skipped on the snapshot whose head it
// returns: one snapshot.
#[tokio::test]
async fn a_max_age_restart_takes_one_snapshot() {
    let p = poller();
    let cursor = p.start(&alice()).await;
    p.emit(HOOK, json!({"n": 0})).await;
    let before = p.hub.tap_snapshots();
    let params = json!({"name": HOOK, "cursor": cursor, "maxAgeMs": 0});
    let page = p.ok(&alice(), params).await;
    assert_eq!(page["truncated"], json!(true));
    assert_eq!(p.hub.tap_snapshots() - before, 1, "one snapshot");
}

// An unreadable clock fails the poll, retryably and with no cursor, with or
// without maxAgeMs: it never restarts at the head or answers an empty page.
#[tokio::test]
async fn an_unreadable_clock_fails_the_poll_without_a_cursor() {
    let p = poller();
    let cursor = p.start(&alice()).await;
    p.emit(HOOK, json!({"n": 0})).await;
    let _clock = crate::clock::test_clock::before_epoch();
    for params in [
        json!({"name": HOOK, "cursor": cursor}),
        json!({"name": HOOK, "cursor": cursor, "maxAgeMs": 0}),
    ] {
        let answer = p.call(&alice(), params.clone()).await;
        let error = answer.expect_err("no page");
        assert!(error.is_clock_unreadable(), "{params}: {error:?}");
    }
}

// A cursor that cannot be sealed is never handed out: the poll fails.
#[tokio::test]
async fn a_failed_seal_fails_the_poll() {
    let p = poller();
    let cursor = p.start(&alice()).await;
    p.emit(HOOK, json!({"n": 0})).await;
    p.hub.tap_fail_seals(true);
    let answer = p
        .call(&alice(), json!({"name": HOOK, "cursor": cursor}))
        .await;
    assert!(answer.is_err(), "no empty cursor: {answer:?}");
}

// The maxAgeMs look-ahead audits an occurrence it withholds, and an audit
// it cannot write fails the poll closed.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn a_withheld_look_ahead_is_audited_and_fails_closed() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, log) = super::tests::guarded(dir.path());
    let cursor = super::tests::after_acme(&p).await;
    p.emit(HOOK, json!({"n": 1, "repo": "other"})).await;
    p.emit(HOOK, json!({"n": 2, "repo": "acme"})).await;
    let audit = || std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
    let blocked = audit().matches("\"blocked\"").count();
    let params = json!({"name": HOOK, "cursor": cursor, "maxAgeMs": 0});
    log.set_append_failure_for_test(true);
    assert!(
        p.call(&alice(), params.clone()).await.is_err(),
        "unrecorded"
    );
    log.set_append_failure_for_test(false);
    let page = p.ok(&alice(), params).await;
    assert_eq!(page["truncated"], json!(true), "n = 2 was skipped");
    assert!(
        audit().matches("\"blocked\"").count() > blocked,
        "n = 1 audited"
    );
}

// Under a judging guard, an occurrence whose pre-redaction reads were not
// taken is withheld, its refusal audited as unattributable; an audit it
// cannot write fails the poll closed.
#[cfg(feature = "firewall")]
#[tokio::test]
async fn an_unattributed_occurrence_is_withheld_and_audited() {
    let dir = crate::test_dir_keep::kept_tempdir();
    let (p, log) = super::tests::guarded(dir.path());
    let services = std::sync::Arc::clone(p.hub.runtime.services.get().expect("services"));
    let body = json!({"eventId": "evt_u", "name": HOOK, "data": {"repo": "acme"}});
    let tapped = crate::events::tap::Tapped {
        body: serde_json::to_vec(&body).expect("body"),
        cursor: "c".into(),
        attribution: None,
        attribution_keys: services.attribution_keys(),
    };
    let audit = || std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap_or_default();
    log.set_append_failure_for_test(true);
    let failed = super::admitted(&services, Some("k-alice"), &tapped).await;
    assert!(failed.is_err(), "unrecorded fails closed");
    log.set_append_failure_for_test(false);
    let verdict = super::admitted(&services, Some("k-alice"), &tapped).await;
    assert!(verdict.expect("recorded").is_none(), "withheld");
    assert!(audit().contains("unattributable"), "audited: {}", audit());
}
