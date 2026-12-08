// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The unrecorded mark's one invariant, in memory: every ending is inserted marked, in the hold that inserts it,
//! whatever the admission; only a view taken while the leader anchors its tree clears it; from the return on, a
//! marked ending is neither pruned before a pass reads it nor dropped from `unvisited` by settle.
use super::*;

/// An ending published once the return armed its snapshots is marked in the very hold that inserts it, so a pass
/// that copies the list never sees it unmarked. Sabotage: the mark set after the insert -> red.
#[test]
fn r_unrecorded_an_ending_published_at_the_return_is_inserted_marked() {
    let mut published = Published::default();
    published.begin_return(Instant::now() + Duration::from_secs(10));
    let (end, admission) = published.publish(pid(1501));
    assert_eq!(admission, Admission::Open, "premise: admission still open");
    assert!(end.lock().expect("lock").unrecorded, "inserted unmarked");
}

/// A marked ending reaped once the return began stays in the list K copies, and R names it `unvisited` even after
/// settle reads it reaped. Sabotage: prune drops every reaped entry, or settle clears its `unvisited` -> red.
#[test]
fn r_unrecorded_a_reaped_marked_ending_after_the_return_stays_in_r() {
    let mut published = Published::default();
    published.begin_return(Instant::now() + Duration::from_secs(10));
    let (end, _) = published.publish(pid(1503));
    published.landed(&end);
    {
        let mut end = end.lock().expect("lock");
        end.unrecorded = true;
        end.state = EndState::Reaped;
    }
    let copy = published.take_copy(Admission::Finalized);
    let in_copy: Vec<i32> = copy.iter().map(|(p, _)| raw(*p)).collect();
    assert_eq!(in_copy, [1503], "pruned before a pass read it");
    let fake = Fake::new();
    let mut report = kill_published(&copy, &fake, fake.far_deadline());
    report.settle(&copy);
    assert_eq!(
        raws(&report.unvisited),
        [1503],
        "settle dropped it: {report:?}"
    );
}

/// Settle alone, on an empty report, names a retained reaped ending that is still marked: no pass has to have
/// read it. Sabotage: settle reads the mark only from the passes' lists -> red.
#[test]
fn r_unrecorded_settle_alone_names_a_retained_marked_ending() {
    let e = end(1504, EndState::Reaped);
    e.lock().expect("lock").unrecorded = true;
    let mut report = Report::default();
    report.settle(&[(pid(1504), Arc::clone(&e))]);
    assert_eq!(raws(&report.unvisited), [1504], "{report:?}");
}

/// Before any return, reaped entries are pruned, marked or not: the list stays bounded however many handovers a
/// long-lived gateway makes. (A crashed backend reaped before any stop goes unreported, as before.)
#[test]
fn r_unrecorded_pre_return_pruning_stays_bounded() {
    let mut published = Published::default();
    for n in 0..200 {
        let (end, _) = published.publish(pid(2000 + n));
        published.landed(&end);
        end.lock().expect("lock").state = EndState::Reaped;
    }
    assert!(
        published.entries.len() <= 32,
        "the list grew to {}",
        published.entries.len()
    );
}

/// A handover admitted after K's copy (Finalized) is marked too: its leader may exit before any snapshot.
/// Sabotage: only Open handovers with a snapshot bound are marked -> red.
#[test]
fn r_unrecorded_a_finalized_handover_is_inserted_marked() {
    let mut published = Published::default();
    let _ = published.take_copy(Admission::Finalized);
    let (end, admission) = published.publish(pid(1502));
    assert_eq!(admission, Admission::Finalized, "premise: after K's copy");
    assert!(end.lock().expect("lock").unrecorded, "inserted unmarked");
}
