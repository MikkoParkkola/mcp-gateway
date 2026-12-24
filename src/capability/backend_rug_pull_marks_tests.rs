// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The changed-file check clears only the mark it judged: a record marked
//! again while the check is between its re-read and its clear survives, even
//! when the new mark is of the very same bytes.

use std::sync::mpsc::Receiver;
use std::time::Duration;

use super::op_gate::{self, Gate, Step};
use super::verify_fixture_tests::{Fx, cap_yaml};

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime")
}

fn wait(arrived: &Receiver<()>, what: &str) {
    arrived
        .recv_timeout(Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("{what}"));
}

/// Whether a record of `a.yaml` is stored.
fn recorded(backend: &super::CapabilityBackend) -> bool {
    backend
        .rug_pull_records()
        .iter()
        .any(|record| record.file.ends_with("a.yaml"))
}

/// The bytes the lock approves.
fn good() -> String {
    cap_yaml("foo", "the reviewed text")
}

/// One root whose `a.yaml` the lock approves as [`good`]. The file was edited
/// to `changed` and reloaded, so the load marked it, and then put back, so
/// the next check would clear that mark.
fn marked_then_put_back(changed: &str) -> (Fx, super::CapabilityBackend) {
    let fx = Fx::new(1);
    let backend = fx.backend();
    let reviewed = good();
    fx.lock(&[(0, "a.yaml", &reviewed, "foo")]);
    fx.write(0, "a.yaml", changed);
    runtime().block_on(backend.reload()).expect("loads");
    assert!(recorded(&backend), "the load marked the changed bytes");
    fx.write(0, "a.yaml", &reviewed);
    (fx, backend)
}

/// One check held at `step`; `between` runs while it is held. Returns the
/// record of each change the check listed, and each file it left unjudged
/// with the reason shown.
fn check_holding(
    backend: &super::CapabilityBackend,
    step: Step,
    between: impl FnOnce(),
) -> (Vec<super::RugPullRecord>, Vec<(String, &'static str)>) {
    let (gate, arrived, release) = Gate::open(step);
    std::thread::scope(|scope| {
        let checking = scope.spawn(|| {
            op_gate::arm_quiet(vec![gate]);
            let pass = backend.current_mismatches();
            let listed = pass.changes.into_iter().map(|(record, _, _)| record);
            let unjudged = pass.unreadable.into_iter();
            let unjudged = unjudged.map(|(record, fault)| (record.file, fault.reason().as_str()));
            (listed.collect(), unjudged.collect())
        });
        wait(&arrived, "the check reaches its step");
        between();
        release.send(()).expect("the check is waiting");
        checking.join().expect("the check ends")
    })
}

/// The check re-read the restored bytes and is about to clear. Meanwhile the
/// file is edited to the same changed bytes again and a reload marks it anew.
/// That new mark is of the same bytes, so only its counter tells it apart
/// from the one judged: it must survive, the held check itself shows the file
/// as one to look at again, and the next check lists the change.
#[test]
fn a_mark_of_the_same_bytes_made_before_the_clear_survives_it() {
    let changed = cap_yaml("foo", "changed text");
    let (fx, backend) = marked_then_put_back(&changed);
    let (_, unjudged) = check_holding(&backend, Step::TickClear, || {
        fx.write(0, "a.yaml", &changed);
        runtime().block_on(backend.reload()).expect("reloads");
    });
    let reasons: Vec<&str> = unjudged.iter().map(|(_, why)| *why).collect();
    assert_eq!(reasons, vec!["changed_while_checked"], "shown, not dropped");
    assert!(recorded(&backend), "the newer mark is kept");
    assert_eq!(
        backend.current_mismatches().changes.len(),
        1,
        "and the change is listed"
    );
}

/// The file cannot be read, so the check leaves its record unjudged. A newer
/// record is made before the check settles: the held check shows that one as
/// changed while checked, not the older one as unreadable.
#[cfg(unix)]
#[test]
fn an_unreadable_pass_overtaken_by_a_newer_mark_shows_the_newer_one() {
    use std::os::unix::fs::PermissionsExt as _;
    let (fx, backend) = marked_then_put_back(&cap_yaml("foo", "changed text"));
    let file = fx.roots[0].path().join("a.yaml");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).expect("shut");
    let stored = backend.rug_pull_records();
    let stored = stored.into_iter().find(|r| r.file.ends_with("a.yaml"));
    let stored = stored.expect("a record of the file");
    let (_, unjudged) = check_holding(&backend, Step::TickClear, || {
        backend.mark_rug_pull(stored);
    });
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("open");
    let reasons: Vec<&str> = unjudged.iter().map(|(_, why)| *why).collect();
    assert_eq!(reasons, vec!["changed_while_checked"], "the newer record");
}

/// The same race with other bytes: the new mark differs in its digest too.
#[test]
fn a_mark_of_other_bytes_made_before_the_clear_survives_it() {
    let (fx, backend) = marked_then_put_back(&cap_yaml("foo", "changed text"));
    check_holding(&backend, Step::TickClear, || {
        fx.write(0, "a.yaml", &cap_yaml("foo", "changed once more"));
        runtime().block_on(backend.reload()).expect("reloads");
    });
    assert!(recorded(&backend), "the newer mark is kept");
}

/// The check read its records, then the lock changes and a reload marks the
/// file under the newer lock before the check reads the locks. The check
/// judges by locks at least as new as its records, so both refuse the file:
/// it clears nothing, keeps nothing as the old lock judged it, and leaves the
/// newer mark, made under the newer lock, for the next pass.
#[test]
fn a_mark_under_a_newer_lock_is_not_cleared_by_a_check_that_began_before_it() {
    let (fx, backend) = marked_then_put_back(&cap_yaml("foo", "changed text"));
    let digest = |backend: &super::CapabilityBackend| {
        let lock = backend.lock_in_force().expect("a lock in force");
        lock.digest().to_owned()
    };
    let older = digest(&backend);
    let (listed, unjudged) = check_holding(&backend, Step::TickRecords, || {
        fx.lock(&[(0, "a.yaml", &cap_yaml("foo", "a later review"), "foo")]);
        runtime().block_on(backend.reload()).expect("reloads");
    });
    let newer = digest(&backend);
    assert_ne!(newer, older, "the lock did change");
    let stored = backend.rug_pull_records();
    let stored = stored.iter().find(|r| r.file.ends_with("a.yaml"));
    let stored = stored.expect("the mark under the newer lock is kept");
    assert_eq!(stored.lock_digest, newer, "made under the newer lock");
    assert!(listed.is_empty(), "none listed as the old lock saw it");
    let reasons: Vec<&str> = unjudged.iter().map(|(_, why)| *why).collect();
    assert_eq!(reasons, vec!["changed_while_checked"], "for the next pass");
}

/// The lock in force refuses the changed bytes and the disk lock approves
/// them, so the check keeps the item as last judged. A newer record of the
/// file is made while the check is about to list it: the check does not list
/// the older one, it leaves the file unjudged for this pass.
#[test]
fn a_kept_item_overtaken_by_a_newer_mark_is_left_to_the_next_pass() {
    let fx = Fx::new(1);
    let backend = fx.backend();
    let changed = cap_yaml("foo", "changed text");
    fx.lock(&[(0, "a.yaml", &good(), "foo")]);
    fx.write(0, "a.yaml", &changed);
    runtime().block_on(backend.reload()).expect("loads");
    fx.lock(&[(0, "a.yaml", &changed, "foo")]);
    let stored = backend.rug_pull_records();
    let stored = stored.into_iter().find(|r| r.file.ends_with("a.yaml"));
    let stored = stored.expect("the load marked the changed bytes");
    let (listed, unjudged) = check_holding(&backend, Step::TickClear, || {
        backend.mark_rug_pull(stored);
    });
    assert!(listed.is_empty(), "the older record is not listed");
    let reasons: Vec<&str> = unjudged.iter().map(|(_, why)| *why).collect();
    assert_eq!(reasons, vec!["changed_while_checked"], "unjudged this pass");
}

/// The check found the file refused by both locks and is about to store its
/// rebuilt record. Meanwhile the file is edited again and a reload marks the
/// newer bytes. The rebuild writes nothing, and the check does not list the
/// newer mark with the older bytes it read: it leaves the file unjudged for
/// this pass, and the next pass judges the newer bytes.
#[test]
fn a_rebuild_overtaken_by_a_newer_mark_leaves_it_to_the_next_pass() {
    let fx = Fx::new(1);
    let backend = fx.backend();
    fx.lock(&[(0, "a.yaml", &good(), "foo")]);
    fx.write(0, "a.yaml", &cap_yaml("foo", "changed text"));
    runtime().block_on(backend.reload()).expect("loads");
    let newest = cap_yaml("foo", "changed once more");
    let (listed, unjudged) = check_holding(&backend, Step::TickClear, || {
        fx.write(0, "a.yaml", &newest);
        runtime().block_on(backend.reload()).expect("reloads");
    });
    assert!(listed.is_empty(), "not listed with the older bytes");
    let reasons: Vec<&str> = unjudged.iter().map(|(_, why)| *why).collect();
    assert_eq!(reasons, vec!["changed_while_checked"], "unjudged this pass");
    let next = backend.current_mismatches().changes;
    let contents: Vec<&str> = next.iter().map(|(_, text, _)| text.as_str()).collect();
    assert_eq!(contents, vec![newest.as_str()], "the next pass reads them");
}
