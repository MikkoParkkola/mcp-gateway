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

/// One check held at `step`; `between` runs while it is held.
fn check_holding(backend: &super::CapabilityBackend, step: Step, between: impl FnOnce()) {
    let (gate, arrived, release) = Gate::open(step);
    std::thread::scope(|scope| {
        let checking = scope.spawn(|| {
            op_gate::arm_quiet(vec![gate]);
            let _ = backend.current_mismatches();
        });
        wait(&arrived, "the check reaches its step");
        between();
        release.send(()).expect("the check is waiting");
        checking.join().expect("the check ends");
    });
}

/// The check re-read the restored bytes and is about to clear. Meanwhile the
/// file is edited to the same changed bytes again and a reload marks it anew.
/// That new mark is of the same bytes, so only its counter tells it apart
/// from the one judged: it must survive, and the file stays listed.
#[test]
fn a_mark_of_the_same_bytes_made_before_the_clear_survives_it() {
    let changed = cap_yaml("foo", "changed text");
    let (fx, backend) = marked_then_put_back(&changed);
    check_holding(&backend, Step::TickClear, || {
        fx.write(0, "a.yaml", &changed);
        runtime().block_on(backend.reload()).expect("reloads");
    });
    assert!(recorded(&backend), "the newer mark is kept");
    assert_eq!(
        backend.current_mismatches().changes.len(),
        1,
        "and the change is listed"
    );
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
/// judges by locks at least as new as its records, so it clears nothing.
#[test]
fn a_mark_under_a_newer_lock_is_not_cleared_by_a_check_that_began_before_it() {
    let (fx, backend) = marked_then_put_back(&cap_yaml("foo", "changed text"));
    check_holding(&backend, Step::TickRecords, || {
        fx.lock(&[(0, "a.yaml", &cap_yaml("foo", "a later review"), "foo")]);
        runtime().block_on(backend.reload()).expect("reloads");
    });
    assert!(recorded(&backend), "the mark under the newer lock is kept");
}
