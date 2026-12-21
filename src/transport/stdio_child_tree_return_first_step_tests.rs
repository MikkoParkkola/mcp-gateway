// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! A handover the stop's own retire makes at its return: its first step, on the
//! stop's thread before K, takes a snapshot within the return's shared budget
//! and nothing else. K then kills the group and every recorded member; past the
//! budget the tree is published only and R names its leader `unvisited`. Each
//! row drives one tree by hand and runs K itself, so no timing decides it.
use std::sync::Arc;

use super::*;
use crate::transport::signal_log::{self, Sent};

use super::super::super::reaper::StopDeadline;
use super::super::super::tree_end::{HostPorts, kill_at_return};

/// A leader that keeps running until its stdin closes.
const RUNS: &str = "while IFS= read -r l; do :; done";

/// A deadline whose return began with its snapshot budget still ahead.
fn returning_with_room() -> Arc<StopDeadline> {
    let deadline = Arc::new(StopDeadline::default());
    deadline.begin_return(tokio::time::Instant::now() + HANG_BOUND);
    deadline
}

/// The tree's ending, as K reads it.
fn ending(tree: &ChildTree) -> super::super::super::tree_end::TreeEnd {
    tree.end
        .as_ref()
        .expect("premise: published")
        .lock()
        .expect("lock")
        .clone()
}

/// Dead for this row: no longer in the process table, or a zombie there.
#[cfg(target_os = "linux")]
fn dead(pid: Pid) -> bool {
    let raw = pid.as_raw_nonzero().get();
    match std::fs::read_to_string(format!("/proc/{raw}/stat")) {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit_once(") ")
            .is_some_and(|(_, state)| state.starts_with('Z')),
    }
}

/// (i) A descendant that left the leader's group (setsid) is out of reach of
/// the group kill. The first step at the return records it, and K kills it by
/// identity. It ignores TERM, HUP and INT and waits on the leader's stdin (fd 3,
/// since an async list's own stdin is /dev/null), which the transport holds
/// open until the row ends: only a SIGKILL ends it inside the row's limit from
/// K's return, and the transport's drop ends it on any other path. It is no
/// child of the test, so no waitid can name the signal. Sabotage: K's walk
/// reports the member killed without sending the kill -> red at "dead".
#[cfg(target_os = "linux")]
#[tokio::test]
async fn r_return_k_kills_an_outside_group_descendant_the_snapshot_recorded() {
    let outlives = "setsid sh -c \"trap '' TERM HUP INT; read -r x\"";
    let script = format!("exec 3<&0\n{outlives} <&3 >/dev/null 2>&1 & echo $! > d.pid\n{RUNS}");
    let (w, t) = started(&script, None).await;
    let pid = leader(&t).await;
    let path = w.path().join("d.pid");
    poll_until("the descendant's pid file", || {
        std::fs::read_to_string(&path).is_ok_and(|raw| raw.ends_with('\n'))
    })
    .await;
    let raw: i32 = std::fs::read_to_string(&path)
        .expect("pid file")
        .trim()
        .parse()
        .expect("a pid");
    let outside = Pid::from_raw(raw).expect("non-zero pid");
    poll_until("the descendant leaves the group", || {
        rustix::process::getpgid(Some(outside)).is_ok_and(|group| group != pid)
    })
    .await;
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.publish_to(&returning_with_room());
    assert!(matches!(
        tree.reap_step(std::time::Instant::now()),
        Reap::Pending
    ));
    assert!(
        ending(&tree).members.iter().any(|m| m.pid == outside),
        "premise: the first step's snapshot recorded the descendant"
    );
    let end = Arc::clone(tree.end.as_ref().expect("published"));
    let report = kill_at_return(&[end], &HostPorts, std::time::Instant::now() + ROW_LIMIT);
    let ended = crate::test_wait::wait_until(ROW_LIMIT, || {
        std::future::ready(if dead(outside) {
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue("the outside descendant runs".to_owned())
        })
    })
    .await;
    ended.expect("K's kill ended the outside descendant within the row's limit");
    assert!(
        report.killed.contains(&outside),
        "K killed the recorded member: {report:?}"
    );
}

/// (ii) Past the return's snapshot budget the first step publishes only: no
/// snapshot, nothing sent, and the ending marked unrecorded, so K names the
/// leader `unvisited` beside its group kill. Sabotage: the first step snapshots
/// whatever the budget -> red (the descendant is recorded).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn r_return_trees_past_the_bound_are_published_only_and_named_unvisited() {
    let script = format!("sleep 60 </dev/null >/dev/null 2>&1 &\n{RUNS}");
    let (_w, t) = started(&script, None).await;
    let pid = leader(&t).await;
    signal_log::arm(pid);
    let deadline = Arc::new(StopDeadline::default());
    // The budget ended two minimum phases before this deadline: already past.
    deadline.begin_return(tokio::time::Instant::now());
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.publish_to(&deadline);
    assert!(matches!(
        tree.reap_step(std::time::Instant::now()),
        Reap::Pending
    ));
    let end = ending(&tree);
    assert!(
        end.members.is_empty(),
        "no snapshot past the budget: {end:?}"
    );
    assert!(end.unrecorded, "the ending is marked unrecorded");
    assert_eq!(
        signal_log::take(pid),
        Vec::<Sent>::new(),
        "the first step at the return sends nothing and runs no sweep"
    );
    let shared = Arc::clone(tree.end.as_ref().expect("published"));
    let report = kill_at_return(&[shared], &HostPorts, std::time::Instant::now() + ROW_LIMIT);
    assert_eq!(report.signalled, [pid], "K kills the group");
    assert_eq!(
        report.unvisited,
        [pid],
        "K names the leader whose members were never recorded"
    );
}

/// (iii) No freeze before K: the first step at the return runs no sweep, K's
/// group kill is the first entry, and the sweep comes on a later step. Sabotage:
/// the first step at the return goes on to the sweep and the kill -> red.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn r_return_no_freeze_runs_before_k() {
    let (_w, t) = started(RUNS, None).await;
    let pid = leader(&t).await;
    signal_log::arm(pid);
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.reap_deadline_for_test = Some(HANG_BOUND);
    tree.publish_to(&returning_with_room());
    assert!(matches!(
        tree.reap_step(std::time::Instant::now()),
        Reap::Pending
    ));
    let end = Arc::clone(tree.end.as_ref().expect("published"));
    let report = kill_at_return(&[end], &HostPorts, std::time::Instant::now() + ROW_LIMIT);
    assert_eq!(report.signalled, [pid], "premise: K killed the group");
    let _ = tree.reap_step(std::time::Instant::now());
    let sent = signal_log::take(pid);
    let first = sent
        .iter()
        .find(|s| matches!(s, Sent::SweepRan | Sent::Kill | Sent::KillGone));
    assert!(
        matches!(first, Some(Sent::Kill | Sent::KillGone)),
        "K's kill comes before any sweep: {sent:?}"
    );
    assert!(
        signal_log::killed_by_return(pid),
        "that kill is K's: {sent:?}"
    );
    assert!(
        sent.contains(&Sent::SweepRan),
        "the sweep runs on a later step: {sent:?}"
    );
}

/// The return's three cuts: snapshots that use their whole budget still leave K a minimum phase before its
/// cutoff, and the final pass keeps its own before the deadline. Sabotage: the snapshots end at K's cutoff -> red.
#[tokio::test]
async fn r_return_full_snapshots_still_leave_k_a_minimum_phase() {
    use super::super::super::reaper::MIN_PHASE;
    use super::super::super::tree_end::k_cutoff;
    let (_w, t) = started(RUNS, None).await;
    let _ = leader(&t).await;
    let at = tokio::time::Instant::now() + HANG_BOUND;
    let deadline = Arc::new(StopDeadline::default());
    deadline.begin_return(at);
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.publish_to(&deadline);
    let until = tree.snapshot_until.expect("premise: a snapshot bound");
    let k_ends = k_cutoff(at).into_std();
    assert!(
        until + MIN_PHASE <= k_ends,
        "full snapshots leave K under a minimum phase: {until:?} vs {k_ends:?}"
    );
    assert!(
        k_ends + MIN_PHASE <= at.into_std(),
        "the final pass keeps a minimum phase"
    );
}

/// Past the budget the ending is marked unrecorded; the leader then exits, its descendants reparented, and a
/// later snapshot finds nothing. That view was not taken while the leader anchored the tree, so the mark stays
/// and R still names the leader `unvisited`. Sabotage: any snapshot clears the mark -> red.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn r_unrecorded_a_snapshot_after_the_leader_exited_keeps_the_mark() {
    let (_w, t) = started(RUNS, None).await;
    let pid = leader(&t).await;
    let deadline = Arc::new(StopDeadline::default());
    deadline.begin_return(tokio::time::Instant::now());
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.publish_to(&deadline);
    assert!(matches!(
        tree.reap_step(std::time::Instant::now()),
        Reap::Pending
    ));
    assert!(ending(&tree).unrecorded, "premise: marked past the budget");
    // The transport's drop closes the leader's stdin: it exits, unreaped.
    drop(Arc::into_inner(t).expect("the only handle"));
    poll_until("the leader exits", || kernel_view(pid) == Some(true)).await;
    tree.sweep_snapshot(HANG_BOUND);
    let end = ending(&tree);
    assert!(
        end.unrecorded,
        "a snapshot after the leader exited cleared the mark: {end:?}"
    );
}

/// A handover still inside its return snapshot has recorded nothing yet: a pass that runs then (K's, or the
/// final one) must name the leader `unvisited`, since none of its members is on record. Sabotage: the mark is
/// set only once the snapshot ends -> red.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn r_unrecorded_a_pass_during_the_return_snapshot_names_the_leader_unvisited() {
    use super::super::super::tree_end::seam::{self, At};
    let (_w, t) = started(RUNS, None).await;
    let pid = leader(&t).await;
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.publish_to(&returning_with_room());
    let shared = Arc::clone(tree.end.as_ref().expect("published"));
    let parked = seam::arm(At::InSnapshot, pid);
    let step = std::thread::spawn(move || {
        let _ = tree.reap_step(std::time::Instant::now());
        tree
    });
    assert!(
        parked.wait_reached(),
        "premise: the first step is inside its snapshot"
    );
    let report = kill_at_return(&[shared], &HostPorts, std::time::Instant::now() + ROW_LIMIT);
    parked.release();
    drop(step.join().expect("the first step ends"));
    assert_eq!(
        report.unvisited,
        [pid],
        "a pass during the snapshot did not name the leader: {report:?}"
    );
}

/// Within the budget, but no sweep can be built (the leader's start time unreadable): the first step records
/// nothing, so the ending is marked unrecorded and R names the leader. Sabotage: the mark is set only past the
/// budget -> red.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn r_unrecorded_a_return_snapshot_with_no_sweep_marks_the_ending() {
    let (_w, t) = started(RUNS, None).await;
    let _ = leader(&t).await;
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    // Both: a snapshot rebuilds a missing sweep from its root.
    tree.sweep = None;
    tree.sweep_root = None;
    tree.publish_to(&returning_with_room());
    assert!(matches!(
        tree.reap_step(std::time::Instant::now()),
        Reap::Pending
    ));
    let end = ending(&tree);
    assert!(
        end.unrecorded,
        "a return snapshot that recorded nothing left the ending unmarked: {end:?}"
    );
}
