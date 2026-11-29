// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The kill path records every ending (D5) and its real outcome (D2''.6), read
//! from the reaper's own record (the signal log, A3: what did arrive). Each row
//! drives one tree by hand, so no other step and no timing decides it.
use super::*;
use crate::transport::signal_log::{self, Esrch, Sent};

/// A leader that keeps running until its stdin closes (the transport's drop).
const RUNS: &str = "while IFS= read -r l; do :; done";

// Premise of the failed-kill row: its bound ends before the stretched grace, so
// the A5 settle signal cannot come due inside it and stand in for the retry.
const _: () = assert!(ROW_LIMIT.as_nanos() < HANG_BOUND.as_nanos());

/// R-kill-failed (ii): `start_kill`'s own group kill fails (EPERM, injected
/// once): the tree stays pending and a later step retries the kill, before the
/// deadline (here the row's limit, well inside the stretched grace). The sweep
/// is taken out and the grace stretched, so only `start_kill` can send that
/// retry (no sweep kill ends the leader, no A5 settle signal comes due). Red
/// today: the failed send closes the gate, so the record stays `[KillFailed]`.
/// Sabotage: the sender closes the gate regardless -> red.
#[tokio::test]
async fn r_kill_failed_a_failed_group_kill_is_retried_by_a_later_step() {
    let (_w, t) = started(RUNS, None).await;
    let pid = leader(&t).await;
    signal_log::arm(pid);
    signal_log::inject(pid, Esrch::Perm);
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.grace_for_test = Some(HANG_BOUND);
    tree.reap_deadline_for_test = Some(HANG_BOUND);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // Both: a snapshot rebuilds a missing sweep from its root.
        tree.sweep = None;
        tree.sweep_root = None;
    }
    assert!(matches!(
        tree.reap_step(std::time::Instant::now()),
        Reap::Pending
    ));
    assert_eq!(
        kernel_view(pid),
        Some(false),
        "premise: the failed kill left the leader running, so only a retry can end it"
    );
    let by = std::time::Instant::now() + ROW_LIMIT;
    while tree.group_signals_sent < 2 && std::time::Instant::now() < by {
        let _ = tree.reap_step(std::time::Instant::now());
        // limit-under-test (fires-only): the gap between steps, as the reaper's tick; nothing waits on it
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let sent = signal_log::take(pid);
    let errno = rustix::io::Errno::PERM.raw_os_error();
    assert!(
        matches!(sent.as_slice(), [Sent::KillFailed { errno: first }, rest @ ..]
            if *first == errno && rest.iter().any(|s| matches!(s, Sent::Kill | Sent::KillGone))),
        "a later step retries the failed kill, before the deadline: {sent:?}"
    );
}

/// R-silent-end (ii): a leader reaped behind the tree's back before the kill:
/// `start_kill` sends nothing (its pid may be someone else's now) and records
/// `LeaderGone`. Red today: the kill path records nothing. Sabotage: drop the
/// record -> red.
#[tokio::test]
async fn r_silent_end_a_leader_reaped_elsewhere_is_recorded_leader_gone() {
    let (_w, t) = started("exit 0", None).await;
    let pid = leader_exited(&t).await;
    signal_log::arm(pid);
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.reap_bypassing_tree().await;
    assert_eq!(kernel_view(pid), None, "premise: reaped behind the tree");
    tree.start_kill();
    let sent = signal_log::take(pid);
    assert_eq!(
        sent,
        [Sent::LeaderGone],
        "start_kill names the leader it found gone, and sends nothing"
    );
}

/// R-silent-end (ii'): the leader probe fails with an error other than ECHILD
/// (EPERM, injected): ownership is not shown, so `start_kill` sends nothing and
/// records Unproven. Red today: the kill path records nothing. Sabotage: drop
/// the record -> red.
#[tokio::test]
async fn r_silent_end_an_unproven_leader_is_recorded_unproven() {
    let (_w, t) = started(RUNS, None).await;
    let pid = leader(&t).await;
    signal_log::arm(pid);
    signal_log::inject_probe_error(pid, rustix::io::Errno::PERM);
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.start_kill();
    // Taken before the drop: it also clears the injection, so the drop's own
    // start_kill ends the running leader.
    let sent = signal_log::take(pid);
    assert_eq!(
        sent,
        [Sent::Unproven],
        "start_kill names the leader it could not prove ours, and sends nothing"
    );
}

/// R-silent-end (iii): the descendant sweep kills the root before `start_kill`
/// (`stdio_sweep.rs`, the terminal phase): that kill is recorded as `SweepKill`,
/// ahead of the group kill. One step of an `Ending::Now` tree runs both. Red
/// today: the sweep's kill is not in the record. Sabotage: drop the record ->
/// red.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn r_silent_end_the_sweeps_kill_of_the_root_is_recorded() {
    let (_w, t) = started(RUNS, None).await;
    let pid = leader(&t).await;
    signal_log::arm(pid);
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.reap_deadline_for_test = Some(HANG_BOUND);
    assert!(tree.sweep.is_some(), "premise: the tree has its sweep");
    assert!(matches!(
        tree.reap_step(std::time::Instant::now()),
        Reap::Pending
    ));
    let sent = signal_log::take(pid);
    let sweep = sent.iter().position(|s| *s == Sent::SweepKill);
    let kill = sent
        .iter()
        .position(|s| matches!(s, Sent::Kill | Sent::KillGone));
    assert!(
        matches!((sweep, kill), (Some(s), Some(k)) if s < k),
        "the sweep's kill of the root is on record before the group kill: {sent:?}"
    );
    // Reaped by the steps that follow, so the row leaves no zombie.
    poll_until("the tree is reaped", || {
        matches!(tree.reap_step(std::time::Instant::now()), Reap::Done(_))
    })
    .await;
}
