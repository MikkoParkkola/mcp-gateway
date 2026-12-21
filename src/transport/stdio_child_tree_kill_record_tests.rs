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

/// C2, the drop: a tree dropped while its ending is still Pending (its last kill fails here, EPERM injected once)
/// leaves the ending Released before the child handle goes, so the stop's return never probes or signals that
/// pid again. The sweep is taken out so only the drop's own kill runs. Sabotage: the drop leaves the ending
/// Pending -> red.
#[tokio::test]
async fn r_released_a_tree_dropped_before_its_kill_landed_releases_its_ending() {
    use super::super::super::reaper::StopDeadline;
    use super::super::super::tree_end::EndState;
    let (_w, t) = started(RUNS, None).await;
    let pid = leader(&t).await;
    signal_log::arm(pid);
    signal_log::inject(pid, Esrch::Perm);
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.publish_to(&std::sync::Arc::new(StopDeadline::default()));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        tree.sweep = None;
        tree.sweep_root = None;
    }
    let end = std::sync::Arc::clone(tree.end.as_ref().expect("premise: published"));
    drop(tree);
    let state = end.lock().expect("lock").state;
    let sent = signal_log::take(pid);
    // The failed kill left the leader running: the transport's drop, at the
    // row's end, closes its stdin and ends it.
    assert!(
        sent.iter().any(|s| matches!(s, Sent::KillFailed { .. })),
        "premise: the drop's kill failed: {sent:?}"
    );
    assert_eq!(
        state,
        EndState::Released,
        "a dropped Pending ending was left Pending"
    );
}

/// R-reaper-hurried: the reaper's own SIGTERM is read as landing a whole kill reserve after its step, so the
/// stop's slack cuts the kill under a minimum phase after it: the tree's ending is marked hurried, which R names.
/// A hand clock places the send; the step is driven by hand. Sabotage: the step drops the hurried mark -> red.
#[tokio::test]
async fn r_reaper_hurried_a_kill_cut_under_a_minimum_phase_marks_the_ending_hurried() {
    use super::super::super::reaper::{KILL_RESERVE, StopDeadline};
    let (_w, t) = started(RUNS, None).await;
    let _ = leader(&t).await;
    let mut tree = t.child.lock().tree.take().expect("a started tree");
    tree.publish_to(&std::sync::Arc::new(StopDeadline::default()));
    tree.set_ending(
        Ending::Graceful {
            eof: Duration::ZERO,
            // limit-under-test (injected-clock): the phase is judged against instants the row hands in
            term: Duration::from_millis(10),
        },
        None,
    );
    let now = std::time::Instant::now();
    let landed = now + KILL_RESERVE;
    assert!(
        tree.in_grace(now, &|| landed),
        "premise: the tree still waits"
    );
    let end = tree
        .end
        .as_ref()
        .expect("premise: published")
        .lock()
        .expect("lock")
        .clone();
    assert_eq!(
        end.term_sent_at,
        Some(landed),
        "premise: the SIGTERM is on record"
    );
    assert!(
        end.hurried,
        "a kill cut under a minimum phase did not mark the ending hurried"
    );
}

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

/// R-skip-warn A2: a planned SIGTERM first reached on a step past its last
/// fitting instant (`kill_at` + the slack, less the minimum phase) is skipped
/// with one warn line naming the pid and how late, and nothing is sent. Both
/// sides: reached at exactly that last instant it fits, goes out, and no skip
/// line is logged. Sabotage: the line logged for a SIGTERM that fits -> red.
#[tokio::test]
async fn r_skip_warn_a_skipped_sigterm_logs_one_warn_line_and_sends_nothing() {
    use super::super::super::reaper::{KILL_RESERVE, MIN_PHASE};
    use super::super::grace::SIGTERM_SKIPPED;
    let slack = KILL_RESERVE
        .checked_sub(super::super::REAP_DEADLINE)
        .expect("the kill reserve holds the reap deadline");
    let last_fit = slack
        .checked_sub(MIN_PHASE)
        .expect("the slack holds a minimum phase");
    let (eof, term) = (Duration::from_secs(10), Duration::from_secs(1));
    for (late, skipped) in [(slack, true), (last_fit, false)] {
        let (_w, t) = started(RUNS, None).await;
        let pid = leader(&t).await;
        signal_log::arm(pid);
        let mut tree = t.child.lock().tree.take().expect("a started tree");
        tree.reap_deadline_for_test = Some(HANG_BOUND);
        tree.set_ending(Ending::Graceful { eof, term }, None);
        let t0 = std::time::Instant::now();
        let kill_at = t0 + eof + term;
        let ((), warnings) = crate::test_log_capture::capture_warnings(|| {
            assert!(
                matches!(tree.reap_step(t0), Reap::Pending),
                "premise: the first step only starts the waits"
            );
            let _ = tree.reap_step(kill_at + late);
        });
        let sent = signal_log::take(pid);
        let lines: Vec<&str> = warnings
            .lines()
            .filter(|line| line.contains(SIGTERM_SKIPPED))
            .collect();
        let raw = pid.as_raw_nonzero().get().to_string();
        if skipped {
            assert_eq!(lines.len(), 1, "one skip line: {warnings}");
            assert!(
                lines[0].contains(&raw) && lines[0].contains("late_ms"),
                "the skip line names the pid and how late: {}",
                lines[0]
            );
            assert!(
                !sent.contains(&Sent::Term),
                "a skipped SIGTERM is not sent: {sent:?}"
            );
        } else {
            assert!(
                lines.is_empty(),
                "no skip line for a SIGTERM that fits: {warnings}"
            );
            assert!(
                sent.contains(&Sent::Term),
                "a SIGTERM that fits is sent: {sent:?}"
            );
        }
    }
}

/// R-skip-warn A1: the skip's warn call is compiled into the release build:
/// in the production text of the grace module (every test-only item blanked)
/// exactly one `tracing::warn!` call names the skip line's constant. Sabotage:
/// the warn under cfg(test) only -> blanked -> red.
#[test]
fn r_skip_warn_the_skip_warn_is_in_the_production_build() {
    let code = crate::test_source_text::sanitize(&crate::test_source_text::production_text(
        include_str!("stdio_child_tree_grace.rs"),
    ));
    let calls = code
        .split("tracing::warn!(")
        .skip(1)
        .filter(|call| {
            call.split_once(");")
                .is_some_and(|(args, _)| args.contains("SIGTERM_SKIPPED"))
        })
        .count();
    assert_eq!(
        calls, 1,
        "one production warn call carries the skip line's constant"
    );
}
