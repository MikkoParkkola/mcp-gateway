// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! R-per-step-clock (SNAP.9): one reaper pass steps three trees whose snapshots
//! cost 0, 300 and 50 ms and whose SIGTERM sends are slowed. Each tree's
//! recorded SIGTERM instant is no earlier than the instant its send landed (the
//! signal log's own reading, taken right after the syscall, not by the step),
//! and its planned kill is at least 100 ms after it. Sabotage: one clock reading
//! per pass, or one read before the snapshot -> red.
use std::time::Duration;

use super::*;
use crate::transport::signal_log;

#[tokio::test]
async fn r_per_step_clock_each_tree_plans_its_kill_from_its_own_sigterm() {
    // limit-under-test (injected-clock): MIN_PHASE pinned as a literal (A8), no wait
    assert_eq!(MIN_PHASE, Duration::from_millis(100));
    let mut jobs = Vec::new();
    let mut pids = Vec::new();
    for cost_ms in [0_u64, 300, 50] {
        let mut cmd = tokio::process::Command::new("sh");
        cmd.args(["-c", "exec sleep 60"]);
        let mut tree = ChildTree::new(super::super::spawn_in_own_tree(cmd).expect("spawn"));
        tree.reap_deadline_for_test = Some(Duration::from_secs(60));
        tree.snapshot_cost_for_test = Some(Duration::from_millis(cost_ms));
        // limit-under-test (fires-only): a staged slow send; nothing waits on it
        tree.term_delay_for_test = Some(Duration::from_millis(20));
        tree.set_ending(
            Ending::Graceful {
                eof: Duration::ZERO,
                term: Duration::from_secs(5),
            },
            None,
        );
        let raw = tree.pid().expect("a spawned leader");
        let pid = rustix::process::Pid::from_raw(i32::try_from(raw).expect("pid fits"))
            .expect("non-zero pid");
        signal_log::arm(pid);
        pids.push(pid);
        let (done, _waiter) = watch::channel(Reaped::Pending);
        jobs.push(Job { tree, done });
    }
    pass(&mut jobs);
    for (at, (job, pid)) in jobs.iter().zip(&pids).enumerate() {
        let landed = signal_log::term_recorded_at(*pid);
        let _ = signal_log::take(*pid);
        let landed = landed.unwrap_or_else(|| panic!("premise: tree {at}'s SIGTERM went out"));
        let (sent, kill) = job
            .tree
            .term_plan_for_test()
            .unwrap_or_else(|| panic!("premise: tree {at} is in its grace"));
        let sent = sent.unwrap_or_else(|| panic!("tree {at} recorded no SIGTERM"));
        assert!(
            sent >= landed,
            "tree {at}: its SIGTERM instant {sent:?} precedes the send that landed at {landed:?}"
        );
        let kill = kill.unwrap_or_else(|| panic!("tree {at} planned no kill"));
        assert!(
            // limit-under-test (injected-clock): compared instants, no wait
            kill >= sent + Duration::from_millis(100),
            "tree {at}: its kill {kill:?} is under 100 ms after its SIGTERM {sent:?}"
        );
    }
}
