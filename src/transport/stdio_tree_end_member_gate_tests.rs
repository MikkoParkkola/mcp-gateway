// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The stop's member kill keeps the sweep's identity gate: with no handle for a
//! member, it is stopped by pid, read as stopped, and only then killed by pid,
//! since a running one can exit and its pid pass to someone else between the
//! check and the kill. Real processes, this process's own children, in groups of their own.
use std::os::unix::process::CommandExt as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::tree_end::{EndState, HostPorts, Member, TreeEnd, kill_published};

/// A `sleep` in a process group of its own, so no other group kill reaches it.
fn alone() -> std::process::Child {
    let mut cmd = std::process::Command::new("sleep");
    cmd.arg("60").process_group(0);
    cmd.spawn().expect("spawn a sleep")
}

fn pid_of(child: &std::process::Child) -> rustix::process::Pid {
    rustix::process::Pid::from_raw(i32::try_from(child.id()).expect("pid fits"))
        .expect("non-zero pid")
}

/// M1, the end state only: a running member reached with no handle (withheld here, as on macOS, or on Linux
/// past the pidfd budget) is dead after K and neither list names it. It does not show that the kill went through
/// a stop; the in-memory rows carry the order. Red when K refuses a running member with no handle.
#[test]
fn a_running_member_with_no_handle_is_dead_after_k_and_unlisted() {
    let mut leader = alone();
    let member = super::tree_end_return_rows_tests::alone_briefly();
    let member_pid = pid_of(&member);
    let identity = super::sweep::PlatformTable::identity_of(member.id())
        .expect("premise: the member's start time reads");
    let mut end = TreeEnd::new(pid_of(&leader));
    end.members = vec![Member {
        pid: member_pid,
        start_time: identity.start,
    }];
    let published = [(pid_of(&leader), Arc::new(Mutex::new(end)))];
    let report = {
        let _withheld = super::child_tree::signal_log::withhold_member_handles();
        kill_published(
            &published,
            &HostPorts,
            Instant::now() + Duration::from_secs(5),
        )
    };
    let killed = super::tree_end_return_rows_tests::killed_by_someone_else(member);
    let _ = leader.kill();
    let _ = leader.wait();
    assert_eq!(
        published[0].1.lock().expect("lock").state,
        EndState::Signalled,
        "premise: the leader's group kill went out, so its members were walked"
    );
    assert!(killed, "a running member with no handle was left alive");
    assert!(report.failed.is_empty(), "{report:?}");
    assert!(report.skipped_identity.is_empty(), "{report:?}");
}
