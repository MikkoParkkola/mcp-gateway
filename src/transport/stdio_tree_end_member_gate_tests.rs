// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The stop's member kill keeps the sweep's identity gate: with no handle for a
//! member, a by-pid SIGKILL goes only to a stopped process or a zombie, since a
//! running one can exit and its pid pass to someone else between the check and
//! the kill. Real processes, this process's own children, in groups of their own.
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

/// Security: a running member reached with no handle (withheld here, as on a
/// host without pidfds or with every slot in use) is refused and named, never
/// killed by bare pid. Red on a bare-pid kill: the member dies.
#[test]
fn a_running_member_with_no_handle_is_refused_not_killed_by_bare_pid() {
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
    assert!(
        !killed,
        "a running member with no handle was killed by bare pid"
    );
    assert_eq!(
        report.failed,
        [member_pid],
        "the refused member is named, not lost"
    );
}
