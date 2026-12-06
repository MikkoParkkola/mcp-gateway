// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The stop's return on real processes, this process's own children, each in a
//! process group of its own: one held lock costs no other tree its members, no
//! leader is killed past the deadline, an ending stays listed until reaped, the
//! waits end at their deadline, and the warn line names what is really left.
use std::os::unix::process::CommandExt as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::tree_end::{EndState, HostPorts, Member, Published, TreeEnd, kill_published};

/// A `sleep` in a process group of its own.
fn alone() -> std::process::Child {
    let mut cmd = std::process::Command::new("sleep");
    cmd.arg("60").process_group(0);
    cmd.spawn().expect("spawn a sleep")
}

fn pid_of(child: &std::process::Child) -> rustix::process::Pid {
    rustix::process::Pid::from_raw(i32::try_from(child.id()).expect("pid fits"))
        .expect("non-zero pid")
}

/// Whether `child` exits within the hang bound (only a hang reaches it).
fn ends(child: &mut std::process::Child) -> bool {
    let by = Instant::now() + Duration::from_secs(30);
    while Instant::now() < by {
        if child.try_wait().expect("try_wait").is_some() {
            return true;
        }
        // limit-under-test (fires-only): the gap between looks; nothing waits on it
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// Ends `children` however the row went.
fn reap(children: &mut [std::process::Child]) {
    for child in children {
        let _ = child.kill();
        let _ = child.wait();
    }
}

/// A `sleep` in a process group of its own that ends by itself after a few
/// seconds, for [`killed_by_someone_else`].
pub(super) fn alone_briefly() -> std::process::Child {
    let mut cmd = std::process::Command::new("sleep");
    cmd.arg("5").process_group(0);
    cmd.spawn().expect("spawn a sleep")
}

/// Whether something sent `child` (from [`alone_briefly`]) a SIGKILL, called as soon
/// as the pass under test has returned: the row waits for it to end and reads how,
/// so a kill still in flight when the row looks is not taken for a process left
/// running, and the row itself sends it nothing. Fails closed: a witness that had
/// already ended by itself when the pass returned (a slow host) proves nothing, and
/// the row fails as inconclusive rather than pass.
pub(super) fn killed_by_someone_else(mut child: std::process::Child) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    let ended_before_return = child.try_wait().expect("try_wait");
    let status = match ended_before_return {
        Some(status) => status,
        None => child.wait().expect("wait"),
    };
    let killed = status.signal() == Some(rustix::process::Signal::KILL.as_raw());
    assert!(
        killed || ended_before_return.is_none(),
        "inconclusive: the witness exited before the sweep ran"
    );
    killed
}

fn entry(pid: rustix::process::Pid) -> (rustix::process::Pid, Arc<Mutex<TreeEnd>>) {
    (pid, Arc::new(Mutex::new(TreeEnd::new(pid))))
}

/// F2: one tree's lock held through the whole pass costs no other tree its
/// members: the free tree's member (in a group of its own, so only K's walk can
/// end it) dies, and the held tree is named busy. Red when the walk waits for
/// every lock first: the member is left unvisited and lives.
#[cfg(target_os = "linux")]
#[test]
fn one_held_lock_costs_no_other_tree_its_members() {
    let (held_leader, leader, mut member) = (alone(), alone(), alone());
    let identity = super::sweep::PlatformTable::identity_of(member.id())
        .expect("premise: the member's start time reads");
    let held = entry(pid_of(&held_leader));
    let free = entry(pid_of(&leader));
    free.1.lock().expect("lock").members = vec![Member {
        pid: pid_of(&member),
        start_time: identity.start,
    }];
    let report = {
        let _holding = held.1.lock().expect("the held tree's lock");
        kill_published(
            &[held.clone(), free.clone()],
            &HostPorts,
            Instant::now() + Duration::from_secs(1),
        )
    };
    let member_ended = ends(&mut member);
    reap(&mut [held_leader, leader, member]);
    assert!(
        member_ended,
        "the free tree's member was left alive behind a held lock"
    );
    assert_eq!(report.busy, [held.0], "the held tree is named busy");
}

/// F3: a pass that starts at its deadline kills no leader: it names each one
/// unvisited and leaves it running. Red when the leaders are killed regardless.
#[test]
fn a_pass_past_its_deadline_kills_no_leader_and_names_it() {
    let leader = alone_briefly();
    let late = entry(pid_of(&leader));
    let report = kill_published(std::slice::from_ref(&late), &HostPorts, Instant::now());
    assert!(
        !killed_by_someone_else(leader),
        "a leader was killed past the pass's deadline"
    );
    assert_eq!(
        report.unvisited,
        [late.0],
        "the leader not reached is named"
    );
    assert_eq!(
        late.1.lock().expect("lock").state,
        EndState::Pending,
        "its ending is left for the next pass"
    );
}

/// `pid` published under `published` with its first step run: listed, not in flight.
fn published_landed(
    published: &parking_lot::Mutex<Published>,
    pid: rustix::process::Pid,
) -> Arc<Mutex<TreeEnd>> {
    let (end, _) = published.lock().publish(pid);
    published.lock().landed(&end);
    end
}

/// F4: an ending stays listed until it is reaped, even once its tree is gone
/// (the reaper gave up on it), so the return still kills its leader. Red when a
/// later publication drops every ending only the list still holds.
#[tokio::test]
async fn an_unreaped_ending_stays_listed_after_its_tree_is_gone() {
    let (mut dropped, later) = (alone(), alone());
    let published = parking_lot::Mutex::new(Published::default());
    drop(published_landed(&published, pid_of(&dropped)));
    let _kept = published_landed(&published, pid_of(&later));
    super::tree_end::end_at_return(
        &published,
        tokio::time::Instant::now() + Duration::from_secs(1),
    )
    .await;
    let killed = ends(&mut dropped);
    reap(&mut [dropped, later]);
    assert!(
        killed,
        "an unreaped ending was dropped from the list, its leader left alive"
    );
}

/// F8: the warn line tells what is left at the return: a tree signalled before
/// it (its ending already Signalled, its leader not yet reaped) is named under
/// `signalled`. Red when the line comes only from what the return's own passes
/// sent.
#[tokio::test]
async fn the_warn_line_names_a_tree_signalled_before_the_return_and_not_yet_reaped() {
    let leader = alone();
    let pid = pid_of(&leader);
    let published = parking_lot::Mutex::new(Published::default());
    let end = published_landed(&published, pid);
    end.lock().expect("lock").state = EndState::Signalled;
    let named: &'static str =
        Box::leak(format!("signalled=[{}]", pid.as_raw_nonzero().get()).into_boxed_str());
    let (capture, seen) = crate::test_log_capture::live_count(named);
    super::tree_end::end_at_return(
        &published,
        tokio::time::Instant::now() + Duration::from_secs(1),
    )
    .await;
    drop(capture);
    reap(&mut [leader]);
    assert_eq!(
        *seen.borrow(),
        1,
        "the warn line names the tree still unreaped"
    );
}

/// R-report, the real busy case: a tree whose lock another thread holds through the whole return is named under
/// `busy` in the warn line the return logs, as UNCONFIRMED, never left out. Red when the line drops a held tree.
#[tokio::test]
async fn the_warn_line_names_a_tree_held_through_the_return_as_busy() {
    let leader = alone();
    let pid = pid_of(&leader);
    let published = parking_lot::Mutex::new(Published::default());
    let end = published_landed(&published, pid);
    let (locked, is_locked) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _held = end.lock().expect("lock");
        locked.send(()).expect("the row waits for the hold");
        let _ = released.recv();
    });
    is_locked.recv().expect("premise: the ending's lock is held");
    let named: &'static str =
        Box::leak(format!("busy=[{}]", pid.as_raw_nonzero().get()).into_boxed_str());
    let (capture, seen) = crate::test_log_capture::live_count(named);
    super::tree_end::end_at_return(
        &published,
        tokio::time::Instant::now() + Duration::from_secs(1),
    )
    .await;
    drop(capture);
    drop(release);
    holder.join().expect("the holder ends");
    reap(&mut [leader]);
    assert_eq!(
        *seen.borrow(),
        1,
        "the warn line names the held tree busy"
    );
}

/// F6: on a paused clock the return ends exactly at its deadline, its waits
/// never sleeping past their own ends. The deadline is no whole number of the
/// 10 ms look-again tick from the start, so a full tick past it shows. Red when
/// a wait sleeps a whole tick whatever is left.
#[tokio::test(start_paused = true)]
async fn the_return_ends_at_its_deadline_not_a_tick_past_it() {
    let leader = alone();
    let published = parking_lot::Mutex::new(Published::default());
    // In flight (never landed) and never reaped, so both waits run to their ends.
    let (_end, _) = published.lock().publish(pid_of(&leader));
    // limit-under-test (paused-clock): an instant on the paused clock, no real wait
    let deadline = tokio::time::Instant::now() + Duration::from_millis(205);
    super::tree_end::end_at_return(&published, deadline).await;
    let ended = tokio::time::Instant::now();
    reap(&mut [leader]);
    assert_eq!(ended, deadline, "the return ended past its deadline");
}
