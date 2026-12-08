// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! K at the stop's return (D2', D2''): a stop whose deadline passes with every
//! tree still held in the reaper (the registry's tree hold, so the reaper is
//! never what signals one) has signalled each tree by the instant it returns.
//! Helpers are the parent module's.
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;
use crate::transport::signal_log::{self, Sent};

/// Lets the held trees go however the row ends; the reaper then ends each on
/// its own plan (the kill at once: the stop's budget left it no waits).
struct Release(Arc<AtomicBool>);

impl Drop for Release {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// A registry every tree of which is held from its first step on.
fn held_registry() -> (BackendRegistry, Release) {
    let registry = BackendRegistry::new();
    let hold = Arc::new(AtomicBool::new(true));
    registry
        .stop_deadline()
        .hold_trees_for_test(Arc::clone(&hold));
    (registry, Release(hold))
}

/// The stop under test, awaited under a watchdog: a deadline short enough that
/// it passes while every tree is still held.
async fn stop_soon(registry: &BackendRegistry) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    tokio::time::timeout(
        Duration::from_secs(30),
        registry.stop_all_by(deadline, crate::backend::Handover::AtEntry),
    )
    .await
    .expect("the stop returns within the watchdog");
}

/// Whether the record holds a group kill that went out.
fn killed(sent: &[Sent]) -> bool {
    sent.iter()
        .any(|s| matches!(s, Sent::Kill | Sent::KillGone))
}

/// Premise (A5): every one of `trees` carries the hold, so the reaper cannot be
/// what signals one. The latch is held by the guard, the deadline's own slot and
/// one clone per tree, so a tree that missed the hold shows in the count.
fn assert_all_held(release: &Release, trees: usize) {
    assert_eq!(
        Arc::strong_count(&release.0),
        2 + trees,
        "premise: every tree carries the registry's hold"
    );
}

/// R-return-backlog: 8 trees, all held, so the reaper steps none; the stop's
/// deadline passes. Both witnesses are read at the instant the stop returns:
/// every pid (by name, A4) has a kill on record, and none is running (zombies
/// counted apart). Red today: nothing signals a held tree before the return.
/// Sabotage: the return without K -> red at the kill record for all 8.
#[tokio::test]
async fn r_return_backlog_every_held_tree_is_signalled_by_the_return() {
    let (registry, release) = held_registry();
    let mut held = Vec::new();
    for n in 0..8 {
        let dir = tempfile::tempdir().expect("temp dir");
        let backend = stays(dir.path(), &format!("held-{n}"), registry.stop_deadline());
        let end = EndOnDrop(Arc::clone(&backend));
        assert!(registry.register(Arc::clone(&backend)), "registered");
        backend.ensure_started().await.expect("the backend starts");
        let pid = leader_pid(dir.path());
        signal_log::arm(pid);
        held.push((dir, end, pid));
    }
    assert_all_held(&release, held.len());
    stop_soon(&registry).await;
    let at_return: Vec<(i32, Option<bool>, Vec<Sent>)> = held
        .iter()
        .map(|(_, _, pid)| {
            (
                pid.as_raw_nonzero().get(),
                kernel_view(*pid),
                signal_log::take(*pid),
            )
        })
        .collect();
    assert!(
        at_return
            .iter()
            .all(|(_, _, sent)| !sent.contains(&Sent::Term)),
        "premise: the reaper stepped no held tree: {at_return:?}"
    );
    let unsignalled: Vec<i32> = at_return
        .iter()
        .filter(|(_, _, sent)| !killed(sent))
        .map(|(pid, _, _)| *pid)
        .collect();
    assert_eq!(
        unsignalled,
        Vec::<i32>::new(),
        "every held pid has a kill on record at the return: {at_return:?}"
    );
    let running: Vec<i32> = at_return
        .iter()
        .filter(|(_, view, _)| *view == Some(false))
        .map(|(pid, _, _)| *pid)
        .collect();
    assert_eq!(running, Vec::<i32>::new(), "none is running at the return");
    // R names the 8 as signalled, by K's pass (the first of the two).
    let passes = registry
        .stop_deadline()
        .last_return_for_test()
        .expect("the return made its report");
    let mut signalled = passes[0]
        .iter()
        .find(|(name, _)| *name == "signalled")
        .map(|(_, pids)| pids.clone())
        .unwrap_or_default();
    signalled.sort_unstable();
    let mut held_pids: Vec<i32> = at_return.iter().map(|(pid, _, _)| *pid).collect();
    held_pids.sort_unstable();
    assert_eq!(
        signalled, held_pids,
        "R names every held pid as signalled by K"
    );
}

/// [`PEER`] that first starts a member in a session of its own: outside the
/// leader's group (no group kill reaches it), still the leader's child (the
/// sweep's snapshot records it). Its pid goes to `member.pid`; it ends by itself
/// after 120 s, so a red run leaks nothing for long.
#[cfg(target_os = "linux")]
fn outside_member_peer() -> String {
    let (first, rest) = PEER.split_once('\n').expect("PEER has lines");
    format!(
        "{first}\nimport subprocess\n\
         m = subprocess.Popen([sys.executable, \"-c\", \"import time; time.sleep(120)\"], start_new_session=True)\n\
         open(\"member.pid\", \"w\").write(str(m.pid))\n{rest}"
    )
}

/// Dead for this row: gone, or a zombie (its exit done, its reap the new
/// parent's), read from the process table.
#[cfg(target_os = "linux")]
fn dead(pid: Pid) -> bool {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero().get()));
    match stat {
        Err(_) => true,
        Ok(stat) => stat
            .rsplit_once(") ")
            .is_some_and(|(_, rest)| rest.starts_with('Z')),
    }
}

/// R-member-outside-group: a held tree's member that left the leader's group
/// (setsid) before the stop, so only a kill by identity reaches it. At the
/// return it is dead (process table, its own pid file). Red today: the held tree
/// is never swept, and nothing else kills the member. Sabotage: K kills leaders
/// only -> red at "dead".
#[cfg(target_os = "linux")]
#[tokio::test]
async fn r_member_outside_group_a_held_trees_member_is_dead_at_the_return() {
    let (registry, release) = held_registry();
    let dir = tempfile::tempdir().expect("temp dir");
    let backend = stays(dir.path(), "outside", registry.stop_deadline());
    std::fs::write(dir.path().join("peer.py"), outside_member_peer()).expect("write the peer");
    let _end = EndOnDrop(Arc::clone(&backend));
    assert!(registry.register(Arc::clone(&backend)), "registered");
    backend.ensure_started().await.expect("the backend starts");
    let leader = leader_pid(dir.path());
    let raw: i32 = std::fs::read_to_string(dir.path().join("member.pid"))
        .expect("member pid file")
        .trim()
        .parse()
        .expect("member pid");
    let member = Pid::from_raw(raw).expect("non-zero pid");
    assert_ne!(
        rustix::process::getpgid(Some(member)).expect("the member's group"),
        leader,
        "premise: the member left the leader's group"
    );
    assert!(!dead(member), "premise: the member runs before the stop");
    assert_all_held(&release, 1);
    stop_soon(&registry).await;
    assert!(
        dead(member),
        "the member outside the group is dead at the return"
    );
}
