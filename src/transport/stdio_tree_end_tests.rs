// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! K and R rows that run in memory: `TreeEnd`s built by hand, the leader probe, the kills and the identity gate
//! staged through a fake `Ports`, whose call log records every send in order (the witness), and whose clock
//! advances only by the staged gate cost (so a deadline is reached by construction, never by timing).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::time::Duration;

use super::*;

/// The unrecorded mark's invariant: inserted marked, cleared only by an anchored view, kept from the return on.
#[path = "stdio_tree_end_unrecorded_tests.rs"]
mod unrecorded;

fn pid(n: i32) -> Pid {
    Pid::from_raw(n).expect("non-zero pid")
}

fn raw(p: Pid) -> i32 {
    p.as_raw_nonzero().get()
}

/// One send K made, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    Group(i32),
    Member(i32),
}

/// Staged answers for K's calls. Every leader probes Running unless staged; no send fails unless staged.
struct Fake {
    clock: Cell<Instant>,
    gate_cost: Duration,
    probes: HashMap<i32, Probe>,
    refuse_group: HashMap<i32, i32>,
    stale: Vec<i32>,
    /// Members whose kill is refused as failed (still ours, not killed).
    unkillable: Vec<i32>,
    calls: RefCell<Vec<Call>>,
}

impl Fake {
    fn new() -> Self {
        Self {
            clock: Cell::new(Instant::now()),
            gate_cost: Duration::ZERO,
            probes: HashMap::new(),
            refuse_group: HashMap::new(),
            stale: Vec::new(),
            unkillable: Vec::new(),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.borrow().clone()
    }

    /// A deadline far enough away that only a staged cost can reach it.
    fn far_deadline(&self) -> Instant {
        self.clock.get() + Duration::from_secs(10)
    }
}

impl Ports for Fake {
    fn now(&self) -> Instant {
        self.clock.get()
    }

    fn probe(&self, leader: Pid) -> Probe {
        self.probes
            .get(&raw(leader))
            .copied()
            .unwrap_or(Probe::Running)
    }

    fn kill_group(&self, leader: Pid) -> Result<(), i32> {
        self.calls.borrow_mut().push(Call::Group(raw(leader)));
        self.refuse_group
            .get(&raw(leader))
            .map_or(Ok(()), |errno| Err(*errno))
    }

    fn kill_member(&self, member: Member, _by: Instant) -> Result<(), MemberRefused> {
        self.clock.set(self.clock.get() + self.gate_cost);
        if self.stale.contains(&raw(member.pid)) {
            return Err(MemberRefused::Identity);
        }
        if self.unkillable.contains(&raw(member.pid)) {
            return Err(MemberRefused::Failed);
        }
        self.calls.borrow_mut().push(Call::Member(raw(member.pid)));
        Ok(())
    }
}

fn end(n: i32, state: EndState) -> Arc<Mutex<TreeEnd>> {
    let mut end = TreeEnd::new(pid(n));
    end.state = state;
    Arc::new(Mutex::new(end))
}

fn state_of(end: &Arc<Mutex<TreeEnd>>) -> EndState {
    end.lock().expect("the TreeEnd lock").state
}

fn raws(pids: &[Pid]) -> Vec<i32> {
    pids.iter().copied().map(raw).collect()
}

/// R-reaped-not-signalled: the Reaped entry gets nothing even though its pid probes Running (a reused pid); the
/// Pending one is killed (both sides). Sabotage: K skips the state check -> 1001 is signalled -> red.
#[test]
fn r_reaped_not_signalled_k_sends_nothing_to_a_reaped_tree_and_kills_a_pending_one() {
    let fake = Fake::new();
    let ends = [end(1001, EndState::Reaped), end(1002, EndState::Pending)];
    let report = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(
        fake.calls(),
        [Call::Group(1002)],
        "only the Pending tree is signalled"
    );
    assert_eq!(state_of(&ends[0]), EndState::Reaped);
    assert_eq!(state_of(&ends[1]), EndState::Signalled);
    assert_eq!(raws(&report.signalled), [1002]);
}

/// R-member-gate: a member whose start time changed (a reused pid) is skipped and named; one that matches is
/// killed (both sides). Sabotage: K kills by bare pid -> 2102 is killed and not listed -> red.
#[test]
fn r_member_gate_k_kills_a_member_only_through_the_identity_gate() {
    let mut fake = Fake::new();
    fake.stale.push(2102);
    let ends = [end(2001, EndState::Pending)];
    ends[0].lock().expect("lock").members = vec![
        Member {
            pid: pid(2101),
            start_time: 7,
        },
        Member {
            pid: pid(2102),
            start_time: 8,
        },
    ];
    let report = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(
        fake.calls(),
        [Call::Group(2001), Call::Member(2101)],
        "the leader, then the matching member only"
    );
    assert_eq!(raws(&report.skipped_identity), [2102]);
}

/// R-kill-failed (i): K's group send fails (EPERM): the tree stays Pending, so `start_kill` retries it, and R counts
/// it as failed; another tree's send succeeds (what did arrive). Sabotage: Signalled regardless -> red.
#[test]
fn r_kill_failed_a_failed_send_leaves_the_tree_pending_and_is_counted() {
    let mut fake = Fake::new();
    fake.refuse_group
        .insert(3001, rustix::io::Errno::PERM.raw_os_error());
    let ends = [end(3001, EndState::Pending), end(3002, EndState::Pending)];
    let report = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(fake.calls(), [Call::Group(3001), Call::Group(3002)]);
    assert_eq!(
        state_of(&ends[0]),
        EndState::Pending,
        "a failed send leaves the tree for start_kill"
    );
    assert_eq!(state_of(&ends[1]), EndState::Signalled);
    assert_eq!(raws(&report.failed), [3001]);
    assert_eq!(raws(&report.signalled), [3002]);
}

/// D5 for K: a leader whose ownership is not shown gets no send and its ending is named, Gone and Unproven apart;
/// an owned one is killed. Sabotage: K sends on Gone -> red at the call log.
#[test]
fn r_silent_end_k_names_a_gone_or_unproven_leader_and_sends_it_nothing() {
    let mut fake = Fake::new();
    fake.probes.insert(4001, Probe::Gone);
    fake.probes.insert(4002, Probe::Unproven);
    let ends = [
        end(4001, EndState::Pending),
        end(4002, EndState::Pending),
        end(4003, EndState::Pending),
    ];
    let report = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(fake.calls(), [Call::Group(4003)]);
    assert_eq!(raws(&report.refused_gone), [4001]);
    assert_eq!(raws(&report.unproven), [4002]);
    assert_eq!(raws(&report.signalled), [4003]);
}

/// R-K-order: 50 trees of 10 members, each identity check costing 10 ms against a 2 s budget, so the member walk
/// cannot finish. Every leader's kill precedes every member kill; K returns by the deadline (at most one check
/// late: it never starts a check after it); and `unvisited` names exactly the members neither killed nor skipped,
/// read from the witness log (A4). Sabotage: members walked per tree before the next leader -> red at the order.
#[test]
fn r_k_order_leaders_first_then_members_until_the_deadline_and_the_rest_unvisited() {
    let mut fake = Fake::new();
    // limit-under-test (injected-clock): the fake clock advances by this per gate, no real wait
    fake.gate_cost = Duration::from_millis(10);
    let start = fake.now();
    let deadline = start + Duration::from_secs(2);
    let mut all_members = Vec::new();
    let ends: Vec<_> = (0..50)
        .map(|t| {
            let leader = 5000 + t * 100;
            let end = end(leader, EndState::Pending);
            let members: Vec<Member> = (1..=10)
                .map(|m| Member {
                    pid: pid(leader + m),
                    start_time: 1,
                })
                .collect();
            all_members.extend(members.iter().map(|m| raw(m.pid)));
            end.lock().expect("lock").members = members;
            end
        })
        .collect();
    let report = kill_at_return(&ends, &fake, deadline);
    let calls = fake.calls();
    let groups = calls.iter().filter(|c| matches!(c, Call::Group(_))).count();
    assert_eq!(groups, 50, "every leader is killed");
    let first_member = calls
        .iter()
        .position(|c| matches!(c, Call::Member(_)))
        .unwrap_or(calls.len());
    assert!(
        calls[..first_member]
            .iter()
            .all(|c| matches!(c, Call::Group(_))),
        "leaders first: {calls:?}"
    );
    assert!(
        calls[first_member..]
            .iter()
            .all(|c| matches!(c, Call::Member(_))),
        "then members: {calls:?}"
    );
    assert!(
        fake.now() <= deadline + fake.gate_cost,
        "K returns by the deadline"
    );
    let killed: Vec<i32> = calls
        .iter()
        .filter_map(|c| {
            if let Call::Member(p) = c {
                Some(*p)
            } else {
                None
            }
        })
        .collect();
    assert!(
        !killed.is_empty() && killed.len() < all_members.len(),
        "the walk started and was cut by the deadline"
    );
    let mut left: Vec<i32> = all_members
        .iter()
        .copied()
        .filter(|m| !killed.contains(m))
        .collect();
    left.sort_unstable();
    let mut unvisited = raws(&report.unvisited);
    unvisited.sort_unstable();
    assert_eq!(unvisited, left, "unvisited names exactly the members left");
}

/// R-report: the exact key set (A2, a pin: the names are fixed here), and when the line is written. Hurried-only:
/// the line exists and names the pid. Signalled: the line names the pid. Nothing to report: no line. Sabotage:
/// the line written only when something was signalled -> red at the hurried-only case.
#[test]
fn r_report_the_key_set_and_when_the_warn_line_is_written() {
    let names: Vec<&str> = Report::default()
        .fields()
        .iter()
        .map(|(name, _)| *name)
        .collect();
    assert_eq!(
        names,
        [
            "signalled",
            "refused_gone",
            "unproven",
            "failed",
            "busy",
            "in_flight",
            "skipped_identity",
            "unvisited",
            "hurried"
        ]
    );
    let hurried = Report {
        hurried: vec![pid(6001)],
        ..Report::default()
    };
    let line = hurried.line().expect("a hurried tree is always reported");
    assert!(line.contains("6001") && line.contains("hurried"), "{line}");
    let signalled = Report {
        signalled: vec![pid(6002)],
        ..Report::default()
    };
    let line = signalled.line().expect("a signalled tree is reported");
    assert!(line.contains("6002"), "{line}");
    assert_eq!(
        Report::default().line(),
        None,
        "no line when every tree was reaped in time"
    );
}

/// R-cutoff-hurried: a SIGTERM 50 ms before `slack_end` pulls the kill below `term_sent_at` + 100 ms: cut to
/// `slack_end` and hurried. Both sides (A1): 150 ms before `slack_end` -> cut to `slack_end`, not hurried. 100 ms is
/// a literal, asserted equal to `MIN_PHASE` (A8). Sabotage: no hurried mark on the cutoff -> red.
#[test]
fn r_cutoff_hurried_a_kill_cut_below_min_phase_after_sigterm_is_hurried() {
    // limit-under-test (injected-clock): MIN_PHASE pinned as a literal (A8), no wait
    assert_eq!(super::super::reaper::MIN_PHASE, Duration::from_millis(100));
    let term = Instant::now();
    // limit-under-test (injected-clock): instants handed straight to the pure cut
    let planned = term + Duration::from_millis(300);
    // limit-under-test (injected-clock): instants handed straight to the pure cut
    let near = term + Duration::from_millis(50);
    assert_eq!(cut_kill(term, planned, near), (near, true));
    // limit-under-test (injected-clock): instants handed straight to the pure cut
    let far = term + Duration::from_millis(150);
    assert_eq!(cut_kill(term, planned, far), (far, false));
}

/// R-K-hurried, the in-memory half (the PEER half with a real reaper is in the real rows): K's kill 40 ms after a
/// tree's SIGTERM marks it hurried, in the `TreeEnd` and in R; 150 ms after does not (A1). Sabotage: K does not check
/// `term_sent_at` -> red.
#[test]
fn r_k_hurried_k_marks_a_tree_it_kills_too_soon_after_its_sigterm() {
    let fake = Fake::new();
    let now = fake.now();
    let soon = end(7001, EndState::Pending);
    // limit-under-test (injected-clock): a staged SIGTERM instant on the fake clock
    soon.lock().expect("lock").term_sent_at = now.checked_sub(Duration::from_millis(40));
    let late = end(7002, EndState::Pending);
    // limit-under-test (injected-clock): a staged SIGTERM instant on the fake clock
    late.lock().expect("lock").term_sent_at = now.checked_sub(Duration::from_millis(150));
    let report = kill_at_return(
        &[Arc::clone(&soon), Arc::clone(&late)],
        &fake,
        fake.far_deadline(),
    );
    assert_eq!(fake.calls(), [Call::Group(7001), Call::Group(7002)]);
    assert!(
        soon.lock().expect("lock").hurried,
        "killed 40 ms after its SIGTERM"
    );
    assert!(
        !late.lock().expect("lock").hurried,
        "killed 150 ms after its SIGTERM"
    );
    assert_eq!(raws(&report.hurried), [7001]);
}

/// A tree in `state` whose members are `pids` (start time = pid).
fn end_with(n: i32, state: EndState, pids: &[i32]) -> Arc<Mutex<TreeEnd>> {
    let tree = end(n, state);
    tree.lock().expect("lock").members = pids
        .iter()
        .map(|&p| Member {
            pid: pid(p),
            start_time: u64::try_from(p).expect("positive"),
        })
        .collect();
    tree
}

/// F5a: a tree already Signalled before K ran (its sweep may have left survivors) gets no second group kill, but
/// its members are still walked, and one K kills is in neither list. Red when K skips every tree not Pending.
#[test]
fn f5a_k_walks_the_members_of_a_tree_signalled_before_it() {
    let fake = Fake::new();
    let ends = [end_with(8001, EndState::Signalled, &[8101])];
    let report = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(
        fake.calls(),
        [Call::Member(8101)],
        "the surviving member of a signalled tree was not walked"
    );
    assert!(report.failed.is_empty(), "{report:?}");
    assert!(report.skipped_identity.is_empty(), "{report:?}");
    assert!(
        report.signalled.is_empty(),
        "no second group kill: {report:?}"
    );
}

/// F5b: the members of a tree K signals now are walked before those of a tree found already Signalled, whatever
/// the order of publication; with time for two members only, `unvisited` names exactly the other tree's two.
/// Red when the members are walked in the order the trees were met.
#[test]
fn f5b_members_of_trees_k_signals_come_before_those_signalled_earlier() {
    let mut fake = Fake::new();
    // limit-under-test (injected-clock): the fake clock advances by this per member, no real wait
    fake.gate_cost = Duration::from_secs(1);
    let ends = [
        end_with(8201, EndState::Signalled, &[8211, 8212]),
        end_with(8202, EndState::Pending, &[8221, 8222]),
    ];
    let deadline = fake.clock.get() + Duration::from_millis(1500);
    let report = kill_at_return(&ends, &fake, deadline);
    assert_eq!(
        fake.calls(),
        [Call::Group(8202), Call::Member(8221), Call::Member(8222)],
        "a member of the tree signalled earlier went first"
    );
    assert_eq!(raws(&report.unvisited), [8211, 8212]);
}

/// F5c: a Reaped tree's members get nothing at all. Red when K walks the members of a reaped tree.
#[test]
fn f5c_k_never_touches_the_members_of_a_reaped_tree() {
    let fake = Fake::new();
    let ends = [end_with(8301, EndState::Reaped, &[8311, 8312])];
    let report = kill_at_return(&ends, &fake, fake.far_deadline());
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());
    assert_eq!(report, Report::default());
}

/// M7 at K: the two refusals land in different lists, because they tell an operator opposite things: an identity
/// loss means nothing of ours is at that pid, a failure means a process of ours is still alive. Red when every
/// refusal is filed under `skipped_identity`.
#[test]
fn m7_k_files_an_identity_loss_and_a_failure_apart() {
    let mut fake = Fake::new();
    fake.stale.push(8411);
    fake.unkillable.push(8412);
    let ends = [end_with(8401, EndState::Pending, &[8411, 8412])];
    let report = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(raws(&report.skipped_identity), [8411]);
    assert_eq!(
        raws(&report.failed),
        [8412],
        "a member still ours and alive was not named failed"
    );
}

/// R-busy, the passes' source: a tree the final pass found held, released by the time R is read and still
/// Pending, stays `busy`, since the return never acted on it and `settle` sees a free lock. Sabotage: merge
/// drops the final pass's busy list -> red.
#[test]
fn r_busy_a_tree_held_through_the_final_pass_and_released_before_r_stays_busy() {
    let held_then_freed = end(9001, EndState::Pending);
    let last = Report {
        busy: vec![pid(9001)],
        ..Report::default()
    };
    let mut left = Report::default();
    left.merge(last);
    left.settle(&[(pid(9001), held_then_freed)]);
    assert_eq!(raws(&left.busy), [9001]);
}

/// R-busy, `settle`'s source: a tree the final pass found free and signalled, held when R is read (the reaper
/// stepping it), is named `busy`: its ending is not confirmed at the return. Sabotage: `settle` skips a held
/// lock -> red.
#[test]
fn r_busy_a_tree_held_when_r_is_read_is_named_busy() {
    let ending = end(9002, EndState::Signalled);
    let last = Report {
        signalled: vec![pid(9002)],
        ..Report::default()
    };
    let mut left = Report::default();
    left.merge(last);
    let _held = ending.lock().expect("lock");
    left.settle(&[(pid(9002), Arc::clone(&ending))]);
    assert_eq!(raws(&left.busy), [9002]);
}

/// C2: a Released ending (its tree dropped before its leader was reaped or signalled, so the pid may name
/// another process) gets no probe and no group kill; it is named `refused_gone`, and its members still go through
/// the identity gate. Sabotage: Released treated as Pending -> a group kill -> red.
#[test]
fn r_released_k_sends_nothing_to_a_released_leader_and_names_it() {
    let fake = Fake::new();
    let ends = [end_with(9101, EndState::Released, &[9111])];
    let report = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(fake.calls(), [Call::Member(9111)], "the leader got nothing");
    assert_eq!(raws(&report.refused_gone), [9101]);
    assert!(report.signalled.is_empty(), "{report:?}");
}

/// H6: a leader that is Gone, Unproven or refuses its group kill still has its recorded members walked, each
/// through the identity gate. Sabotage: members queued only after a landed group kill -> red.
#[test]
fn r_members_k_walks_the_members_whatever_the_leader_answers() {
    let mut fake = Fake::new();
    fake.probes.insert(9201, Probe::Gone);
    fake.probes.insert(9202, Probe::Unproven);
    fake.refuse_group
        .insert(9203, rustix::io::Errno::PERM.raw_os_error());
    let ends = [
        end_with(9201, EndState::Pending, &[9211]),
        end_with(9202, EndState::Pending, &[9221]),
        end_with(9203, EndState::Pending, &[9231]),
    ];
    let report = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(
        fake.calls(),
        [
            Call::Group(9203),
            Call::Member(9211),
            Call::Member(9221),
            Call::Member(9231)
        ]
    );
    assert_eq!(raws(&report.failed), [9203]);
}

/// G2: the fold never names a pid the stop killed or a leader it signalled. A member K left unvisited and the
/// final pass killed; one K killed that the final pass then found gone (skipped by identity); a leader K never
/// reached that the final pass signalled: none stays listed but `signalled`. Sabotage: the fold keeps the passes'
/// lists as they are -> red.
#[test]
fn r_fold_the_warn_line_never_names_a_pid_the_stop_killed() {
    let mut left = Report {
        unvisited: vec![pid(9501), pid(9511)],
        killed: vec![pid(9512)],
        ..Report::default()
    };
    let last = Report {
        signalled: vec![pid(9501)],
        killed: vec![pid(9511)],
        skipped_identity: vec![pid(9512)],
        ..Report::default()
    };
    left.merge(last);
    assert!(
        left.unvisited.is_empty() && left.skipped_identity.is_empty(),
        "{left:?}"
    );
    assert_eq!(raws(&left.signalled), [9501]);
}

/// Design (d) at the fold: two leaders published past the snapshot budget, so no member of either is on record.
/// K signals both and still names them `unvisited`; the final pass finds them signalled. In the wait one is reaped
/// and one stays signalled: both stay `unvisited` through `merge` and `settle`, since their descendants were never
/// reached. Sabotage: the fold drops a pid it signalled or saw reaped from `unvisited` whatever its record -> red.
#[test]
fn r_unrecorded_a_leader_with_no_members_on_record_stays_unvisited_through_the_fold() {
    let fake = Fake::new();
    let reaped_in_wait = end(9601, EndState::Pending);
    let still_signalled = end(9602, EndState::Pending);
    for tree in [&reaped_in_wait, &still_signalled] {
        tree.lock().expect("lock").unrecorded = true;
    }
    let ends = [Arc::clone(&reaped_in_wait), Arc::clone(&still_signalled)];
    let mut left = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(raws(&left.signalled), [9601, 9602]);
    assert_eq!(raws(&left.unvisited), [9601, 9602]);
    let last = kill_at_return(&ends, &fake, fake.far_deadline());
    assert_eq!(
        fake.calls(),
        [Call::Group(9601), Call::Group(9602)],
        "the final pass sends nothing to a tree K signalled"
    );
    reaped_in_wait.lock().expect("lock").state = EndState::Reaped;
    left.merge(last);
    left.settle(&[(pid(9601), reaped_in_wait), (pid(9602), still_signalled)]);
    assert_eq!(raws(&left.unvisited), [9601, 9602], "{left:?}");
    assert_eq!(raws(&left.signalled), [9602], "{left:?}");
}

/// M9: admission only moves on: a copy asking for `Finalized` after `Closed` leaves it `Closed`, so a later
/// handover still kills at once. Sabotage: the copy sets admission as asked -> red.
#[test]
fn r_admission_never_moves_back() {
    let mut published = Published::default();
    let _ = published.take_copy(Admission::Closed);
    let _ = published.take_copy(Admission::Finalized);
    let (_, admission) = published.publish(pid(9301));
    assert_eq!(admission, Admission::Closed);
}

/// M10: publication prunes only now and then, yet a long-lived gateway's list stays bounded: a thousand
/// handovers, each reaped before the next publishes, leave the list short. Sabotage: publish never prunes -> red.
#[test]
fn r_published_the_list_stays_bounded_over_many_reaped_handovers() {
    let mut published = Published::default();
    for n in 1..=1000 {
        let (end, _) = published.publish(pid(n));
        published.landed(&end);
        end.lock().expect("lock").state = EndState::Reaped;
    }
    assert!(
        published.copy().len() <= 32,
        "the list grew to {}",
        published.copy().len()
    );
}

/// H3: past the deadline a held entry is not tried again. Three trees are held through the first pass; at the
/// retry two are free, and the first one's group kill takes the clock past the deadline: the second is not tried
/// and is named busy with the third. Sabotage: the retry checks the deadline once per round -> two group kills ->
/// red.
#[test]
fn r_deadline_a_held_entry_is_not_retried_past_the_deadline() {
    use std::sync::mpsc;
    /// Releases the held trees at the retry's first look at the clock; a group kill costs past the deadline.
    struct Retry {
        clock: Cell<Instant>,
        deadline: Instant,
        looks: Cell<u32>,
        release: RefCell<Option<mpsc::Sender<()>>>,
        released: mpsc::Receiver<()>,
        calls: RefCell<Vec<Call>>,
    }
    impl Ports for Retry {
        fn now(&self) -> Instant {
            self.looks.set(self.looks.get() + 1);
            // Three looks in the first pass (one per entry), then the retry's own.
            if self.looks.get() == 4
                && let Some(release) = self.release.borrow_mut().take()
            {
                release.send(()).expect("the holder waits");
                self.released.recv().expect("the holder released");
            }
            self.clock.get()
        }
        fn probe(&self, _: Pid) -> Probe {
            Probe::Running
        }
        fn kill_group(&self, leader: Pid) -> Result<(), i32> {
            self.calls.borrow_mut().push(Call::Group(raw(leader)));
            // limit-under-test (injected-clock): the hand clock jumps past the deadline, nothing waits
            self.clock.set(self.deadline + Duration::from_millis(1));
            Ok(())
        }
        fn kill_member(&self, _: Member, _: Instant) -> Result<(), MemberRefused> {
            Ok(())
        }
    }
    let ends = [
        end(9401, EndState::Pending),
        end(9402, EndState::Pending),
        end(9403, EndState::Pending),
    ];
    let (release, go) = mpsc::channel::<()>();
    let (done, released) = mpsc::channel::<()>();
    let (holding, held) = mpsc::channel::<()>();
    let to_hold: Vec<_> = ends.iter().map(Arc::clone).collect();
    let holder = std::thread::spawn(move || {
        let guards: Vec<_> = to_hold
            .iter()
            .map(|end| end.lock().expect("lock"))
            .collect();
        holding.send(()).expect("the row waits");
        go.recv().expect("the retry looks");
        // The first two are freed for the retry; the third stays held to the end.
        let mut guards = guards.into_iter();
        drop(guards.next());
        drop(guards.next());
        done.send(()).expect("the retry waits");
        let _third = guards.next();
        let _ = go.recv();
    });
    held.recv().expect("premise: all three held");
    let start = Instant::now();
    let ports = Retry {
        clock: Cell::new(start),
        deadline: start + Duration::from_secs(10),
        looks: Cell::new(0),
        release: RefCell::new(Some(release)),
        released,
        calls: RefCell::new(Vec::new()),
    };
    // The pids beside the locks, as published: `kill_at_return` would block on the held locks to read them.
    let published: Vec<_> = [9401, 9402, 9403]
        .into_iter()
        .zip(&ends)
        .map(|(n, end)| (pid(n), Arc::clone(end)))
        .collect();
    let report = kill_published(&published, &ports, ports.deadline);
    let calls = ports.calls.borrow().clone();
    drop(ports);
    holder.join().expect("the holder ends");
    assert_eq!(
        calls,
        [Call::Group(9401)],
        "only the first freed tree was killed"
    );
    assert_eq!(raws(&report.busy), [9402, 9403]);
}

/// R-released-settle: K's group kill fails on a Pending tree (EPERM), the tree is then dropped (Released), and the
/// final pass names it `refused_gone`: R names one outcome for the ending, the latest. Sabotage: settle leaves a
/// Released leader's earlier failure -> red.
#[test]
fn r_released_settle_names_one_outcome_for_a_released_leader() {
    let mut fake = Fake::new();
    fake.refuse_group.insert(1301, 1);
    let e = end(1301, EndState::Pending);
    let mut k = kill_at_return(std::slice::from_ref(&e), &fake, fake.far_deadline());
    assert_eq!(raws(&k.failed), [1301], "premise: K's kill failed");
    e.lock().expect("lock").state = EndState::Released;
    let last = kill_at_return(std::slice::from_ref(&e), &fake, fake.far_deadline());
    k.merge(last);
    k.settle(&[(pid(1301), Arc::clone(&e))]);
    assert_eq!(raws(&k.refused_gone), [1301], "the latest outcome: {k:?}");
    assert!(
        k.failed.is_empty(),
        "a Released leader is still named failed: {k:?}"
    );
}
