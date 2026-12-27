// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The escapee scan through a scripted process table: a pass that reads
//! every listed identity and marker and finds nothing marked and nothing
//! unresolved ends the scan clean; anything else costs another pass, and
//! the deadline ends it unclean. The clock is the table's, so no row sleeps.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

use super::super::watchdog::Kill;
use super::{DEADLINE, Preview, Scanned, Table, Unnamed, Why, scan};
use crate::transport::procargs::{Ident, Killed, Listed, Mark};

const OWN: u32 = 1;
const UID: u32 = 501;
const ROOT: u64 = 1_000;

/// One scripted process; what each read answers, pass by pass.
#[derive(Clone)]
struct Proc {
    uniqueid: u64,
    idversion: u32,
    ruid: u32,
    euid: u32,
    zombie: bool,
    /// Listed from this pass on, up to (not including) `until_pass`.
    from_pass: usize,
    until_pass: usize,
    /// The identity read answers this instead, at the first read only.
    first_read: Option<Ident>,
    /// Each marker read in turn; the last repeats.
    marks: VecDeque<Mark>,
    /// The idversion the second read sees, once (an exec between reads).
    exec_between: Option<u32>,
    /// What a kill answers, and whether a sent one leaves a zombie.
    kill: Killed,
    /// The first kill answers ESRCH and the process takes this idversion
    /// (an exec just before the kill).
    exec_before_kill: Option<u32>,
}

fn live(uniqueid: u64, mark: Mark) -> Proc {
    Proc {
        uniqueid,
        idversion: 1,
        ruid: UID,
        euid: UID,
        zombie: false,
        from_pass: 0,
        until_pass: usize::MAX,
        first_read: None,
        marks: VecDeque::from([mark]),
        exec_between: None,
        kill: Killed::Sent,
        exec_before_kill: None,
    }
}

#[derive(Default)]
struct Fake {
    procs: BTreeMap<u32, Proc>,
    /// The fill used every slot: the list may be cut.
    cut: bool,
    listing_fails: bool,
    /// Every list from this pass on fails.
    fails_from: Option<usize>,
    clock: Duration,
    /// Added to the clock by every identity read.
    per_read: Duration,
    passes: usize,
    /// (pid, idversion, clock) of every kill asked for.
    kills: Vec<(u32, u32, Duration)>,
    /// Pids whose current read is the second of a pass.
    second: Vec<u32>,
}

impl Table for Fake {
    fn listing(&mut self) -> Option<Listed> {
        let pass = self.passes;
        self.passes += 1;
        if self.listing_fails || self.fails_from.is_some_and(|from| pass >= from) {
            return None;
        }
        let pids: Vec<u32> = self
            .procs
            .iter()
            .filter(|(_, p)| p.from_pass <= pass && pass < p.until_pass)
            .map(|(pid, _)| *pid)
            .chain([OWN])
            .collect();
        Some(if self.cut {
            Listed::MaybeCut(pids)
        } else {
            Listed::Whole(pids)
        })
    }

    fn identity(&mut self, pid: u32) -> Ident {
        self.clock += self.per_read;
        let second = self.second.contains(&pid);
        self.second.retain(|p| *p != pid);
        let Some(p) = self.procs.get_mut(&pid) else {
            return Ident::Gone;
        };
        if !second && let Some(once) = p.first_read.take() {
            return once;
        }
        if second && let Some(new) = p.exec_between.take() {
            p.idversion = new;
        }
        Ident::Known {
            uniqueid: p.uniqueid,
            idversion: p.idversion,
            ruid: p.ruid,
            euid: p.euid,
            zombie: p.zombie,
        }
    }

    fn marked(&mut self, pid: u32) -> Mark {
        // The marker read sits between a pid's two identity reads.
        self.second.push(pid);
        let Some(p) = self.procs.get_mut(&pid) else {
            return Mark::Unreadable;
        };
        if p.marks.len() > 1 {
            p.marks.pop_front().unwrap_or(Mark::Unreadable)
        } else {
            p.marks.front().copied().unwrap_or(Mark::Unreadable)
        }
    }

    fn kill(&mut self, pid: u32, idversion: u32) -> Killed {
        self.kills.push((pid, idversion, self.clock));
        let Some(p) = self.procs.get_mut(&pid) else {
            return Killed::NoSuchIdentity;
        };
        if let Some(new) = p.exec_before_kill.take() {
            p.idversion = new;
        }
        if p.idversion != idversion {
            return Killed::NoSuchIdentity;
        }
        if p.kill == Killed::Sent {
            p.zombie = true;
        }
        p.kill
    }

    fn now(&mut self) -> Duration {
        self.clock
    }

    fn idle(&mut self, pause: Duration) {
        self.clock += pause;
    }
}

fn fake(procs: &[(u32, Proc)]) -> Fake {
    Fake {
        procs: procs.iter().cloned().collect(),
        ..Fake::default()
    }
}

fn run(table: &mut Fake) -> Scanned {
    let preview = Preview {
        root: ROOT,
        own: OWN,
        uid: UID,
    };
    scan(table, Kill::Signalled, preview)
}

#[test]
fn an_unmarked_table_is_clean_in_one_pass() {
    let mut table = fake(&[(11, live(ROOT + 1, Mark::Absent))]);
    let found = run(&mut table);
    assert!(found.clean, "{found:?}");
    assert_eq!(table.passes, 1);
    assert!(table.kills.is_empty());
}

#[test]
fn the_gateway_another_user_and_older_processes_are_out() {
    let mut other = live(ROOT + 1, Mark::Present);
    other.ruid = 0;
    let mut setuid = live(ROOT + 2, Mark::Present);
    setuid.euid = 0;
    let mut denied = live(ROOT + 3, Mark::Present);
    denied.first_read = Some(Ident::Denied);
    let older = live(ROOT - 1, Mark::Present);
    let procs = [
        (OWN, live(ROOT + 4, Mark::Present)),
        (11, other),
        (12, setuid),
        (13, denied),
        (14, older),
    ];
    let mut table = fake(&procs);
    let found = run(&mut table);
    assert!(table.kills.is_empty(), "{:?}", table.kills);
    assert!(found.clean, "{found:?}");
}

#[test]
fn a_marked_process_is_killed_by_identity_and_killed_once_clean() {
    let mut table = fake(&[(11, live(ROOT + 1, Mark::Present))]);
    let found = run(&mut table);
    assert_eq!(table.kills.len(), 1);
    let (pid, version, _) = table.kills[0];
    assert_eq!((pid, version), (11, 1), "pid and idversion");
    // Pass 1 kills, pass 2 sees a first-seen zombie, pass 3 settles it.
    assert_eq!(table.passes, 3);
    assert_eq!(found.killed, vec![11]);
    assert!(found.clean, "{found:?}");
}

#[test]
fn a_zombie_seen_for_the_first_time_costs_one_pass() {
    let mut zombie = live(ROOT + 1, Mark::Absent);
    zombie.zombie = true;
    let mut table = fake(&[(11, zombie)]);
    let found = run(&mut table);
    assert_eq!(table.passes, 2);
    assert!(found.clean, "{found:?}");
}

#[test]
fn a_parent_dead_before_its_read_leaves_its_child_found() {
    // 20 forked after the list and is a zombie by its read; its child 21
    // shows only in the next list, and is killed.
    let mut parent = live(ROOT + 1, Mark::Present);
    parent.zombie = true;
    let mut child = live(ROOT + 2, Mark::Present);
    child.from_pass = 1;
    let mut table = fake(&[(20, parent), (21, child)]);
    let found = run(&mut table);
    assert_eq!(found.killed, vec![21], "{found:?}");
    assert!(found.clean);
}

/// A table holding only `p` at pid 11 is unresolved in its first pass and
/// clean in its second.
fn costs_one_pass(p: Proc) {
    let mut table = fake(&[(11, p)]);
    let found = run(&mut table);
    assert_eq!(table.passes, 2, "unresolved once");
    assert!(found.clean, "{found:?}");
}

#[test]
fn a_pid_gone_before_its_read_costs_a_pass() {
    let mut gone = live(ROOT + 1, Mark::Absent);
    gone.until_pass = 1;
    gone.first_read = Some(Ident::Gone);
    costs_one_pass(gone);
}

#[test]
fn a_failed_read_costs_a_pass() {
    let mut failed = live(ROOT + 1, Mark::Absent);
    failed.first_read = Some(Ident::Failed);
    costs_one_pass(failed);
}

#[test]
fn an_exec_between_the_reads_costs_a_pass() {
    let mut exec = live(ROOT + 1, Mark::Absent);
    exec.exec_between = Some(9);
    costs_one_pass(exec);
}

#[test]
fn an_unreadable_marker_costs_a_pass() {
    let mut unreadable = live(ROOT + 1, Mark::Absent);
    unreadable.marks = VecDeque::from([Mark::Unreadable, Mark::Absent]);
    costs_one_pass(unreadable);
}

/// Kills "a process that may be a stranger's is named as the preview's": a
/// marker nobody could read ends the scan unclean and names no pid.
#[test]
fn what_never_resolves_ends_unclean_at_the_deadline_and_names_nobody() {
    let mut table = fake(&[(11, live(ROOT + 1, Mark::Unreadable))]);
    let found = run(&mut table);
    assert!(!found.clean);
    assert!(found.reported.is_empty(), "{found:?}");
    assert!(!found.settled, "{found:?}");
    let open = BTreeMap::from([(Unnamed::ChangedOrUnreadable, 1)]);
    assert_eq!(found.unnamed, open);
    assert_eq!(table.now(), DEADLINE);
}

/// Kills "a pid is named though its process changed around the read": it may
/// be a stranger's by then, whatever the marker said, so it is only counted.
#[test]
fn a_marked_process_that_changes_around_its_read_is_not_named() {
    let mut p = live(ROOT + 1, Mark::Present);
    p.exec_between = Some(9);
    let mut table = fake(&[(11, p)]);
    let first = super::one_pass(
        &mut table,
        Preview {
            root: ROOT,
            own: OWN,
            uid: UID,
        },
        &BTreeSet::new(),
        &mut super::Kills::default(),
        DEADLINE,
    );
    assert!(first.marked.is_empty(), "{:?}", first.marked);
    let open = BTreeMap::from([(Unnamed::ChangedOrUnreadable, 1)]);
    assert_eq!(first.unnamed, open);
    assert!(table.kills.is_empty(), "{:?}", table.kills);
}

#[test]
fn a_failed_or_possibly_cut_list_is_never_clean() {
    let mut table = fake(&[]);
    table.listing_fails = true;
    let found = run(&mut table);
    assert!(!found.clean && found.doubt, "failed list: {found:?}");
    // The size query's cap reached: the kernel may have cut the list.
    let mut table = fake(&[(11, live(ROOT + 1, Mark::Absent))]);
    table.cut = true;
    let found = run(&mut table);
    assert!(!found.clean && found.doubt, "cut list: {found:?}");
}

#[test]
fn no_kill_goes_out_after_the_deadline() {
    let procs: Vec<(u32, Proc)> = (10..30)
        .map(|pid| (pid, live(ROOT + u64::from(pid), Mark::Present)))
        .collect();
    let mut table = fake(&procs);
    // The table's clock: each read moves it 50 ms, so the deadline falls
    // among the kills of the first pass.
    // limit-under-test (injected-clock): the table's own clock, no wall clock is read
    table.per_read = Duration::from_millis(50);
    let found = run(&mut table);
    assert!(!found.clean);
    assert!(!table.kills.is_empty(), "some kills went out in time");
    let in_time = table.kills.iter().all(|(_, _, at)| *at < DEADLINE);
    assert!(in_time, "{:?}", table.kills);
    assert!(table.kills.len() < 20, "not every one was reached");
    assert!(found.killed.is_empty(), "never called killed when unclean");
    assert_eq!(found.signalled.len(), table.kills.len());
}

#[test]
fn an_esrch_kill_is_no_kill_and_the_next_pass_decides() {
    // The kill answers ESRCH (an exec took a new idversion just before it);
    // the next pass reads the process under its new version and kills it.
    let mut p = live(ROOT + 1, Mark::Present);
    p.exec_before_kill = Some(9);
    let mut table = fake(&[(11, p)]);
    let found = run(&mut table);
    let asked: Vec<(u32, u32)> = table.kills.iter().map(|(p, v, _)| (*p, *v)).collect();
    assert_eq!(
        asked,
        vec![(11, 1), (11, 9)],
        "the second kill uses the new version"
    );
    assert_eq!(found.killed, vec![11], "{found:?}");
    assert!(found.clean, "{found:?}");
}

#[test]
fn a_refused_kill_is_reported_and_unclean() {
    let mut p = live(ROOT + 1, Mark::Present);
    p.kill = Killed::Failed;
    let mut table = fake(&[(11, p)]);
    let found = run(&mut table);
    assert!(!found.clean);
    assert_eq!(found.reported, vec![11]);
    assert_eq!(found.why, BTreeMap::from([(11, Why::KillRefused)]));
}

/// Kills "a refused kill drops out of the report when the last list fails":
/// the last pass names nobody, the report still names the pid.
#[test]
fn a_refused_kill_stays_reported_when_the_last_list_fails() {
    let mut p = live(ROOT + 1, Mark::Present);
    p.kill = Killed::Failed;
    let mut table = fake(&[(11, p)]);
    table.fails_from = Some(1);
    let found = run(&mut table);
    assert!(!found.clean);
    assert_eq!(found.reported, vec![11], "{found:?}");
}

#[test]
fn a_group_kill_that_did_not_take_is_unclean() {
    let mut table = fake(&[]);
    let preview = Preview {
        root: ROOT,
        own: OWN,
        uid: UID,
    };
    assert!(!scan(&mut table, Kill::NotTaken, preview).clean);
}

#[test]
fn the_marker_entry_is_the_whole_name_and_value() {
    assert_eq!(super::marker_entry("p1"), b"MCP_PREVIEW_MARK=p1".to_vec());
}
