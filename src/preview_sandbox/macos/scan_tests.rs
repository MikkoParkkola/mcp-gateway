// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The escapee scan through a scripted process table: a marked live process
//! of ours, started since the preview, is stopped, read again and killed,
//! and called killed only once a later pass sees it gone; everything else
//! the scan cannot prove gone or not the preview's is reported, and the
//! result is then unclean. The clock is the script's, so the 2 s deadline is
//! exact and no row sleeps.

use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use super::{DEADLINE, GroupKill, Scanned, Table, scan};
use crate::transport::procargs::{Mark, Seen, Signal, Signalled};

const OWN: u32 = 1;
const SINCE: u64 = 1_000;

/// One scripted process.
#[derive(Clone)]
struct Proc {
    start: u64,
    ours: bool,
    state: Life,
    /// Each marker read in turn; the last repeats.
    marks: VecDeque<Mark>,
    /// The answer a stop gets, and whether a sent one is seen stopped.
    stop: Signalled,
    stops: bool,
    /// The answer a kill gets, and what a sent one leaves.
    kill: Signalled,
    after_kill: AfterKill,
    /// The pass the process first appears in the listing.
    from_pass: usize,
    /// Read as another process at the same pid once stopped (a reuse).
    reused_after_stop: bool,
}

/// Where a scripted process is in its life.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Life {
    Running,
    Stopped,
    Zombie,
    Gone,
}

#[derive(Clone, Copy)]
enum AfterKill {
    Gone,
    Zombie,
    Lives,
}

fn marked(start: u64) -> Proc {
    Proc {
        start,
        ours: true,
        state: Life::Running,
        marks: VecDeque::from([Mark::Present]),
        stop: Signalled::Sent,
        stops: true,
        kill: Signalled::Sent,
        after_kill: AfterKill::Gone,
        from_pass: 0,
        reused_after_stop: false,
    }
}

#[derive(Default)]
struct Fake {
    procs: BTreeMap<u32, Proc>,
    /// Pids whose every read fails.
    unreadable_info: Vec<u32>,
    /// Pids the table may not read: another user's processes.
    foreign: Vec<u32>,
    /// Every listing fails.
    listing_fails: bool,
    clock: Duration,
    /// Added to the clock by every read of a process.
    per_read: Duration,
    passes: usize,
    sent: Vec<(u32, Signal)>,
}

impl Table for Fake {
    fn pids(&mut self) -> Option<Vec<u32>> {
        self.passes += 1;
        if self.listing_fails {
            return None;
        }
        let pass = self.passes - 1;
        Some(
            self.procs
                .iter()
                .filter(|(_, p)| p.from_pass <= pass && p.state != Life::Gone)
                .map(|(pid, _)| *pid)
                .chain([OWN])
                .collect(),
        )
    }

    fn seen(&mut self, pid: u32) -> Seen {
        self.clock += self.per_read;
        if self.unreadable_info.contains(&pid) {
            return Seen::Failed;
        }
        if self.foreign.contains(&pid) {
            return Seen::Foreign;
        }
        let Some(p) = self.procs.get(&pid) else {
            return Seen::Live {
                start: 0,
                ours: true,
                stopped: false,
            };
        };
        match p.state {
            Life::Zombie => return Seen::Zombie { start: p.start },
            Life::Gone => return Seen::Gone,
            Life::Running | Life::Stopped => {}
        }
        let stopped = p.state == Life::Stopped;
        let start = if p.reused_after_stop && stopped {
            p.start + 1
        } else {
            p.start
        };
        Seen::Live {
            start,
            ours: p.ours,
            stopped,
        }
    }

    fn marked(&mut self, pid: u32) -> Mark {
        let Some(p) = self.procs.get_mut(&pid) else {
            return Mark::Absent;
        };
        if p.marks.len() > 1 {
            p.marks.pop_front().unwrap_or(Mark::Unreadable)
        } else {
            p.marks.front().copied().unwrap_or(Mark::Unreadable)
        }
    }

    fn signal(&mut self, pid: u32, start: u64, signal: Signal) -> Signalled {
        let Some(p) = self.procs.get_mut(&pid) else {
            return Signalled::Moved;
        };
        if p.state == Life::Gone || (p.start != start && !p.reused_after_stop) {
            return Signalled::Moved;
        }
        self.sent.push((pid, signal));
        match signal {
            Signal::Stop => {
                if p.stop == Signalled::Sent && p.stops {
                    p.state = Life::Stopped;
                }
                p.stop
            }
            Signal::Cont => {
                p.state = Life::Running;
                Signalled::Sent
            }
            Signal::Kill => {
                if p.kill == Signalled::Sent {
                    match p.after_kill {
                        AfterKill::Gone => p.state = Life::Gone,
                        AfterKill::Zombie => p.state = Life::Zombie,
                        AfterKill::Lives => {}
                    }
                }
                p.kill
            }
        }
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
    scan(table, GroupKill::Took, SINCE, OWN)
}

fn kills(table: &Fake) -> usize {
    table
        .sent
        .iter()
        .filter(|(_, s)| *s == Signal::Kill)
        .count()
}

#[test]
fn a_marked_escapee_is_stopped_then_killed_and_called_killed_once_seen_gone() {
    let mut table = fake(&[(11, marked(SINCE + 5))]);
    let found = run(&mut table);
    assert_eq!(found.killed, vec![11]);
    assert!(found.reported.is_empty(), "{found:?}");
    assert!(found.clean);
    assert_eq!(table.sent, vec![(11, Signal::Stop), (11, Signal::Kill)]);
    assert!(table.passes >= 3, "a pass after the kill saw it gone");
}

#[test]
fn a_kill_that_leaves_a_zombie_is_killed() {
    let mut p = marked(SINCE + 5);
    p.after_kill = AfterKill::Zombie;
    let found = run(&mut fake(&[(11, p)]));
    assert_eq!(found.killed, vec![11]);
    assert!(found.clean);
}

#[test]
fn the_gateway_itself_is_never_a_candidate() {
    let mut table = fake(&[(OWN, marked(SINCE + 5))]);
    let found = run(&mut table);
    assert!(table.sent.is_empty(), "{:?}", table.sent);
    assert!(found.clean);
}

#[test]
fn an_older_start_is_skipped_and_an_equal_or_newer_one_is_a_candidate() {
    let mut table = fake(&[
        (11, marked(SINCE - 1)),
        (12, marked(SINCE)),
        (13, marked(SINCE + 1)),
    ]);
    let found = run(&mut table);
    assert_eq!(
        found.killed,
        vec![12, 13],
        "equal counts: the marker decides"
    );
    assert!(!table.sent.iter().any(|(pid, _)| *pid == 11));
}

#[test]
fn another_users_process_is_skipped() {
    let mut other = marked(SINCE + 5);
    other.ours = false;
    let mut table = fake(&[(11, other)]);
    let found = run(&mut table);
    assert!(table.sent.is_empty());
    assert!(found.clean);

    // One the table may not read at all is another user's too.
    let mut table = fake(&[(12, marked(SINCE + 5))]);
    table.foreign = vec![12];
    let found = run(&mut table);
    assert!(table.sent.is_empty());
    assert!(found.clean, "{found:?}");
}

#[test]
fn the_marker_entry_is_the_whole_name_and_value() {
    assert_eq!(super::marker_entry("p1"), b"MCP_PREVIEW_MARK=p1".to_vec());
}

#[test]
fn an_unmarked_process_is_left_alone() {
    let mut p = marked(SINCE + 5);
    p.marks = VecDeque::from([Mark::Absent]);
    let mut table = fake(&[(11, p)]);
    let found = run(&mut table);
    assert!(table.sent.is_empty());
    assert!(found.clean);
}

#[test]
fn an_unreadable_live_process_is_reported_never_killed() {
    let mut p = marked(SINCE + 5);
    p.marks = VecDeque::from([Mark::Unreadable]);
    let mut table = fake(&[(11, p)]);
    let found = run(&mut table);
    assert!(table.sent.is_empty(), "not proven ours: {:?}", table.sent);
    assert_eq!(found.reported, vec![11]);
    assert!(!found.clean);
}

#[test]
fn an_unreadable_process_that_ended_or_is_a_zombie_is_not_a_survivor() {
    // The marker read fails because the process ended (or died) between the
    // listing and the read; the second identity read shows it.
    for ended in [Life::Gone, Life::Zombie] {
        let mut p = marked(SINCE + 5);
        p.marks = VecDeque::from([Mark::Unreadable]);
        let mut table = fake(&[(11, p)]);
        // The first seen() answers Live; flip the process before the next.
        table.per_read = Duration::ZERO;
        let mut ending = EndingAfterFirstRead {
            inner: table,
            ended,
            reads: 0,
        };
        let found = scan(&mut ending, GroupKill::Took, SINCE, OWN);
        assert!(found.clean, "{found:?}");
        assert!(found.reported.is_empty());
    }
}

/// A table whose process 11 ends right after its first read.
struct EndingAfterFirstRead {
    inner: Fake,
    /// What the process is once it ended: gone, or a zombie.
    ended: Life,
    reads: usize,
}

impl Table for EndingAfterFirstRead {
    fn pids(&mut self) -> Option<Vec<u32>> {
        self.inner.pids()
    }
    fn seen(&mut self, pid: u32) -> Seen {
        let seen = self.inner.seen(pid);
        self.reads += 1;
        if pid == 11
            && self.reads == 1
            && let Some(p) = self.inner.procs.get_mut(&11)
        {
            p.state = self.ended;
        }
        seen
    }
    fn marked(&mut self, pid: u32) -> Mark {
        self.inner.marked(pid)
    }
    fn signal(&mut self, pid: u32, start: u64, signal: Signal) -> Signalled {
        self.inner.signal(pid, start, signal)
    }
    fn now(&mut self) -> Duration {
        self.inner.now()
    }
    fn idle(&mut self, pause: Duration) {
        self.inner.idle(pause);
    }
}

#[test]
fn a_failed_listing_is_unclean() {
    let mut table = fake(&[]);
    table.listing_fails = true;
    let found = run(&mut table);
    assert!(!found.clean, "absence from a failed listing proves nothing");
    assert!(table.passes > 1, "the scan listed again until its deadline");
}

#[test]
fn a_failed_process_read_is_unclean() {
    let mut table = fake(&[(11, marked(SINCE + 5))]);
    table.unreadable_info = vec![11];
    let found = run(&mut table);
    assert!(table.sent.is_empty());
    assert_eq!(found.reported, vec![11]);
    assert!(!found.clean);
}

#[test]
fn a_group_kill_that_did_not_take_is_unclean_though_nothing_is_found() {
    let mut table = fake(&[]);
    let found = scan(&mut table, GroupKill::DidNotTake, SINCE, OWN);
    assert!(found.reported.is_empty());
    assert!(!found.clean);
}

#[test]
fn a_stop_or_kill_that_fails_is_reported() {
    let mut stop = marked(SINCE + 5);
    stop.stop = Signalled::Failed;
    let mut kill = marked(SINCE + 5);
    kill.kill = Signalled::Failed;
    for (what, p) in [("stop", stop), ("kill", kill)] {
        let found = run(&mut fake(&[(11, p)]));
        assert_eq!(found.reported, vec![11], "{what}");
        assert!(found.killed.is_empty(), "{what}");
        assert!(!found.clean, "{what}");
    }
}

#[test]
fn a_process_that_outlives_its_kill_is_reported_not_killed() {
    let mut p = marked(SINCE + 5);
    p.after_kill = AfterKill::Lives;
    let mut table = fake(&[(11, p)]);
    let found = run(&mut table);
    assert!(found.killed.is_empty(), "never seen gone: {found:?}");
    assert_eq!(found.reported, vec![11]);
    assert!(!found.clean);
    assert_eq!(table.now(), DEADLINE, "held to the deadline, no further");
}

#[test]
fn a_marker_gone_at_the_second_read_sends_no_kill() {
    let mut p = marked(SINCE + 5);
    p.marks = VecDeque::from([Mark::Present, Mark::Absent]);
    let mut table = fake(&[(11, p)]);
    let found = run(&mut table);
    assert_eq!(kills(&table), 0, "{:?}", table.sent);
    assert!(table.sent.contains(&(11, Signal::Cont)), "resumed");
    assert_eq!(found.reported, vec![11]);
    assert!(!found.clean);
}

#[test]
fn a_pid_reused_between_the_stop_and_the_kill_is_reported_never_killed() {
    let mut p = marked(SINCE + 5);
    p.reused_after_stop = true;
    let mut table = fake(&[(11, p)]);
    let found = run(&mut table);
    assert_eq!(kills(&table), 0, "{:?}", table.sent);
    assert!(
        table.sent.contains(&(11, Signal::Cont)),
        "the later process resumed"
    );
    assert!(found.reported.contains(&11));
    assert!(!found.clean);
}

#[test]
fn a_stop_never_seen_is_reported_at_the_deadline() {
    let mut p = marked(SINCE + 5);
    p.stops = false;
    let mut table = fake(&[(11, p)]);
    let found = run(&mut table);
    assert_eq!(kills(&table), 0, "only a stopped process is killed");
    assert_eq!(found.reported, vec![11]);
    assert!(!found.clean);
}

#[test]
fn a_marked_process_that_appears_on_a_later_pass_is_killed() {
    let mut late = marked(SINCE + 9);
    late.from_pass = 2;
    let mut table = fake(&[(11, marked(SINCE + 5)), (12, late)]);
    let found = run(&mut table);
    assert_eq!(found.killed, vec![11, 12]);
    assert!(found.clean);
}

#[test]
fn the_deadline_holds_inside_a_pass_and_sends_nothing_after_it() {
    // Every read takes 300 ms: the deadline falls in the middle of the
    // candidates, and the pass it cuts short is unclean.
    let procs: Vec<(u32, Proc)> = (10..30).map(|pid| (pid, marked(SINCE + 5))).collect();
    let mut table = fake(&procs);
    // limit-under-test (injected-clock): the table's own clock, advanced by each read; no wall clock is read
    table.per_read = Duration::from_millis(300);
    let found = run(&mut table);
    assert!(!found.clean);
    assert!(table.sent.len() < 20, "not every candidate was reached");
    assert!(
        // limit-under-test (injected-clock): one read past the deadline on the table's own clock
        table.now() <= DEADLINE + Duration::from_millis(300),
        "{:?}",
        table.now()
    );
}

#[test]
fn a_table_that_never_empties_ends_at_the_deadline() {
    let mut p = marked(SINCE + 5);
    p.after_kill = AfterKill::Lives;
    p.kill = Signalled::Sent;
    let procs: Vec<(u32, Proc)> = (10..14).map(|pid| (pid, p.clone())).collect();
    let mut table = fake(&procs);
    let found = run(&mut table);
    assert!(!found.clean);
    assert_eq!(found.reported, vec![10, 11, 12, 13]);
    assert_eq!(table.now(), DEADLINE);
}
