// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview's escapee scan (ADR-027 Cleanup). After a phase's
//! process group is killed, a descendant that escaped it (setsid, a double
//! fork) may still run. Every preview process inherits `MCP_PREVIEW_MARK`;
//! the scan finds each live process of the gateway's user, started since the
//! preview began, whose start-time environment holds the exact entry, and
//! kills it: stop, read again, kill, as the descendant sweep does (ADR-030).
//! It repeats until a pass finds nothing left, or 2 s pass.
//!
//! It fails closed. "Killed" is said only once a later pass sees the process
//! gone. Everything not proven gone or not ours is reported, and the result
//! is then unclean: an unreadable environment, a failed read or listing, a
//! signal that failed, a pass the deadline cut short, and a group kill that
//! did not take. A process that re-executed with an empty environment has no
//! marker and is not found; it keeps the profile it was started under.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use crate::transport::procargs::{Mark, Seen, Signal, Signalled};

/// How the group kill before the scan ended, as its caller read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GroupKill {
    Took,
    /// The group kill failed: the scan's result is unclean whatever it finds.
    DidNotTake,
}

/// How long one scan may take (ADR-027).
pub(crate) const DEADLINE: Duration = Duration::from_secs(2);

/// The wait between two passes; it only bounds the CPU a scan uses.
const PAUSE: Duration = Duration::from_millis(20);

/// The process table the scan reads and signals through; the real one is
/// macOS's, rows supply their own.
pub(crate) trait Table {
    /// Every pid; `None` when the listing failed.
    fn pids(&mut self) -> Option<Vec<u32>>;
    fn seen(&mut self, pid: u32) -> Seen;
    /// Whether `pid`'s start-time environment holds the preview's marker.
    fn marked(&mut self, pid: u32) -> Mark;
    /// Send `signal` to `pid` only if it still started at `start`.
    fn signal(&mut self, pid: u32, start: u64, signal: Signal) -> Signalled;
    /// A monotonic clock.
    fn now(&mut self) -> Duration;
    fn idle(&mut self, pause: Duration);
}

/// What the scan found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Scanned {
    /// Marked processes the scan killed and then saw gone.
    pub(crate) killed: Vec<u32>,
    /// Processes it could not prove gone or not the preview's.
    pub(crate) reported: Vec<u32>,
    /// Nothing reported, every read worked, and the group kill took.
    pub(crate) clean: bool,
}

/// The scan's own state across passes.
#[derive(Default)]
struct Pass {
    /// Stopped by the scan, waiting to be read again and killed.
    held: BTreeMap<u32, u64>,
    /// Killed, waiting for a pass that sees them gone.
    sent: BTreeMap<u32, u64>,
    killed: BTreeSet<u32>,
    /// Reported for good: a signal failed, or a held process changed.
    reported: BTreeSet<u32>,
    /// Left unresolved by the last pass.
    open: BTreeSet<u32>,
    /// The last pass's listing or a read failed, or the deadline cut it.
    failed: bool,
}

/// Scan for the preview's escapees after its group kill ended as `group`.
/// `since` is the preview's start (the table's start times), `own` the
/// gateway's own pid, which is never a candidate.
pub(crate) fn scan(table: &mut dyn Table, group: GroupKill, since: u64, own: u32) -> Scanned {
    let until = table.now().saturating_add(DEADLINE);
    let mut pass = Pass::default();
    loop {
        // A pass that did not look at every pid again (a failed listing, or
        // the deadline cut it short) keeps what the pass before left open.
        let before = std::mem::take(&mut pass.open);
        pass.failed = false;
        let looked_at_all = one_pass(table, &mut pass, since, own, until);
        if !looked_at_all {
            pass.open.extend(before);
        }
        let settled =
            !pass.failed && pass.open.is_empty() && pass.held.is_empty() && pass.sent.is_empty();
        let left = until.saturating_sub(table.now());
        if settled || left.is_zero() {
            break;
        }
        table.idle(PAUSE.min(left));
        // No pass starts with no time left: it could only be cut at once.
        if table.now() >= until {
            break;
        }
    }
    let mut reported = pass.reported;
    reported.extend(pass.open);
    reported.extend(pass.held.keys());
    reported.extend(pass.sent.keys());
    let clean = reported.is_empty() && !pass.failed && group == GroupKill::Took;
    Scanned {
        killed: pass.killed.into_iter().collect(),
        reported: reported.into_iter().collect(),
        clean,
    }
}

/// Whether the deadline has passed; a pass it cuts short is unclean.
fn out_of_time(table: &mut dyn Table, pass: &mut Pass, until: Duration) -> bool {
    let out = table.now() >= until;
    if out {
        pass.failed = true;
    }
    out
}

/// One pass: confirm earlier kills, kill what was stopped, then look for
/// new marked processes and stop them. Whether it looked at every listed
/// pid: not when the listing failed or the deadline cut it short.
fn one_pass(table: &mut dyn Table, pass: &mut Pass, since: u64, own: u32, until: Duration) -> bool {
    confirm(table, pass);
    let held: Vec<(u32, u64)> = pass.held.iter().map(|(p, s)| (*p, *s)).collect();
    for (pid, start) in held {
        if out_of_time(table, pass, until) {
            return false;
        }
        finish(table, pass, pid, start);
    }
    let Some(pids) = table.pids() else {
        pass.failed = true;
        return false;
    };
    for pid in pids {
        if pid == own || pass.held.contains_key(&pid) || pass.sent.contains_key(&pid) {
            continue;
        }
        if out_of_time(table, pass, until) {
            return false;
        }
        look(table, pass, pid, since);
    }
    true
}

/// A killed process is confirmed once a pass sees it gone: no such pid, a
/// zombie, or another process at that pid.
fn confirm(table: &mut dyn Table, pass: &mut Pass) {
    let sent: Vec<(u32, u64)> = pass.sent.iter().map(|(p, s)| (*p, *s)).collect();
    for (pid, start) in sent {
        match table.seen(pid) {
            Seen::Gone | Seen::Zombie { .. } => {}
            Seen::Live { start: now, .. } if now != start => {}
            Seen::Live { .. } | Seen::Foreign | Seen::Failed => continue,
        }
        pass.sent.remove(&pid);
        pass.killed.insert(pid);
    }
}

/// A process the scan stopped: once it reads stopped, read its marker again
/// and kill it; a marker gone on that read sends no kill (it is resumed and
/// reported). One that ended, or whose pid moved on, is not a survivor.
fn finish(table: &mut dyn Table, pass: &mut Pass, pid: u32, start: u64) {
    match table.seen(pid) {
        Seen::Gone | Seen::Zombie { .. } => {
            pass.held.remove(&pid);
        }
        Seen::Live {
            start: now,
            stopped,
            ..
        } if now != start => {
            // Another process holds the pid now. Our stop was sent only to
            // the one we read, but a reuse in the instant between that read
            // and the signal could have stopped this one: a stopped later
            // process is resumed, and the pid is reported (ADR-027's named
            // residual), never killed.
            pass.held.remove(&pid);
            if stopped && now > start {
                let _ = table.signal(pid, now, Signal::Cont);
            }
            pass.reported.insert(pid);
        }
        Seen::Live { stopped: false, .. } => {}
        Seen::Live { stopped: true, .. } => {
            pass.held.remove(&pid);
            if table.marked(pid) != Mark::Present {
                let _ = table.signal(pid, start, Signal::Cont);
                pass.reported.insert(pid);
                return;
            }
            match table.signal(pid, start, Signal::Kill) {
                Signalled::Sent => {
                    pass.sent.insert(pid, start);
                }
                Signalled::Moved => {}
                Signalled::Failed => {
                    pass.reported.insert(pid);
                }
            }
        }
        Seen::Foreign | Seen::Failed => pass.failed = true,
    }
}

/// A pid from the listing: a live process of the gateway's user, started
/// since the preview began, whose environment holds the marker, is stopped.
fn look(table: &mut dyn Table, pass: &mut Pass, pid: u32, since: u64) {
    let start = match table.seen(pid) {
        Seen::Live {
            start, ours: true, ..
        } => start,
        Seen::Live { ours: false, .. } | Seen::Foreign | Seen::Gone | Seen::Zombie { .. } => {
            return;
        }
        Seen::Failed => {
            pass.failed = true;
            pass.open.insert(pid);
            return;
        }
    };
    // A start equal to the preview's own is a candidate: the clock's
    // resolution can put a child at the preview's own moment, and the
    // marker, not the time, decides whether it is the preview's.
    if start < since {
        return;
    }
    match table.marked(pid) {
        Mark::Absent => {}
        Mark::Present => match table.signal(pid, start, Signal::Stop) {
            Signalled::Sent => {
                pass.held.insert(pid, start);
            }
            Signalled::Moved => {}
            Signalled::Failed => {
                pass.reported.insert(pid);
            }
        },
        // Unreadable: a process that ended between the reads, or is a
        // zombie, is dead; anything else is left open.
        Mark::Unreadable => match table.seen(pid) {
            Seen::Gone | Seen::Zombie { .. } => {}
            Seen::Live { start: now, .. } if now != start => {}
            Seen::Live { .. } | Seen::Foreign | Seen::Failed => {
                pass.open.insert(pid);
            }
        },
    }
}

/// The host's process table, for one preview's marker entry.
#[cfg(target_os = "macos")]
pub(crate) struct Host {
    /// The whole entry, `MCP_PREVIEW_MARK=<preview id>`.
    entry: Vec<u8>,
    origin: std::time::Instant,
}

/// The whole environment entry a preview's processes carry,
/// `MCP_PREVIEW_MARK=<preview id>`: the one exact entry the scan matches.
pub(crate) fn marker_entry(preview_id: &str) -> Vec<u8> {
    format!("{}={preview_id}", super::MARK).into_bytes()
}

#[cfg(target_os = "macos")]
impl Host {
    pub(crate) fn new(preview_id: &str) -> Self {
        Self {
            entry: marker_entry(preview_id),
            origin: std::time::Instant::now(),
        }
    }
}

#[cfg(target_os = "macos")]
impl Table for Host {
    fn pids(&mut self) -> Option<Vec<u32>> {
        crate::transport::all_pids()
    }

    fn seen(&mut self, pid: u32) -> Seen {
        crate::transport::seen(pid)
    }

    fn marked(&mut self, pid: u32) -> Mark {
        crate::transport::marked(pid, &self.entry)
    }

    fn signal(&mut self, pid: u32, start: u64, signal: Signal) -> Signalled {
        crate::transport::signal_same(pid, start, signal)
    }

    fn now(&mut self) -> Duration {
        self.origin.elapsed()
    }

    fn idle(&mut self, pause: Duration) {
        std::thread::sleep(pause);
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "scan_tests.rs"]
mod tests;

#[cfg(tp1)]
#[cfg(all(test, target_os = "macos"))]
#[path = "scan_mac_tests.rs"]
mod mac_tests;
