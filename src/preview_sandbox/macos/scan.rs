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

use super::watchdog::Kill;
use crate::transport::Sig;
use crate::transport::procargs::{Mark, Seen, Signalled};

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
    /// Send `sig` to `pid` only if it still started at `start`.
    fn signal(&mut self, pid: u32, start: u64, sig: Sig) -> Signalled;
    /// Resume a later process at `pid` that a stop sent to the one that
    /// started at `start` may have reached; `false` when that failed.
    fn rescue(&mut self, pid: u32, start: u64) -> bool;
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
    /// The last pass saw a pid end before it could be ruled out (gone at its
    /// first read, or already a zombie): it may have left a child that only
    /// the next listing shows.
    vanished: bool,
    /// Identities (pid, start) already ruled out by a read (started before
    /// the preview, another user's, or unmarked): one of them ending cannot
    /// hide a preview child. A pid read with another start is a new process.
    ruled_out: BTreeSet<(u32, u64)>,
    /// Endings already counted, so a lasting zombie holds the scan once.
    counted: BTreeSet<(u32, Option<u64>)>,
    /// Later processes at pids the scan stopped, still to be resumed.
    strays: BTreeMap<u32, u64>,
    /// When the scan must end, on the table's clock.
    until: Duration,
}

/// How many times the end of a scan tries to resume one stray process.
const RESCUE_TRIES: usize = 3;

/// Scan for the preview's escapees after its group kill ended as `group`.
/// `since` is the preview's start (the table's start times), `own` the
/// gateway's own pid, which is never a candidate.
pub(crate) fn scan(table: &mut dyn Table, group: Kill, since: u64, own: u32) -> Scanned {
    let mut pass = Pass {
        until: table.now().saturating_add(DEADLINE),
        ..Pass::default()
    };
    // The one place the verdict is decided: a pass that worked, left
    // nothing open, held or unconfirmed, and in which nothing that could be
    // the preview's ended. Anything else at the deadline is unclean.
    let settled = loop {
        // A pass that did not look at every pid again (a failed listing, or
        // the deadline cut it short) keeps what the pass before left open.
        let before = std::mem::take(&mut pass.open);
        pass.failed = false;
        pass.vanished = false;
        let looked_at_all = one_pass(table, &mut pass, since, own);
        if !looked_at_all {
            pass.open.extend(before);
        }
        if !pass.failed
            && !pass.vanished
            && pass.open.is_empty()
            && pass.held.is_empty()
            && pass.sent.is_empty()
        {
            break true;
        }
        let left = pass.until.saturating_sub(table.now());
        if left.is_zero() {
            break false;
        }
        table.idle(PAUSE.min(left));
        // No pass starts with no time left: it could only be cut at once.
        if table.now() >= pass.until {
            break false;
        }
    };
    // The release settles what the scan stopped; it may add to the report,
    // never make the verdict cleaner.
    release(table, &mut pass);
    let mut reported = pass.reported;
    reported.extend(pass.open);
    reported.extend(pass.held.keys());
    reported.extend(pass.sent.keys());
    reported.extend(pass.strays.keys());
    let clean = settled && reported.is_empty() && !matches!(group, Kill::NotTaken);
    Scanned {
        killed: pass.killed.into_iter().collect(),
        reported: reported.into_iter().collect(),
        clean,
    }
}

/// The scan's end, however late: every process it stopped and did not kill
/// is settled. A later process at a stopped pid is resumed by the rescue,
/// tried up to [`RESCUE_TRIES`] times (a stranger is never knowingly left
/// frozen; one still not resumed is reported). Our own marked process stays
/// stopped and held, so it is reported: stopped, it can do nothing, and
/// resuming an escapee the scan could not kill would only let it run again.
fn release(table: &mut dyn Table, pass: &mut Pass) {
    let held: Vec<(u32, u64)> = pass.held.iter().map(|(p, s)| (*p, *s)).collect();
    for (pid, start) in held {
        match table.seen(pid) {
            Seen::Live { start: now, .. } if now != start => {
                pass.held.remove(&pid);
                pass.strays.insert(pid, start);
            }
            Seen::Gone | Seen::Zombie { .. } => {
                pass.held.remove(&pid);
            }
            Seen::Live { .. } | Seen::Foreign | Seen::Failed => {}
        }
    }
    let strays: Vec<(u32, u64)> = pass.strays.iter().map(|(p, s)| (*p, *s)).collect();
    for (pid, start) in strays {
        if (0..RESCUE_TRIES).any(|_| table.rescue(pid, start)) {
            pass.strays.remove(&pid);
            // Resumed, but our stop reached a process not the preview's.
            pass.reported.insert(pid);
        }
    }
}

/// A later process now holds a pid the scan stopped: resume it through the
/// rescue, and report the pid. A rescue that fails keeps it a stray, tried
/// again at the scan's end.
fn resume_stray(table: &mut dyn Table, pass: &mut Pass, pid: u32, start: u64) {
    if !table.rescue(pid, start) {
        pass.strays.insert(pid, start);
    }
    pass.reported.insert(pid);
}

/// Whether the deadline has passed; a pass it cuts short is unclean.
fn out_of_time(table: &mut dyn Table, pass: &mut Pass) -> bool {
    let out = table.now() >= pass.until;
    if out {
        pass.failed = true;
    }
    out
}

/// One pass: confirm earlier kills, kill what was stopped, then look for
/// new marked processes and stop them. Whether it looked at every listed
/// pid: not when the listing failed or the deadline cut it short.
fn one_pass(table: &mut dyn Table, pass: &mut Pass, since: u64, own: u32) -> bool {
    if !confirm(table, pass) {
        return false;
    }
    let held: Vec<(u32, u64)> = pass.held.iter().map(|(p, s)| (*p, *s)).collect();
    for (pid, start) in held {
        if out_of_time(table, pass) {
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
        if out_of_time(table, pass) {
            return false;
        }
        look(table, pass, pid, since);
    }
    true
}

/// Send `sig` unless the deadline has passed: no stop or kill goes out
/// after it, and the pass is then incomplete. Resumes are never held back
/// (a held-back resume could leave a process stopped).
fn send(
    table: &mut dyn Table,
    pass: &mut Pass,
    pid: u32,
    start: u64,
    sig: Sig,
) -> Option<Signalled> {
    if sig != Sig::Cont && out_of_time(table, pass) {
        return None;
    }
    Some(table.signal(pid, start, sig))
}

/// A killed process is confirmed once a pass sees it gone: no such pid, a
/// zombie, or another process at that pid. `false` when the deadline cut
/// the confirmation short.
fn confirm(table: &mut dyn Table, pass: &mut Pass) -> bool {
    let sent: Vec<(u32, u64)> = pass.sent.iter().map(|(p, s)| (*p, *s)).collect();
    for (pid, start) in sent {
        if out_of_time(table, pass) {
            return false;
        }
        match table.seen(pid) {
            Seen::Gone | Seen::Zombie { .. } => {}
            Seen::Live { start: now, .. } if now != start => {}
            Seen::Live { .. } | Seen::Foreign | Seen::Failed => continue,
        }
        pass.sent.remove(&pid);
        pass.killed.insert(pid);
    }
    true
}

/// A process the scan stopped: once it reads stopped, read its marker again
/// and kill it; a marker gone on that read sends no kill (it is resumed and
/// reported). One that ended is not a survivor.
fn finish(table: &mut dyn Table, pass: &mut Pass, pid: u32, start: u64) {
    match table.seen(pid) {
        Seen::Gone | Seen::Zombie { .. } => {
            pass.held.remove(&pid);
            ended(pass, pid, Some(start));
        }
        Seen::Live { start: now, .. } if now != start => {
            // Another process holds the pid now. A reuse in the instant
            // between our read and our stop could have reached it (stopped,
            // or still running with the stop pending): the sweep's rescue
            // resumes it, and the pid is reported (ADR-027's named
            // residual), never killed.
            pass.held.remove(&pid);
            resume_stray(table, pass, pid, start);
        }
        Seen::Live { stopped: false, .. } => {}
        Seen::Live { stopped: true, .. } => {
            if table.marked(pid) != Mark::Present {
                pass.held.remove(&pid);
                let _ = table.signal(pid, start, Sig::Cont);
                pass.reported.insert(pid);
                return;
            }
            let Some(killed) = send(table, pass, pid, start, Sig::Kill) else {
                // Out of time: it stays held, and so reported.
                return;
            };
            pass.held.remove(&pid);
            match killed {
                Signalled::Sent => {
                    pass.sent.insert(pid, start);
                }
                // It ended on its own before the kill: not killed by us.
                Signalled::Gone => ended(pass, pid, Some(start)),
                // Replaced between the reads: our stop may sit on the new
                // process, so it is rescued, and the pid reported.
                Signalled::Replaced => resume_stray(table, pass, pid, start),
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
        Seen::Live {
            start, ours: false, ..
        } => {
            pass.ruled_out.insert((pid, start));
            return;
        }
        Seen::Foreign => return,
        Seen::Zombie { start } if start < since => return,
        // Ended before it could be ruled out (gone at this first read, or a
        // zombie seen for the first time): it may have left a child that
        // only the next listing shows.
        Seen::Gone => {
            ended(pass, pid, None);
            return;
        }
        Seen::Zombie { start } => {
            ended(pass, pid, Some(start));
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
        pass.ruled_out.insert((pid, start));
        return;
    }
    match table.marked(pid) {
        Mark::Absent => {
            pass.ruled_out.insert((pid, start));
        }
        Mark::Present => match send(table, pass, pid, start, Sig::Stop) {
            Some(Signalled::Sent) => {
                pass.held.insert(pid, start);
            }
            // Out of time: nothing was sent, and the pass is unclean.
            None => {}
            // Ended before the stop: it may have left a child.
            Some(Signalled::Gone) => ended(pass, pid, Some(start)),
            // Another process holds the pid now: open, so a later pass reads
            // the new occupant, or the deadline reports it.
            Some(Signalled::Replaced) => {
                pass.open.insert(pid);
            }
            Some(Signalled::Failed) => {
                pass.reported.insert(pid);
            }
        },
        // Unreadable: a process that ended between the reads, or is a
        // zombie, is dead (it may have left a child); one whose pid changed
        // hands, or that is still there, is left open.
        Mark::Unreadable => match table.seen(pid) {
            Seen::Gone => ended(pass, pid, Some(start)),
            Seen::Zombie { start: dead } => ended(pass, pid, Some(dead)),
            Seen::Live { .. } | Seen::Foreign | Seen::Failed => {
                pass.open.insert(pid);
            }
        },
    }
}

/// A process at `pid` (started at `start`, when known) ended: the pass does
/// not settle, since it may have left a child the next listing shows. Not
/// when that identity was already ruled out by a read (started before the
/// preview, another user's, or unmarked): its children are not the
/// preview's. A pid gone with no start to compare is matched by pid alone,
/// ADR-027's named limit (a ruled-out pid reused, and gone again before its
/// first read). Each ending counts once.
fn ended(pass: &mut Pass, pid: u32, start: Option<u64>) {
    let ruled_out = match start {
        Some(start) => pass.ruled_out.contains(&(pid, start)),
        None => pass
            .ruled_out
            .range((pid, 0)..=(pid, u64::MAX))
            .next()
            .is_some(),
    };
    if !ruled_out && pass.counted.insert((pid, start)) {
        pass.vanished = true;
    }
}

/// The host's process table, for one preview's marker entry.
#[cfg(target_os = "macos")]
pub(crate) struct Host {
    /// The whole entry, `MCP_PREVIEW_MARK=<preview id>`.
    entry: Vec<u8>,
    /// The one argument-record buffer of this scan, wiped after every read.
    record: Vec<u8>,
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
            record: Vec::new(),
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
        crate::transport::marked(pid, &self.entry, &mut self.record)
    }

    fn signal(&mut self, pid: u32, start: u64, sig: Sig) -> Signalled {
        crate::transport::signal_same(pid, start, sig)
    }

    fn rescue(&mut self, pid: u32, start: u64) -> bool {
        crate::transport::resume_later(pid, start)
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
