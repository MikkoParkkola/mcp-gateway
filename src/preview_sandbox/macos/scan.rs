// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview's escapee scan (ADR-027 Cleanup), design 3: one pass
//! decides, and a kill is bound to the identity read.
//!
//! After the group kill, a descendant that left the group (setsid, a double
//! fork) may still run. Every preview process inherits `MCP_PREVIEW_MARK`.
//! A pass lists every pid in one call. It reads each listed identity
//! (unique id, pid version, real and effective user, zombie or not), and
//! then each marker followed by the identity again. A marked process gets
//! one SIGKILL bound to its pid and pid version, so the kernel signals that
//! process or nobody.
//!
//! The scan is clean after a pass that saw nothing marked and nothing
//! unresolved: every preview process alive at the list was in the list,
//! and none was left. The only thing carried from pass to pass is the set
//! of zombies the last pass saw. A zombie seen for the first time may have
//! forked after the list, so it costs one more pass. No clock is read but
//! the deadline's.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use super::watchdog::Kill;
use crate::transport::procargs::{Ident, Killed, Listed, Mark};

/// How long one scan may take (ADR-027).
pub(crate) const DEADLINE: Duration = Duration::from_secs(2);

/// The wait between two passes; it only bounds the CPU a scan uses.
const PAUSE: Duration = Duration::from_millis(20);

/// The process table the scan reads and kills through; the real one is
/// macOS's, rows supply their own.
pub(crate) trait Table {
    /// The pid list, whole or possibly cut; `None` when it failed.
    fn listing(&mut self) -> Option<Listed>;
    fn identity(&mut self, pid: u32) -> Ident;
    /// Whether `pid`'s start-time environment holds the preview's marker.
    fn marked(&mut self, pid: u32) -> Mark;
    /// SIGKILL to the process with this pid and pid version, or to nobody.
    fn kill(&mut self, pid: u32, idversion: u32) -> Killed;
    /// A monotonic clock, read only for the deadline.
    fn now(&mut self) -> Duration;
    fn idle(&mut self, pause: Duration);
}

/// What the scan found, by pid.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Scanned {
    /// Kills sent, when the scan ended clean: they are all gone.
    pub(crate) killed: Vec<u32>,
    /// Kills sent, when it did not: whether they ended is not known.
    pub(crate) signalled: Vec<u32>,
    /// Marked in the last pass, and every marked pid whose kill was refused in
    /// any pass. Any pid not read with the marker under one unchanged identity
    /// may be a stranger's: never named.
    pub(crate) reported: Vec<u32>,
    pub(crate) clean: bool,
    /// Whether a pass left nothing open. No pass starts after [`DEADLINE`],
    /// but one begun in time may end just after it and still counts. `clean`
    /// also asks that the group kill took.
    pub(crate) settled: bool,
    /// The last pass's process list failed, or may have been cut.
    pub(crate) doubt: bool,
    /// Why each of `reported` is there, for the log.
    pub(crate) why: BTreeMap<u32, Why>,
    /// How many pids the last pass left open without naming them, by reason.
    pub(crate) unnamed: BTreeMap<Unnamed, usize>,
}

/// Why a marked process is reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    KillSent,
    KillRefused,
    /// It changed or ended before the kill, so the kill reached nobody.
    KillMissed,
    /// Found once the deadline had passed, when no kill goes out.
    OutOfTime,
}

/// Why a pid that is not known to be the preview's keeps a pass open.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Unnamed {
    GoneBeforeRead,
    ReadFailed,
    NewZombie,
    /// An exec or an exit between the reads, or an unreadable marker.
    ChangedOrUnreadable,
}

/// The kills of one scan: for the report only, never for the clean rule.
#[derive(Default)]
struct Kills {
    /// Sent, by unique id (an exec keeps it, a pid version it changes).
    sent: BTreeMap<u64, u32>,
    /// Marked pids whose kill was refused.
    refused: BTreeSet<u32>,
}

/// Who the scan is for: the preview's root and the gateway itself.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Preview {
    /// The root's unique id: every preview process has one at least as large.
    pub(crate) root: u64,
    /// The gateway's own pid, never a candidate.
    pub(crate) own: u32,
    /// The gateway's user: a process with another real or effective user is
    /// not the preview's (a gateway running as root gets no EPERM).
    pub(crate) uid: u32,
}

/// One pass's verdict.
#[derive(Default)]
struct Pass {
    /// Pids read with the marker, their identity unchanged; the pass is clean
    /// only without any.
    marked: BTreeMap<u32, Why>,
    /// Every other unresolved pid; the pass is clean only without any.
    unnamed: BTreeMap<Unnamed, usize>,
    /// A whole-pass doubt: the list failed, or may have been cut.
    doubt: bool,
    /// Unique ids of the zombies this pass read.
    zombies: BTreeSet<u64>,
}

impl Pass {
    fn open(&mut self, why: Unnamed) {
        *self.unnamed.entry(why).or_default() += 1;
    }
}

/// Scan for the preview's escapees after its group kill ended as `group`.
pub(crate) fn scan(table: &mut dyn Table, group: Kill, preview: Preview) -> Scanned {
    let until = table.now().saturating_add(DEADLINE);
    let mut zombies = BTreeSet::new();
    let mut kills = Kills::default();
    let (settled, last) = loop {
        let pass = one_pass(table, preview, &zombies, &mut kills, until);
        if !pass.doubt && pass.marked.is_empty() && pass.unnamed.is_empty() {
            break (true, pass);
        }
        let left = until.saturating_sub(table.now());
        if left.is_zero() {
            break (false, pass);
        }
        table.idle(PAUSE.min(left));
        if table.now() >= until {
            break (false, pass);
        }
        zombies = pass.zombies;
    };
    let pids: Vec<u32> = kills.sent.into_values().collect();
    let clean = settled && !matches!(group, Kill::NotTaken);
    let mut why = last.marked;
    why.extend(kills.refused.into_iter().map(|pid| (pid, Why::KillRefused)));
    Scanned {
        killed: if clean { pids.clone() } else { Vec::new() },
        signalled: if clean { Vec::new() } else { pids },
        reported: why.keys().copied().collect(),
        clean,
        settled,
        doubt: last.doubt,
        why,
        unnamed: last.unnamed,
    }
}

/// One pass. Identities are read first, in one tight loop, markers after.
fn one_pass(
    table: &mut dyn Table,
    preview: Preview,
    zombies_before: &BTreeSet<u64>,
    kills: &mut Kills,
    until: Duration,
) -> Pass {
    let mut pass = Pass::default();
    let (pids, cut) = match table.listing() {
        Some(Listed::Whole(pids)) => (pids, false),
        Some(Listed::MaybeCut(pids)) => (pids, true),
        None => {
            pass.doubt = true;
            return pass;
        }
    };
    // A fill that used every slot may be missing pids.
    pass.doubt = cut;
    let read: Vec<(u32, Ident)> = pids
        .into_iter()
        .filter(|pid| *pid != preview.own)
        .map(|pid| (pid, table.identity(pid)))
        .collect();
    for (pid, first) in read {
        let Ident::Known {
            uniqueid,
            idversion,
            ruid,
            euid,
            zombie,
        } = first
        else {
            // EPERM is another user's process, or a set-uid one: out. Gone
            // before its read, or a failed read: unresolved.
            match first {
                Ident::Denied => {}
                Ident::Gone => pass.open(Unnamed::GoneBeforeRead),
                _ => pass.open(Unnamed::ReadFailed),
            }
            continue;
        };
        if ruid != preview.uid || euid != preview.uid || uniqueid < preview.root {
            continue;
        }
        if zombie {
            // Settled only if the last pass already saw it dead: then it was
            // dead before this list, and its children are listed.
            pass.zombies.insert(uniqueid);
            if !zombies_before.contains(&uniqueid) {
                pass.open(Unnamed::NewZombie);
            }
            continue;
        }
        let mark = table.marked(pid);
        let again = table.identity(pid);
        let same = matches!(again, Ident::Known { uniqueid: u, idversion: v, zombie: false, .. }
            if u == uniqueid && v == idversion);
        match (same, mark) {
            (true, Mark::Absent) => {}
            (true, Mark::Present) => {
                let why = if table.now() < until {
                    match table.kill(pid, idversion) {
                        Killed::Sent => {
                            kills.sent.insert(uniqueid, pid);
                            Why::KillSent
                        }
                        Killed::Failed => {
                            kills.refused.insert(pid);
                            Why::KillRefused
                        }
                        Killed::NoSuchIdentity => Why::KillMissed,
                    }
                } else {
                    Why::OutOfTime
                };
                // Marked: never clean this pass, whatever the kill answers.
                pass.marked.insert(pid, why);
            }
            // Changed around the read, whatever the marker said: the pid may
            // be a stranger's by now.
            _ => pass.open(Unnamed::ChangedOrUnreadable),
        }
    }
    pass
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
    fn listing(&mut self) -> Option<Listed> {
        crate::transport::listing()
    }

    fn identity(&mut self, pid: u32) -> Ident {
        crate::transport::identity(pid)
    }

    fn marked(&mut self, pid: u32) -> Mark {
        crate::transport::marked(pid, &self.entry, &mut self.record)
    }

    fn kill(&mut self, pid: u32, idversion: u32) -> Killed {
        crate::transport::kill_identity(pid, idversion)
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
