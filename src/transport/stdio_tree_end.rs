// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The kill at the stop's return (K) and its report (R). Every handed tree has one `TreeEnd`, shared by the
//! reaper and the stop under one lock; before the deadline K kills every tree not yet signalled or reaped, and R
//! names, by pid only, what was left. K and R are pure here: the calls K makes go through `Ports`, so the stop
//! supplies the real ones and the in-memory rows stage each one.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use rustix::process::Pid;

/// Where a handed tree's ending stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EndState {
    /// Not yet signalled by K or `start_kill`, not yet reaped.
    Pending,
    /// One first-escalation group SIGKILL went out (K or `start_kill`).
    Signalled,
    /// The reaper reaped the leader; nothing may be sent to its pid again.
    Reaped,
}

/// A member the sweep recorded, by identity: its pid and its start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Member {
    pub(super) pid: Pid,
    pub(super) start_time: u64,
}

/// One handed tree's ending: the leader pid, its state, the members of the newest snapshot or collect, the real
/// SIGTERM time, and whether its kill came less than `MIN_PHASE` after that SIGTERM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TreeEnd {
    pub(super) pid: Pid,
    pub(super) state: EndState,
    pub(super) members: Vec<Member>,
    pub(super) term_sent_at: Option<Instant>,
    pub(super) hurried: bool,
}

impl TreeEnd {
    /// A Pending end for a leader, with no members and no SIGTERM yet.
    pub(super) fn new(pid: Pid) -> Self {
        Self {
            pid,
            state: EndState::Pending,
            members: Vec::new(),
            term_sent_at: None,
            hurried: false,
        }
    }
}

/// What a leader probe shows: `start_kill`'s `waitid(NOWAIT)` kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Probe {
    Running,
    Zombie,
    /// Reaped behind the tree's back (ECHILD): ownership not shown, nothing is sent.
    Gone,
    /// Any other probe error: ownership not shown, nothing is sent.
    Unproven,
}

/// The calls K makes, so the in-memory rows can stage each one.
pub(super) trait Ports {
    fn now(&self) -> Instant;
    fn probe(&self, leader: Pid) -> Probe;
    /// One first-escalation group SIGKILL to the leader's group; `Err` carries the errno.
    fn kill_group(&self, leader: Pid) -> Result<(), i32>;
    /// The sweep's identity gate: true when the member's start time still matches (or its pidfd holds).
    fn member_is_same(&self, member: Member) -> bool;
    /// SIGKILL to one member that passed the gate; `Err` carries the errno.
    fn kill_member(&self, member: Member) -> Result<(), i32>;
}

/// R: every list a pid list, absent kinds empty.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Report {
    pub(super) signalled: Vec<Pid>,
    pub(super) refused_gone: Vec<Pid>,
    pub(super) unproven: Vec<Pid>,
    pub(super) failed: Vec<Pid>,
    pub(super) busy: Vec<Pid>,
    pub(super) in_flight: Vec<Pid>,
    pub(super) skipped_identity: Vec<Pid>,
    pub(super) unvisited: Vec<Pid>,
    pub(super) hurried: Vec<Pid>,
}

impl Report {
    /// R's fields by name in one fixed order: the exact key set the warn line carries.
    pub(super) fn fields(&self) -> [(&'static str, &[Pid]); 9] {
        [
            ("signalled", &self.signalled),
            ("refused_gone", &self.refused_gone),
            ("unproven", &self.unproven),
            ("failed", &self.failed),
            ("busy", &self.busy),
            ("in_flight", &self.in_flight),
            ("skipped_identity", &self.skipped_identity),
            ("unvisited", &self.unvisited),
            ("hurried", &self.hurried),
        ]
    }

    /// The one warn line, or none when every list is empty: every tree reaped in time and none hurried. Pids
    /// only, never a command line or an environment.
    pub(super) fn line(&self) -> Option<String> {
        use std::fmt::Write as _;
        let fields = self.fields();
        if fields.iter().all(|(_, pids)| pids.is_empty()) {
            return None;
        }
        let mut line = String::from("stdio trees not yet reaped at the stop's return:");
        for (name, pids) in fields {
            let _ = write!(line, " {name}=[");
            for (at, pid) in pids.iter().enumerate() {
                let sep = if at == 0 { "" } else { "," };
                let _ = write!(line, "{sep}{}", pid.as_raw_nonzero().get());
            }
            line.push(']');
        }
        Some(line)
    }
}

/// K over `ends`, for the in-memory rows: each entry's pid is read under its lock first (no row holds one), then
/// [`kill_published`] runs as the stop runs it.
#[cfg(test)]
pub(super) fn kill_at_return(
    ends: &[Arc<Mutex<TreeEnd>>],
    ports: &impl Ports,
    deadline: Instant,
) -> Report {
    let published: Vec<(Pid, Arc<Mutex<TreeEnd>>)> = ends
        .iter()
        .map(|end| {
            let pid = end
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pid;
            (pid, Arc::clone(end))
        })
        .collect();
    kill_published(&published, ports, deadline)
}

/// K: kill every published tree not yet signalled or reaped, leaders first, then members by identity until the
/// deadline. Each entry carries its leader pid beside its lock, as published. A lock never blocks the stop: each
/// entry is tried once per round with `try_lock`, a held one is revisited only after every free one, and one
/// still held at the deadline is named `busy` by that pid, never counted as signalled (its holder is the reaper
/// inside `try_reap` or `start_kill`, which reaps or signals it).
pub(super) fn kill_published(
    published: &[(Pid, Arc<Mutex<TreeEnd>>)],
    ports: &impl Ports,
    deadline: Instant,
) -> Report {
    let mut report = Report::default();
    let mut members = Vec::new();
    let mut pending: Vec<&(Pid, Arc<Mutex<TreeEnd>>)> = published.iter().collect();
    loop {
        let mut held = Vec::new();
        for entry in pending {
            match entry.1.try_lock() {
                Ok(mut end) => kill_leader(&mut end, ports, &mut report, &mut members),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    kill_leader(&mut poisoned.into_inner(), ports, &mut report, &mut members);
                }
                Err(std::sync::TryLockError::WouldBlock) => held.push(entry),
            }
        }
        if held.is_empty() || ports.now() >= deadline {
            report.busy = held.iter().map(|(pid, _)| *pid).collect();
            break;
        }
        pending = held;
        std::thread::yield_now();
    }
    for member in members {
        if ports.now() >= deadline {
            report.unvisited.push(member.pid);
        } else if !ports.member_is_same(member) {
            report.skipped_identity.push(member.pid);
        } else if ports.kill_member(member).is_err() {
            report.failed.push(member.pid);
        }
    }
    report
}

/// One leader's turn: nothing for a tree already signalled or reaped; the gated group kill for one whose
/// leader is still ours, with its members queued for the identity walk; the reason named otherwise.
fn kill_leader(
    end: &mut TreeEnd,
    ports: &impl Ports,
    report: &mut Report,
    members: &mut Vec<Member>,
) {
    if end.state != EndState::Pending {
        return;
    }
    match ports.probe(end.pid) {
        Probe::Gone => report.refused_gone.push(end.pid),
        Probe::Unproven => report.unproven.push(end.pid),
        Probe::Running | Probe::Zombie => {
            // A failed send leaves the tree Pending, so `start_kill` retries it.
            if ports.kill_group(end.pid).is_err() {
                report.failed.push(end.pid);
                return;
            }
            end.state = EndState::Signalled;
            report.signalled.push(end.pid);
            if end
                .term_sent_at
                .is_some_and(|sent| ports.now() < sent + super::reaper::MIN_PHASE)
            {
                end.hurried = true;
                report.hurried.push(end.pid);
            }
            members.extend_from_slice(&end.members);
        }
    }
}

/// A kill planned at `kill_at` after a SIGTERM at `term_sent_at`, cut to `slack_end` when that is earlier: the
/// kill instant and whether the tree is hurried (its kill less than `MIN_PHASE` after its SIGTERM).
pub(super) fn cut_kill(
    term_sent_at: Instant,
    kill_at: Instant,
    slack_end: Instant,
) -> (Instant, bool) {
    let kill = kill_at.min(slack_end);
    (kill, kill < term_sent_at + super::reaper::MIN_PHASE)
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "stdio_tree_end_tests.rs"]
mod tests;
