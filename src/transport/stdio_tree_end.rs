// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
//! The kill at the stop's return (K) and its report (R). Every handed tree has one `TreeEnd`, shared by the
//! reaper and the stop under one lock; before the deadline K kills every tree not yet signalled or reaped, and R
//! names, by pid only, what was left. Red-first stub: K sends nothing and R reports nothing, so the rows that
//! need either fail at their assertions. Test-only until the change that wires it into the stop.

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
#[expect(
    dead_code,
    reason = "red-first stub: K probes leaders once the stop wires it in"
)]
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
#[expect(
    dead_code,
    reason = "red-first stub: K calls these once the stop wires it in"
)]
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

    /// The one warn line, or none when every tree was reaped in time and none was hurried. Red-first stub.
    #[expect(
        clippy::unused_self,
        reason = "red-first stub: the line is built from the fields once it is written"
    )]
    pub(super) fn line(&self) -> Option<String> {
        None
    }
}

/// K: kill every handed tree not yet signalled or reaped, leaders first, then members by identity until the
/// deadline. Red-first stub: sends nothing.
pub(super) fn kill_at_return(
    ends: &[Arc<Mutex<TreeEnd>>],
    ports: &impl Ports,
    deadline: Instant,
) -> Report {
    let _ = (ends, ports, deadline);
    Report::default()
}

/// A kill planned at `kill_at` after a SIGTERM at `term_sent_at`, cut to `slack_end` when that is earlier: the
/// kill instant and whether the tree is hurried (its kill less than `MIN_PHASE` after its SIGTERM). Red-first stub:
/// never cuts, never hurried.
pub(super) fn cut_kill(
    term_sent_at: Instant,
    kill_at: Instant,
    slack_end: Instant,
) -> (Instant, bool) {
    let _ = (term_sent_at, slack_end);
    (kill_at, false)
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "stdio_tree_end_tests.rs"]
mod tests;
