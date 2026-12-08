// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! One owner per start for a stdio backend's process tree (MIK-8080).
//!
//! Invariant (Unix): the group leader is reaped only after the last signal
//! sent to its group. A zombie leader keeps its pid and process-group id
//! reserved, so every `killpg` names our own group and never one the kernel
//! handed to an unrelated process after a reap. `ChildTree` is the only code
//! that signals or reaps; it is not a `ChildWrapper`, so no caller can reach
//! the wrapper's reaping `try_wait`/`wait` around it.
//!
//! Windows ends the Job object by its handle, so there is no id to reuse and
//! no ownership probe: the Job is always ended before the wait.

use std::process::ExitStatus;

use process_wrap::tokio::ChildWrapper;

pub(super) struct ChildTree {
    wrapper: Box<dyn ChildWrapper>,
    #[cfg(unix)]
    pid: Option<rustix::process::Pid>,
    /// Set once the close phase's group signal landed (or the leader proved
    /// gone): `start_kill` sends until one lands, never one after that, and
    /// nothing signals after the reap. The pre-reap phase (A5) repeats while
    /// the group settles (MIK-8213), then closes the gate for good.
    signals_closed: bool,
    /// The leader's exit, from the single reap.
    status: Option<ExitStatus>,
    /// When the reaper first stepped this tree, and how far it got (MIK-7923).
    reaping: Option<(std::time::Instant, ReapPhase)>,
    /// How the reaper ends this tree; consumed by its first step.
    ending: Ending,
    /// The exit wait before the kill, once a graceful ending has started.
    grace: Option<Grace>,
    /// The gateway's stop deadline, when its backend belongs to one: cuts the
    /// waits so the kill lands in time (see `StopDeadline`).
    stop_deadline: Option<std::sync::Arc<super::reaper::StopDeadline>>,
    /// The descendant sweep: everything still attached to this
    /// backend by parent pid dies with it. Taken by the one run, before the
    /// group kill.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    sweep: Option<super::sweep::Sweep>,
    /// The leader's pid, so a start-time read that failed at construction is
    /// retried at the first snapshot.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    sweep_root: Option<u32>,
    /// The ending this tree's handover published under its stop deadline, shared
    /// with the stop's kill at its return. Every reap and every first-escalation
    /// kill happens under its lock, so the stop never signals a reaped leader.
    #[cfg(unix)]
    end: Option<std::sync::Arc<std::sync::Mutex<super::tree_end::TreeEnd>>>,
    /// The deadline it was published under, until the handover's first step ran.
    #[cfg(unix)]
    published_by: Option<std::sync::Arc<super::reaper::StopDeadline>>,
    /// Published after the stop's return began: killed on the first step,
    /// before any sweep, whatever ending the handover planned.
    #[cfg(unix)]
    kill_first: bool,
    /// Published once the stop's return began, before K read the list: the
    /// first step only snapshots, within this shared bound (see
    /// `first_step_at_return`).
    #[cfg(unix)]
    snapshot_until: Option<std::time::Instant>,
    #[cfg(all(test, unix))]
    pub(super) term_signals_sent: usize,
    #[cfg(test)]
    pub(super) group_signals_sent: usize,
    #[cfg(all(test, unix))]
    pub(super) signals_refused: usize,
    /// Test-only: replaces `PRE_REAP_GRACE` for this tree, so a test can tell
    /// "the leader's exit ended the wait" from "the grace ran out" by outcome
    /// rather than by elapsed time (MIK-8222).
    #[cfg(all(test, unix))]
    pub(super) grace_for_test: Option<std::time::Duration>,
    /// Test-only: replaces [`REAP_DEADLINE`] for this tree, so a row that
    /// asserts the reaped status does not race the deadline on a loaded host
    /// (MIK-8360). The deadline's own behaviour is pinned with synthetic
    /// `Instant`s, not through this.
    #[cfg(test)]
    pub(super) reap_deadline_for_test: Option<std::time::Duration>,
    /// Test-only: while set, every step of this tree is `Pending` before it
    /// starts, so a row can hold one tree in the real reaper loop and watch
    /// the others finish around it, by event rather than by stopwatch
    /// (MIK-8360).
    #[cfg(test)]
    pub(super) hold_for_test: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Test-only: what this tree's snapshot costs (a sleep before it reads),
    /// and how long its SIGTERM waits before the syscall, so a row stages a
    /// slow pass by construction rather than by host load.
    #[cfg(all(test, unix))]
    pub(super) snapshot_cost_for_test: Option<std::time::Duration>,
    #[cfg(all(test, unix))]
    pub(super) term_delay_for_test: Option<std::time::Duration>,
}

/// How a tree handed to the reaper is ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ending {
    /// The kill at once: a dead or unresponsive backend, a dropped transport.
    Now,
    /// The MCP stdio order first (spec 2025-06-18, Lifecycle > Shutdown >
    /// stdio): stdin is already closed; wait up to `eof` for the leader to
    /// exit, then SIGTERM the group (Unix) and wait up to `term`, then the
    /// kill. A leader that exits in either wait goes straight to the kill,
    /// which sweeps what is left of its group.
    Graceful {
        eof: std::time::Duration,
        term: std::time::Duration,
    },
}

impl Ending {
    /// The longest the waits before the kill can take.
    pub(super) fn waits(self) -> std::time::Duration {
        match self {
            Self::Now => std::time::Duration::ZERO,
            Self::Graceful { eof, term } => eof + term,
        }
    }
}

/// The waits of a graceful ending, as instants from its first step.
#[derive(Debug, Clone, Copy)]
struct Grace {
    term_at: std::time::Instant,
    kill_at: std::time::Instant,
    /// When SIGTERM went out; Windows has no SIGTERM step.
    #[cfg(unix)]
    term_sent_at: Option<std::time::Instant>,
    /// The plan's SIGTERM came due before a cut was made: still owed, though the
    /// cut left less than the minimum phase.
    #[cfg(unix)]
    term_owed: bool,
    /// Test record only: the kill instant the last SIGTERM step planned.
    #[cfg(all(test, unix))]
    kill_due: Option<std::time::Instant>,
}

/// What the kernel says about the leader, without reaping it.
/// How long a tree handed to the reaper may take before it is dropped
/// unreaped (MIK-7923, design P3).
pub(super) const REAP_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

/// Test record of a finished tree (see the reaper's `FINISHED`). Unix-only,
/// like the only tests that read it.
#[cfg(all(test, unix))]
#[derive(Debug, Clone, Copy)]
pub(super) struct Counts {
    pub(super) pid: Option<u32>,
    pub(super) sent: usize,
    pub(super) refused: usize,
    pub(super) status: Option<ExitStatus>,
}

/// One [`ChildTree::reap_step`]: still working, or finished with the leader's
/// status (`None` when the deadline passed unreaped).
pub(super) enum Reap {
    Pending,
    Done(Option<ExitStatus>),
}

/// Where a stepped tree is in the reap order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReapPhase {
    /// Unix: the close signal is sent; waiting up to `PRE_REAP_GRACE` for the
    /// leader to exit before the A5 signal. Windows starts at `Reaping`.
    #[cfg_attr(not(unix), allow(dead_code))]
    Grace,
    /// Unix (MIK-8213): the leader has exited; the group is signalled again
    /// on every step until `PRE_REAP_SETTLE` after `since`, catching a member
    /// whose fork completed after an earlier signal's snapshot of the group.
    #[cfg_attr(not(unix), allow(dead_code))]
    Settle { since: std::time::Instant },
    /// The signal gate is closed; reaping the leader.
    Reaping,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Leader {
    Running,
    /// Exited but not reaped: its pid and group id are still ours.
    Zombie,
    /// Reaped (ECHILD): its ids may belong to someone else now.
    Gone,
    /// The probe failed some other way: ownership cannot be shown.
    Unproven,
}

#[cfg(unix)]
impl Leader {
    /// One `waitid(.., NOWAIT)` result (`Ok(exited)`) as a state; `None`
    /// means interrupted, so probe again.
    fn from_probe(probe: Result<bool, rustix::io::Errno>) -> Option<Self> {
        match probe {
            Ok(false) => Some(Self::Running),
            Ok(true) => Some(Self::Zombie),
            Err(rustix::io::Errno::CHILD) => Some(Self::Gone),
            Err(rustix::io::Errno::INTR) => None,
            Err(_) => Some(Self::Unproven),
        }
    }
}

impl ChildTree {
    pub(super) fn new(wrapper: Box<dyn ChildWrapper>) -> Self {
        #[cfg(unix)]
        let pid = wrapper
            .id()
            .and_then(|id| i32::try_from(id).ok())
            .and_then(rustix::process::Pid::from_raw);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let wrapper_pid = wrapper.id();
        Self {
            wrapper,
            #[cfg(unix)]
            pid,
            signals_closed: false,
            status: None,
            reaping: None,
            ending: Ending::Now,
            grace: None,
            stop_deadline: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            sweep: wrapper_pid
                .and_then(super::sweep::PlatformTable::identity_of)
                .map(|root| super::sweep::Sweep::new(root, super::sweep::config())),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            sweep_root: wrapper_pid,
            #[cfg(unix)]
            end: None,
            #[cfg(unix)]
            published_by: None,
            #[cfg(unix)]
            kill_first: false,
            #[cfg(unix)]
            snapshot_until: None,
            #[cfg(all(test, unix))]
            term_signals_sent: 0,
            #[cfg(test)]
            group_signals_sent: 0,
            #[cfg(all(test, unix))]
            signals_refused: 0,
            #[cfg(all(test, unix))]
            grace_for_test: None,
            #[cfg(test)]
            reap_deadline_for_test: None,
            #[cfg(test)]
            hold_for_test: None,
            #[cfg(all(test, unix))]
            snapshot_cost_for_test: None,
            #[cfg(all(test, unix))]
            term_delay_for_test: None,
        }
    }

    /// The leader's state, by `waitid(.., NOWAIT)`: never reaps. Once the
    /// leader is reaped here the pid is not probed again, since it may have
    /// been reused.
    #[cfg(unix)]
    pub(super) fn leader_state(&self) -> Leader {
        use rustix::process::{WaitId, WaitIdOptions, waitid};
        if self.status.is_some() {
            return Leader::Gone;
        }
        let Some(pid) = self.pid else {
            return Leader::Unproven;
        };
        // A row may make the probe fail, as an unexpected waitid error would.
        #[cfg(test)]
        if let Some(errno) = signal_log::probe_error(pid) {
            return Leader::from_probe(Err(errno)).unwrap_or(Leader::Unproven);
        }
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        loop {
            let probe = waitid(WaitId::Pid(pid), options).map(|exited| exited.is_some());
            if let Some(state) = Leader::from_probe(probe) {
                return state;
            }
        }
    }

    /// Whether the leader has exited. Never reaps on Unix; an unproven probe
    /// reads as running, so the caller's own connected flag decides.
    pub(super) fn exited(&mut self) -> bool {
        #[cfg(unix)]
        {
            matches!(self.leader_state(), Leader::Zombie | Leader::Gone)
        }
        #[cfg(not(unix))]
        {
            self.status.is_some() || matches!(self.wrapper.try_wait(), Ok(Some(_)))
        }
    }

    /// The only place a group signal is sent, always after an ownership check
    /// (Unix): the close signal, then the pre-reap signal (A5) repeated while
    /// the group settles, never after the reap.
    fn send_group_signal(&mut self) {
        // Test record only: whether the leader was seen exiting, so an ESRCH
        // from an already-ended group is told apart from one a wrong group
        // would give. Before the send, or right after an ESRCH: once killpg
        // finds no member, a leader that was in the group is already a zombie
        // (the descendant sweep's SIGKILL can land in between); one still
        // running was never in that group.
        #[cfg(all(test, unix))]
        let exited_before = matches!(self.leader_state(), Leader::Zombie | Leader::Gone);
        // A row may inject the ESRCH macOS gives a group with no live member.
        #[cfg(all(test, unix))]
        let sent = match signal_log::injection(self.pid) {
            Some(mode) => signal_log::answer(mode, self.pid),
            None => self.wrapper.start_kill(),
        };
        #[cfg(not(all(test, unix)))]
        let sent = self.wrapper.start_kill();
        #[cfg(all(test, unix))]
        let exited = exited_before
            || (signal_log::is_esrch(&sent)
                && matches!(self.leader_state(), Leader::Zombie | Leader::Gone));
        // The gate closes once the kill landed, or found the group already
        // ended. Any other failure leaves it open, so a later step retries the
        // kill rather than leaving the group unsignalled.
        #[cfg(unix)]
        let landed = super::tree_end::group_kill_landed(
            self.pid,
            sent.as_ref().err().and_then(std::io::Error::raw_os_error),
        );
        #[cfg(not(unix))]
        let landed = true;
        if landed {
            self.signals_closed = true;
        }
        #[cfg(test)]
        {
            self.group_signals_sent += 1;
            #[cfg(unix)]
            if let Some(pid) = self.pid {
                signal_log::record(pid, signal_log::kill_outcome(pid, &sent, exited));
            }
        }
        let _ = sent;
    }

    /// Signal the group if it is provably ours (Unix), or end the Job
    /// (Windows). A leak is preferred to signalling a group we cannot show
    /// is ours.
    pub(super) fn start_kill(&mut self) {
        if self.signals_closed {
            return;
        }
        #[cfg(unix)]
        match self.leader_state() {
            Leader::Running | Leader::Zombie => self.kill_under_end(),
            Leader::Gone => {
                self.signals_closed = true;
                #[cfg(test)]
                {
                    self.signals_refused += 1;
                    if let Some(pid) = self.pid {
                        signal_log::record(pid, signal_log::Sent::LeaderGone);
                    }
                }
            }
            // Ownership not shown this time: nothing is sent, and a later
            // step asks again.
            Leader::Unproven =>
            {
                #[cfg(test)]
                if let Some(pid) = self.pid {
                    signal_log::record(pid, signal_log::Sent::Unproven);
                }
            }
        }
        #[cfg(not(unix))]
        self.send_group_signal();
    }

    /// Choose how the reaper ends this tree, and the gateway stop deadline
    /// that may cut it short; set before the handover.
    pub(super) fn set_ending(
        &mut self,
        ending: Ending,
        stop_deadline: Option<std::sync::Arc<super::reaper::StopDeadline>>,
    ) {
        // Published after the stop's return began: killed at once, whatever
        // the handover planned.
        #[cfg(unix)]
        let ending = if self.kill_first { Ending::Now } else { ending };
        self.ending = ending;
        self.stop_deadline = stop_deadline;
    }

    /// The gateway stop deadline this tree's graceful ending runs under, if
    /// it has both.
    pub(super) fn graceful_deadline(&self) -> Option<std::sync::Arc<super::reaper::StopDeadline>> {
        match self.ending {
            Ending::Graceful { .. } => self.stop_deadline.clone(),
            Ending::Now => None,
        }
    }

    /// Record this tree's descendants now: called before the first signal of a
    /// stop (including the stdin close) and on every reaper step before the
    /// group kill. A start-time read that failed at construction is retried.
    /// The snapshot is given `limit`, the time the stop has left, and may spend
    /// more: its first reading always has a whole slice, and a host stall
    /// stretches any reading. The time it took is charged to the stop's plan.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(super) fn sweep_snapshot(&mut self, limit: std::time::Duration) {
        // A row may stage a slow snapshot, or park a handover inside it.
        #[cfg(test)]
        {
            if let Some(cost) = self.snapshot_cost_for_test {
                std::thread::sleep(cost);
            }
            super::tree_end::seam::here(super::tree_end::seam::At::InSnapshot, self.pid);
        }
        if self.sweep.is_none()
            && !self.signals_closed
            && let Some(root) = self
                .sweep_root
                .and_then(super::sweep::PlatformTable::identity_of)
        {
            self.sweep = Some(super::sweep::Sweep::new(root, super::sweep::config()));
        }
        if let Some(sweep) = self.sweep.as_mut() {
            sweep.snapshot_within(&mut super::sweep::PlatformTable::new(), limit);
        }
        if let Some(sweep) = self.sweep.as_ref() {
            // Read after the snapshot: a leader still running now ran through it.
            let view = end_link::View::of(self.leader_state());
            self.publish_members(sweep, view);
        }
    }

    /// No descendant sweep on this platform.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    #[allow(clippy::unused_self)]
    pub(super) fn sweep_snapshot(&mut self, _limit: std::time::Duration) {}

    /// Freeze, verify and kill every descendant, once, before the group kill.
    /// Residuals are logged as a count and pids only: never a command line.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn sweep_descendants(&mut self) {
        let Some(mut sweep) = self.sweep.take() else {
            tracing::warn!(
                backend = self.wrapper.id(),
                "descendant sweep not run: the backend's start time could not be read"
            );
            return;
        };
        // Test record only: the sweep runs now, its freeze first.
        #[cfg(test)]
        if let Some(pid) = self.pid {
            signal_log::record(pid, signal_log::Sent::SweepRan);
        }
        // The sweep kills the root, so no read after its collect can show the
        // leader still anchored the tree: its view never clears the unrecorded
        // mark (only a snapshot's can). That only ever adds an `unvisited` to R.
        let view = end_link::View::Unanchored;
        // The last verified view goes to the stop's kill at its return.
        let report = super::tree_end::run_sweep_into(
            &mut sweep,
            &mut super::sweep::PlatformTable::new(),
            super::sweep::process_budget(),
            self.end.as_deref(),
            view,
        );
        // Test record only: the sweep's own SIGKILL of the root, so no ending
        // is silent (the group kill that follows is recorded by its sender).
        #[cfg(test)]
        if let (Some(pid), Some(root)) = (self.pid, self.sweep_root)
            && report.killed.iter().any(|who| who.pid == root)
        {
            signal_log::record(pid, signal_log::Sent::SweepKill);
        }
        if report.needs_warn() {
            tracing::warn!(
                backend = self.wrapper.id(),
                residual = report.residual.len(),
                unreadable = report.unknown,
                unconfirmed_stopped = report.unconfirmed,
                stuck_stopped = report.stuck_stopped,
                rescued = report.rescued,
                stop_mismatch = report.stop_mismatch,
                incomplete_reads = report.incomplete_reads,
                killed = report.killed.len(),
                continued = report.continued.len(),
                passes = report.passes,
                pids = ?report.residual.iter().map(|who| who.pid).collect::<Vec<_>>(),
                "descendant sweep could not confirm every descendant gone (process table errors counted as unreadable)"
            );
        }
    }

    /// End the tree and reap the leader, one non-blocking step at a time, for
    /// the reaper thread
    /// (MIK-7923, design P3): it needs no runtime, never sleeps and never
    /// awaits. Order (MIK-8080): the close signal on the first step,
    /// then (Unix) up to `PRE_REAP_GRACE` for the leader to exit, the A5
    /// signal, the gate closed, then the reap. Past [`REAP_DEADLINE`] it
    /// gives up unreaped, with the gate closed, and the caller drops the tree.
    /// One fixed `now` for the whole step: what a hand-driven row passes.
    #[cfg(test)]
    pub(super) fn reap_step(&mut self, now: std::time::Instant) -> Reap {
        self.reap_step_clocked(&|| now)
    }

    /// One step on a clock, as the reaper steps a tree: the clock is
    /// read after this step's snapshot for its decisions, and again right after
    /// a SIGTERM lands, so neither a slow snapshot nor a slow send shortens the
    /// minimum phase before the kill.
    pub(super) fn reap_step_clocked(&mut self, clock: &dyn Fn() -> std::time::Instant) -> Reap {
        if let Some(status) = self.status {
            return Reap::Done(Some(status));
        }
        #[cfg(test)]
        if self
            .hold_for_test
            .as_ref()
            .is_some_and(|held| held.load(std::sync::atomic::Ordering::SeqCst))
        {
            return Reap::Pending;
        }
        // Handed over by the stop's own retire at its return: this step, on
        // the stop's thread, only snapshots; the reaper's next one goes on.
        #[cfg(unix)]
        if let Some(until) = self.snapshot_until.take() {
            self.first_step_at_return(until, clock());
            return Reap::Pending;
        }
        // Before the first signal, and on every step while the waits run: the
        // sweep's picture of the tree is taken while the backend still holds it.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if self.reaping.is_none() {
            let before = clock();
            let left = self
                .stop_deadline
                .as_ref()
                .and_then(|deadline| deadline.get())
                .map_or(std::time::Duration::MAX, |at| {
                    at.saturating_duration_since(before)
                });
            self.sweep_snapshot(left);
        }
        // This step's decisions read the clock after its snapshot.
        let now = clock();
        if self.reaping.is_none() && self.in_grace(now, clock) {
            return Reap::Pending;
        }
        // Whether this step sends the first close signal: a retry waits for
        // the next one.
        #[cfg(unix)]
        let first_kill_now = self.reaping.is_none();
        let (started, phase) = if let Some(state) = self.reaping {
            state
        } else {
            // Published after the stop's return began: the gated group kill
            // goes first, before the sweep's freeze and scan.
            #[cfg(unix)]
            if self.kills_first() {
                self.start_kill();
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            self.sweep_descendants();
            self.start_kill();
            let state = (now, Self::FIRST_REAP_PHASE);
            self.reaping = Some(state);
            state
        };
        let elapsed = now.saturating_duration_since(started);
        #[cfg(test)]
        let deadline = self.reap_deadline_for_test.unwrap_or(REAP_DEADLINE);
        #[cfg(not(test))]
        let deadline = REAP_DEADLINE;
        if elapsed >= deadline {
            self.signals_closed = true;
            tracing::warn!(
                pid = self.wrapper.id(),
                "stdio child not reaped within its deadline; dropped unreaped"
            );
            return Reap::Done(None);
        }
        #[cfg(all(test, unix))]
        let grace = self.grace_for_test.unwrap_or(PRE_REAP_GRACE);
        #[cfg(all(not(test), unix))]
        let grace = PRE_REAP_GRACE;
        #[cfg(unix)]
        if phase == ReapPhase::Grace {
            // A close signal that did not land (a failed send, or ownership
            // not shown) is tried again on every later step of the grace.
            if !first_kill_now && !self.signals_closed {
                self.start_kill();
            }
            if !self.exited() && elapsed < grace {
                return Reap::Pending;
            }
            self.reaping = Some((started, ReapPhase::Settle { since: now }));
        }
        // A5, repeated until the group settles (MIK-8080, MIK-8213): a group
        // signal on every step for `PRE_REAP_SETTLE` after the leader exits.
        // One signal is not enough on macOS: a fork already under way when a
        // signal lands can complete after that signal's snapshot, and its
        // child is in the group but in no snapshot so far. Each signal is
        // ownership-checked: the unreaped leader holds the group id, so it
        // cannot name a reused group. A refusal closes the gate at once.
        #[cfg(unix)]
        if let Some((_, ReapPhase::Settle { since })) = self.reaping {
            if matches!(self.leader_state(), Leader::Running | Leader::Zombie) {
                self.send_group_signal();
                if now.saturating_duration_since(since) < PRE_REAP_SETTLE {
                    return Reap::Pending;
                }
            } else {
                #[cfg(test)]
                {
                    self.signals_refused += 1;
                }
            }
            self.signals_closed = true;
            self.reaping = Some((started, ReapPhase::Reaping));
        }
        #[cfg(not(unix))]
        let _ = phase;
        match self.try_reap() {
            Some(status) => {
                self.status = Some(status);
                Reap::Done(Some(status))
            }
            None => Reap::Pending,
        }
    }

    /// This tree's signal counts and `status`, for the test record.
    #[cfg(all(test, unix))]
    pub(super) fn counts(&self, status: Option<ExitStatus>) -> Counts {
        Counts {
            // Captured at spawn: tokio's `id()` is `None` once reaped.
            pid: self
                .pid
                .and_then(|pid| u32::try_from(pid.as_raw_nonzero().get()).ok()),
            sent: self.group_signals_sent,
            refused: self.signals_refused,
            status,
        }
    }

    #[cfg(unix)]
    const FIRST_REAP_PHASE: ReapPhase = ReapPhase::Grace;
    #[cfg(not(unix))]
    const FIRST_REAP_PHASE: ReapPhase = ReapPhase::Reaping;

    /// The leader's status if it can be reaped now, without blocking.
    ///
    /// Unix reaps through the NATIVE tokio child, never the wrapper:
    /// process-wrap's `ProcessGroupChild::try_wait` reaps with a raw group
    /// `waitpid` first, so tokio would not record the exit and its
    /// `kill_on_drop` would stay armed against a pid the kernel may reuse.
    /// Windows has no pid to reuse and keeps the Job wrapper's own `try_wait`,
    /// matching what the release line's async reap observed there.
    fn try_reap(&mut self) -> Option<ExitStatus> {
        #[cfg(unix)]
        {
            self.reap_under_end()
        }
        #[cfg(not(unix))]
        {
            self.wrapper.try_wait().ok().flatten()
        }
    }

    /// Test-only: reap through the raw wrapper, behind the tree's back, as a
    /// regression that bypassed it would.
    #[cfg(all(test, unix))]
    pub(super) async fn reap_bypassing_tree(&mut self) {
        let _ = self.wrapper.wait().await;
    }

    #[cfg(all(test, unix))]
    pub(super) fn pid(&self) -> Option<u32> {
        self.wrapper.id()
    }

    /// Test-only: this tree's SIGTERM instant as its step recorded it, and the
    /// kill instant that step planned from it.
    #[cfg(all(test, unix))]
    pub(super) fn term_plan_for_test(
        &self,
    ) -> Option<(Option<std::time::Instant>, Option<std::time::Instant>)> {
        self.grace.map(|grace| (grace.term_sent_at, grace.kill_due))
    }
}

/// How long the pre-reap signal waits for a killed leader to exit.
#[cfg(unix)]
const PRE_REAP_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// How long, after the leader exits, the group keeps being signalled before
/// the gate closes and the leader is reaped (MIK-8213).
#[cfg(unix)]
const PRE_REAP_SETTLE: std::time::Duration = std::time::Duration::from_millis(50);

/// Slack added to the nested gateway's worst case below, for a kill or a reap
/// that lands late on a busy host.
#[cfg(unix)]
const NESTED_TERM_MARGIN: std::time::Duration = std::time::Duration::from_millis(150);
/// The margin alone, so a row can play a nested gateway's slowest hurried path.
#[cfg(all(test, unix))]
pub(super) const NESTED_TERM_MARGIN_FOR_TEST: std::time::Duration = NESTED_TERM_MARGIN;

/// What a nested gateway needs after the SIGTERM that tells it to hurry: its
/// hurried backend waits ([`super::reaper::HURRY_WINDOW`]), then the reap's
/// grace for a killed leader and its settle, plus a margin. An outer stop gives
/// its SIGTERM wait at least this much when its waits can afford it, so the
/// inner's own kill lands before the outer's. Derived here, beside the reap
/// constants it depends on, so changing them moves it.
#[cfg(unix)]
pub(super) const NESTED_TERM_NEED: std::time::Duration = super::reaper::HURRY_WINDOW
    .saturating_add(PRE_REAP_GRACE)
    .saturating_add(PRE_REAP_SETTLE)
    .saturating_add(NESTED_TERM_MARGIN);
/// Windows has no SIGTERM phase.
#[cfg(not(unix))]
pub(super) const NESTED_TERM_NEED: std::time::Duration = std::time::Duration::ZERO;

/// Test-only record of the signals the reaper sends (see the module).
#[cfg(all(test, unix))]
#[path = "stdio_child_tree_signal_log.rs"]
pub(crate) mod signal_log;

#[path = "stdio_child_tree_grace.rs"]
mod grace;

/// This tree's share of the stop's kill at its return: the published ending,
/// and the reap and the first kill under its lock.
#[cfg(unix)]
#[path = "stdio_child_tree_end.rs"]
mod end_link;

#[cfg(tp5)]
#[cfg(all(test, unix))]
#[path = "stdio_child_tree_tests.rs"]
mod tests;
#[cfg(tp5)]
#[cfg(all(test, windows))]
#[path = "stdio_child_tree_windows_tests.rs"]
mod windows_tests;

impl Drop for ChildTree {
    /// The fallback kill, never the normal path: a dropped transport and a
    /// replaced slot hand their tree to the reaper (MIK-7923), so this runs
    /// for a tree the reaper finished (its gate already closed) or one it
    /// could not take. Gated like every other group signal.
    fn drop(&mut self) {
        self.start_kill();
        #[cfg(unix)]
        self.release_end();
    }
}

/// The native tokio child at the bottom of a wrapper chain: the same walk as
/// process-wrap's `try_inner_child_mut`, which is `unsafe` in its signature;
/// this crate is `#![deny(unsafe_code)]`. `None` when the chain ends in a
/// child that is not a tokio one.
#[cfg(unix)]
fn native_child(wrapper: &mut dyn ChildWrapper) -> Option<&mut tokio::process::Child> {
    let mut current = wrapper;
    loop {
        if (&*current as &dyn std::any::Any).is::<tokio::process::Child>() {
            return (current as &mut dyn std::any::Any).downcast_mut::<tokio::process::Child>();
        }
        let here = std::ptr::from_ref::<dyn ChildWrapper>(current).cast::<()>();
        let next = current.inner_mut();
        if std::ptr::eq(
            here,
            std::ptr::from_ref::<dyn ChildWrapper>(next).cast::<()>(),
        ) {
            return None;
        }
        current = next;
    }
}
