// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The descendant sweep: before a backend's own group kill, every process still
//! descended from it (each backend leads its own process group, so a group kill
//! never reaches a gateway-child's own backends) is frozen, verified and killed.
//!
//! The platform sits behind [`ProcessTable`] (Linux `/proc` and pidfd, macOS
//! libproc), so the sweep's order of signals, its deadline slices and its
//! residual accounting are tested against an in-memory table.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// A process as the sweep knows it: the pid and the start time that tell it apart
/// from a later process that reuses the pid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Identity {
    pub(super) pid: u32,
    pub(super) start: u64,
}

/// What a process is doing, as far as the sweep can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProcState {
    Running,
    Stopped,
    Zombie,
    Gone,
    /// The table could not read it (an error, not an exit): never taken for gone.
    Unknown,
}

/// The signals the sweep sends (and the macOS preview's escapee scan).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sig {
    Stop,
    Cont,
    Kill,
}

/// How the table reaches a process: a handle that names exactly it (a pidfd), or
/// its bare pid after an identity re-read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Handle {
    Held,
    ByPid,
}

/// Why a signal was not delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SignalError {
    /// The pid now belongs to a different process (or none): nothing was sent.
    Mismatch,
    Denied,
    Failed,
    /// A by-pid Kill was refused because the process is not known to be stopped.
    NotStopped,
}

/// What the by-pid gate lets a table do with a signal it may deliver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Gate {
    Send,
    /// Send nothing and answer Ok: a Kill to a zombie, which is already dead.
    Done,
}

/// The gate every by-pid path (no pidfd) applies before it signals, after the
/// identity re-read: a Kill goes only to a stopped process, since a stopped
/// process cannot exit and free its pid on its own. A zombie gets no Kill at all:
/// it is dead, the signal would do nothing to it, and its pid can be reaped and
/// reused at any moment, so only a stranger could feel it. A signal through a
/// pidfd needs no such gate.
pub(super) fn by_pid_gate(sig: Sig, state: ProcState) -> Result<Gate, SignalError> {
    match (sig, state) {
        (Sig::Kill, ProcState::Stopped) | (Sig::Stop | Sig::Cont, _) => Ok(Gate::Send),
        (Sig::Kill, ProcState::Zombie) => Ok(Gate::Done),
        (Sig::Kill, _) => Err(SignalError::NotStopped),
    }
}

/// One reading of the process table.
pub(super) struct Listing {
    /// Every process the table could read, with its parent pid.
    pub(super) rows: Vec<(Identity, u32)>,
    /// False when the listing or any entry failed to read for a reason other
    /// than the process being gone: absence from `rows` then proves nothing.
    pub(super) complete: bool,
    /// Pids that exist but could not be read (not ours, or an error): a member
    /// among them is not pruned for being absent from `rows`.
    pub(super) unreadable: Vec<u32>,
    /// Seeds with their own evidence of death: gone, or a different start
    /// time at their pid. The only identities a reading may prune.
    pub(super) gone: Vec<Identity>,
    /// A walked reading: every walked task's own state was Stopped before and
    /// after its children read; every listed child was still that process's
    /// child and Stopped when listed; the task set did not grow. A Zombie
    /// settles nothing, except a walked process found fully exited (leader-only
    /// task dir, Zombie at both reads, no children) already in an earlier
    /// reading of the same freeze (design delta D5''''). A full scan is always
    /// settled.
    pub(super) settled: bool,
}

/// The full-scan tables' one pruning rule: the seeds a COMPLETE scan does not
/// list, and could read, are gone; an incomplete scan names none.
pub(super) fn full_scan_gone(seeds: &[Identity], listing: &Listing) -> Vec<Identity> {
    if !listing.complete {
        return Vec::new();
    }
    seeds
        .iter()
        .filter(|seed| {
            !listing.rows.iter().any(|(who, _)| who == *seed)
                && !listing.unreadable.contains(&seed.pid)
        })
        .copied()
        .collect()
}

/// What a rescue did for a member whose pid no longer names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rescue {
    /// A later-born process at the pid, stopped or running, was resumed.
    Resumed,
    /// Nothing at that pid needed resuming (it is gone, or not later-born).
    NothingToDo,
    /// A later-born process was found and could not be resumed, or the pid could
    /// not be read: it may be left stopped.
    Failed,
}

/// Whether `found`, the process now at a member's pid, is a reuser the sweep's
/// stray SIGSTOP may have hit: the member was alive when the sweep read it, so any
/// other process at its pid was created after that read. One that reads Stopped
/// was stopped by us; one that reads Running may still have our stop pending, and
/// a SIGCONT discards it. That a later-born process was stopped by us is an
/// inference, not proof: the price of never leaving a stranger stopped.
pub(super) fn is_stray_stop(member: Identity, found: Identity, state: ProcState) -> bool {
    found.pid == member.pid
        && found.start > member.start
        && matches!(state, ProcState::Stopped | ProcState::Running)
}

/// Resume the stranger a stray by-pid stop may have landed on, and count what
/// came of it.
fn rescue_stray(table: &mut dyn ProcessTable, member: Identity, report: &mut SweepReport) {
    match table.rescue(member) {
        Rescue::Resumed => report.rescued += 1,
        Rescue::NothingToDo => {}
        Rescue::Failed => {
            report.stop_mismatch += 1;
            report.residual.push(member);
        }
    }
}

/// The process table the sweep reads and signals through.
pub(super) trait ProcessTable {
    /// One reading. `walk` names the processes it starts from and walks down
    /// (the root and the members); `stat_only` names the dropped ones, read for
    /// their own death and never walked. `until` is when it must stop, on this
    /// table's own clock ([`Self::now`]).
    fn read(&mut self, walk: &[Identity], stat_only: &[Identity], until: Duration) -> Listing;
    fn state(&mut self, id: Identity) -> ProcState;
    /// Signal `id` only if it is still that process. `held` says the sweep holds
    /// a budget slot for a handle (a pidfd) on this process; a table without
    /// handles, or a sweep without a slot, reaches it by bare pid.
    fn signal(&mut self, id: Identity, sig: Sig, held: bool) -> Result<Handle, SignalError>;
    /// A monotonic clock.
    fn now(&mut self) -> Duration;
    /// Give back any handle held for `id` (a signal to it failed, so the sweep
    /// does not keep its budget slot).
    fn release(&mut self, _id: Identity) {}
    /// Wait `pause` between two polls of a state or two readings, so waiting
    /// for the tree to change does not spin a core.
    fn idle(&mut self, _pause: Duration) {}
    /// A by-pid signal to `member` found its pid taken by another process: resume
    /// that one (the sweep's SIGSTOP may have landed on it, or be pending on it).
    /// Only a process created after the member qualifies (see [`is_stray_stop`]).
    fn rescue(&mut self, _member: Identity) -> Rescue {
        Rescue::NothingToDo
    }
}

/// The bounds one sweep runs under.
#[derive(Clone, Copy, Debug)]
pub(super) struct SweepConfig {
    /// The share of the stop deadline for freezing and re-walking. The terminal
    /// kills that follow are non-blocking sends and are never cut: a cut would
    /// leave stopped processes behind.
    pub(super) freeze_slice: Duration,
    /// The most members one sweep holds.
    pub(super) cap: usize,
}

/// What a sweep did.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct SweepReport {
    pub(super) killed: Vec<Identity>,
    pub(super) continued: Vec<Identity>,
    /// Members not confirmed gone, and members dropped past the cap.
    pub(super) residual: Vec<Identity>,
    /// Residual members whose state the table could not read.
    pub(super) unknown: usize,
    /// Members a by-pid Kill was refused for, as not known to be stopped.
    pub(super) unconfirmed: usize,
    /// Members the sweep stopped, could not kill, and could not continue.
    pub(super) stuck_stopped: usize,
    /// Reusers a stray by-pid SIGSTOP landed on, resumed.
    pub(super) rescued: usize,
    /// Reusers a stray by-pid SIGSTOP may have left stopped (rescue failed).
    pub(super) stop_mismatch: usize,
    /// Table readings that were incomplete (a failed listing or entry).
    pub(super) incomplete_reads: u32,
    pub(super) passes: u32,
}

impl SweepReport {
    /// Whether the stop must warn that it could not confirm every descendant
    /// gone: a member left over, a short reading, or a signal it could not
    /// confirm, land or undo.
    pub(super) fn needs_warn(&self) -> bool {
        !self.residual.is_empty()
            || self.incomplete_reads > 0
            || self.unconfirmed > 0
            || self.stuck_stopped > 0
            || self.rescued > 0
            || self.stop_mismatch > 0
    }
}

/// The process-wide budget of held handles (pidfds) that every sweep draws on.
pub(super) struct PidfdBudget {
    limit: usize,
    used: std::sync::atomic::AtomicUsize,
}

/// One held-handle slot; dropping it gives the slot back.
pub(super) struct Permit<'a>(&'a PidfdBudget);

impl PidfdBudget {
    /// The budget for a process whose soft file-descriptor limit is `nofile` and
    /// which keeps `reserve` descriptors for its own sockets: never above 4096,
    /// never below 64.
    pub(super) fn limit_for(nofile: usize, reserve: usize) -> usize {
        nofile.saturating_sub(reserve).clamp(64, 4096)
    }

    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit,
            used: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// A slot, or `None` when every slot is in use.
    pub(super) fn take(&self) -> Option<Permit<'_>> {
        use std::sync::atomic::Ordering;
        self.used
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |used| {
                (used < self.limit).then_some(used + 1)
            })
            .ok()
            .map(|_| Permit(self))
    }

    #[cfg(test)]
    pub(super) fn in_use(&self) -> usize {
        self.used.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0
            .used
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// One backend's sweep.
pub(super) struct Sweep {
    root: Identity,
    cfg: SweepConfig,
    /// Every descendant seen so far, with its parent pid (pruned when it dies).
    members: BTreeMap<Identity, u32>,
    /// Descendants past the cap, never touched, reported at the end.
    dropped: BTreeSet<Identity>,
    /// Incomplete table readings so far.
    incomplete_reads: u32,
}

/// What the sweep stopped, and whether the stop was its own.
struct Frozen {
    id: Identity,
    held: bool,
    /// The sweep moved it from running to stopped (so it may continue it).
    ours: bool,
}

impl Sweep {
    pub(super) fn new(root: Identity, cfg: SweepConfig) -> Self {
        Self {
            root,
            cfg,
            members: BTreeMap::new(),
            dropped: BTreeSet::new(),
            incomplete_reads: 0,
        }
    }

    /// The members this sweep knows now, by identity: what a stop's kill at its
    /// return may reach once the identity gate shows each is still the same.
    pub(super) fn members(&self) -> impl Iterator<Item = Identity> + '_ {
        self.members.keys().copied()
    }

    /// Record the descendants now, before the first signal of the stop.
    /// A reading CUT by its slice (the host
    /// stalled past it) is no picture of the tree, so the snapshot reads
    /// again with a fresh slice, collecting each time, up to `SNAPSHOT_SLICES`
    /// readings. A reading incomplete for another reason (an unreadable
    /// entry) is not retried: it would read the same next time. After the
    /// last slice the snapshot keeps what it found; `incomplete_reads` counts
    /// every short reading and the sweep's report warns. A retry also needs a
    /// whole slice of `limit` (the time the stop has left) still unspent, so
    /// a late stop with a small budget reads once. That first reading always
    /// has its whole slice: a stop with less than a slice left overspends,
    /// by at most that slice (and the one read in flight when it ends).
    pub(super) fn snapshot_within(&mut self, table: &mut dyn ProcessTable, limit: Duration) {
        let began = table.now();
        for _ in 0..SNAPSHOT_SLICES {
            let until = table.now() + SNAPSHOT_SLICE;
            let listing = self.read(table, until);
            let cut = !listing.complete && table.now() >= until;
            self.collect(&listing);
            let spent = table.now().saturating_sub(began);
            if !cut || spent.saturating_add(SNAPSHOT_SLICE) > limit {
                break;
            }
        }
    }

    /// Test only: a snapshot with no stop deadline to fit.
    #[cfg(test)]
    pub(super) fn snapshot(&mut self, table: &mut dyn ProcessTable) {
        self.snapshot_within(table, Duration::MAX);
    }

    /// One reading: walked from the root and every member, the dropped read
    /// for their death only.
    fn read(&self, table: &mut dyn ProcessTable, until: Duration) -> Listing {
        let walk: Vec<Identity> = std::iter::once(self.root)
            .chain(self.members.keys().copied())
            .collect();
        let stat_only: Vec<Identity> = self.dropped.iter().copied().collect();
        table.read(&walk, &stat_only, until)
    }

    /// Add every live descendant of the root and of every member, drop exactly
    /// the identities the reading names gone (a member or dropped one leaves
    /// only on its own evidence, never for being absent), and hold the cap
    /// (lowest pids kept).
    fn collect(&mut self, listing: &Listing) -> usize {
        let rows = &listing.rows;
        let gone: BTreeSet<Identity> = listing.gone.iter().copied().collect();
        self.members.retain(|who, _| !gone.contains(who));
        self.dropped.retain(|who| !gone.contains(who));
        if !listing.complete {
            self.incomplete_reads += 1;
        }
        let mut parents: BTreeSet<u32> = self.members.keys().map(|who| who.pid).collect();
        parents.insert(self.root.pid);
        let mut added = 0;
        loop {
            let mut found: Vec<(Identity, u32)> = rows
                .iter()
                .filter(|(who, ppid)| {
                    parents.contains(ppid)
                        && who.pid != self.root.pid
                        && !self.members.contains_key(who)
                        && !self.dropped.contains(who)
                })
                .copied()
                .collect();
            // The cap keeps the lowest pids, whatever order the table lists.
            found.sort_by_key(|(who, _)| who.pid);
            if found.is_empty() {
                break;
            }
            for (who, ppid) in found {
                parents.insert(who.pid);
                if self.members.len() < self.cfg.cap {
                    self.members.insert(who, ppid);
                    added += 1;
                } else {
                    self.dropped.insert(who);
                }
            }
        }
        added
    }

    /// Freeze, verify and kill the members and the root; nothing is left stopped.
    pub(super) fn run(
        &mut self,
        table: &mut dyn ProcessTable,
        budget: &PidfdBudget,
    ) -> SweepReport {
        let mut report = SweepReport::default();
        let freeze_start = table.now();
        let freeze_end = freeze_start + self.cfg.freeze_slice;
        // Pids, counts and durations only: a sweep log never carries a path or
        // a command line.
        tracing::debug!(
            root = self.root.pid,
            members = self.members.len(),
            slice_ms = self.cfg.freeze_slice.as_millis(),
            "descendant sweep: freeze start"
        );
        let mut settled = false;
        let mut pause = Duration::ZERO;
        // Freeze first: the root and every member the snapshot recorded are
        // stopped before any reading, so a reading cannot spend the slice
        // before anything is frozen. Anything but Gone (Unknown included)
        // counts as live.
        let root_live = table.state(self.root) != ProcState::Gone;
        let mut frozen: Vec<Frozen> = Vec::new();
        let mut permits: Vec<Permit<'_>> = Vec::new();
        // Freeze: the root first, then the members, re-walking from the frozen
        // set until a pass adds nothing or the freeze slice ends.
        let mut pending: Vec<Identity> = Vec::new();
        if root_live {
            pending.push(self.root);
        }
        pending.extend(self.members.keys().copied());
        loop {
            report.passes += 1;
            let frozen_before = frozen.len();
            for who in std::mem::take(&mut pending) {
                if table.now() >= freeze_end || frozen.iter().any(|f| f.id == who) {
                    continue;
                }
                // Only a process seen already stopped (a debugger's stop) or already
                // a zombie is not the sweep's to continue: an unreadable state is
                // not proof that the stop was someone else's.
                let ours = matches!(table.state(who), ProcState::Running | ProcState::Unknown);
                let permit = budget.take();
                match table.signal(who, Sig::Stop, permit.is_some()) {
                    Ok(handle) => {
                        let held = handle == Handle::Held;
                        frozen.push(Frozen {
                            id: who,
                            held,
                            ours,
                        });
                        permits.extend(permit.filter(|_| held));
                    }
                    Err(_) => table.release(who),
                }
            }
            // Confirmed, not assumed: only stopped, zombie or gone count.
            for entry in &frozen {
                while table.now() < freeze_end
                    && matches!(
                        table.state(entry.id),
                        ProcState::Running | ProcState::Unknown
                    )
                {
                    table.idle(PAUSE_FLOOR);
                }
            }
            if table.now() >= freeze_end {
                break;
            }
            // D5'''': no pause before the first reading; then 1 ms, doubling per
            // unsettled reading to PAUSE_CAP, back to 1 ms after a pass that froze
            // something new. Never past the slice: a re-read with no pause spins
            // a core and starves the very processes it waits on.
            if !pause.is_zero() {
                if frozen.len() > frozen_before {
                    pause = PAUSE_FLOOR;
                }
                let left = freeze_end.saturating_sub(table.now());
                table.idle(pause.min(left));
                if table.now() >= freeze_end {
                    break;
                }
            }
            let listing = self.read(table, freeze_end);
            settled = listing.settled;
            let added = self.collect(&listing);
            // Stable only on a COMPLETE and SETTLED reading that adds nothing: a
            // running parent's children file may leave a child out, and after a
            // failed or cut-short reading the walk goes on until the slice ends.
            if listing.complete && listing.settled && added == 0 {
                break;
            }
            pause = if pause.is_zero() {
                PAUSE_FLOOR
            } else {
                (pause * 2).min(PAUSE_CAP)
            };
            pending = self
                .members
                .keys()
                .copied()
                .filter(|who| !frozen.iter().any(|f| f.id == *who))
                .collect();
        }
        tracing::debug!(
            root = self.root.pid,
            passes = report.passes,
            settled,
            freeze_ms = table.now().saturating_sub(freeze_start).as_millis(),
            "descendant sweep: freeze end"
        );
        self.terminate(table, budget, &frozen, &mut permits, root_live, &mut report);
        report.residual.extend(self.dropped.iter().copied());
        report.incomplete_reads = self.incomplete_reads;
        drop(permits);
        report
    }

    /// The terminal phase: every member and the root get their kill whatever the
    /// freeze slice did; a process the sweep stopped and could not kill is
    /// continued so it is never left stopped.
    fn terminate<'a>(
        &self,
        table: &mut dyn ProcessTable,
        budget: &'a PidfdBudget,
        frozen: &[Frozen],
        permits: &mut Vec<Permit<'a>>,
        root_live: bool,
        report: &mut SweepReport,
    ) {
        let mut targets: Vec<Identity> = self.members.keys().copied().collect();
        if root_live {
            targets.push(self.root);
        }
        for who in targets {
            let entry = frozen.iter().find(|f| f.id == who);
            let mut held = entry.is_some_and(|f| f.held);
            if entry.is_none()
                && let Some(permit) = budget.take()
            {
                // Never frozen (the slice ended, or its stop failed): only a
                // handle that names the exact process may kill it unstopped.
                permits.push(permit);
                held = true;
            }
            match table.signal(who, Sig::Kill, held) {
                Ok(_) => {
                    report.killed.push(who);
                    continue;
                }
                Err(SignalError::NotStopped) => report.unconfirmed += 1,
                // By pid, the member's pid names another process now: the stop
                // may have landed on it. Resume it if it is a stopped reuser;
                // the old identity has nothing left to continue or kill.
                Err(SignalError::Mismatch) if entry.is_some() && !held => {
                    rescue_stray(table, who, report);
                    continue;
                }
                Err(_) => {}
            }
            if entry.is_some_and(|f| f.ours) {
                match table.signal(who, Sig::Cont, held) {
                    Ok(_) => report.continued.push(who),
                    // By pid, the pid changed hands after the last look: the
                    // stop may sit on its new holder, so that one is rescued.
                    Err(SignalError::Mismatch) if !held => {
                        rescue_stray(table, who, report);
                        continue;
                    }
                    Err(_) => report.stuck_stopped += 1,
                }
            }
            match table.state(who) {
                ProcState::Gone => {}
                ProcState::Unknown => {
                    report.unknown += 1;
                    report.residual.push(who);
                }
                _ => report.residual.push(who),
            }
        }
        // A member frozen by pid whose identity left the set before the kill (the
        // re-walk found its pid held by someone else): its stop may have landed
        // on that stranger, and there is nothing left to kill under the old name.
        let targeted: BTreeSet<Identity> = self.members.keys().copied().collect();
        for entry in frozen {
            if !entry.held && entry.id != self.root && !targeted.contains(&entry.id) {
                rescue_stray(table, entry.id, report);
            }
        }
    }
}

/// Why [`kill_one_member`] did not kill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NotKilled {
    /// Nothing of ours is at that pid any more: gone, another process, or a
    /// stranger our stop hit that the rescue then dealt with.
    Identity,
    /// It may still be ours and alive (did not stop in time, unreadable, a send
    /// refused), or a stranger our stop hit could not be resumed.
    Failed,
}

/// One member, killed the sweep's way, for the stop's return: through a handle
/// when a slot gives one; else stopped by pid, confirmed Stopped, then killed by
/// pid, so no by-pid Kill reaches a running process. `left` is the time the
/// caller has; the polling for the stop gets at most [`PAUSE_CAP`] of it. A stop
/// of ours that is not followed by a kill is undone (a Cont, or the rescue when
/// the pid changed hands), and those sends are never cut by the limit.
pub(super) fn kill_one_member(
    table: &mut dyn ProcessTable,
    budget: &PidfdBudget,
    id: Identity,
    left: Duration,
) -> Result<(), NotKilled> {
    let until = table.now().saturating_add(left.min(PAUSE_CAP));
    let running = match table.state(id) {
        ProcState::Gone => return Err(NotKilled::Identity),
        ProcState::Zombie => return Ok(()),
        ProcState::Unknown => return Err(NotKilled::Failed),
        ProcState::Running => true,
        ProcState::Stopped => false,
    };
    if let Some(_slot) = budget.take() {
        let held = table.signal(id, Sig::Kill, true);
        table.release(id);
        match held {
            Ok(_) => return Ok(()),
            // No handle could be had and it is running: the stop route below.
            Err(SignalError::NotStopped) => {}
            Err(SignalError::Mismatch) => return Err(NotKilled::Identity),
            Err(SignalError::Denied | SignalError::Failed) => return Err(NotKilled::Failed),
        }
    }
    // A member found Stopped was stopped by someone else: never ours to continue.
    let ours = running;
    if ours {
        match table.signal(id, Sig::Stop, false) {
            Ok(_) => {}
            Err(SignalError::Mismatch) => return Err(NotKilled::Identity),
            Err(_) => return Err(NotKilled::Failed),
        }
        loop {
            match table.state(id) {
                ProcState::Stopped => break,
                ProcState::Zombie => return Ok(()),
                ProcState::Gone => return Err(lost(table, id)),
                ProcState::Running | ProcState::Unknown if table.now() < until => {
                    table.idle(PAUSE_FLOOR);
                }
                ProcState::Running | ProcState::Unknown => return Err(undo(table, id)),
            }
        }
    }
    match table.signal(id, Sig::Kill, false) {
        Ok(_) => Ok(()),
        Err(SignalError::Mismatch) if ours => Err(lost(table, id)),
        Err(SignalError::Mismatch) => Err(NotKilled::Identity),
        Err(_) if ours => Err(undo(table, id)),
        Err(_) => Err(NotKilled::Failed),
    }
}

/// Our stop went to `id` and no kill followed: continue it, or rescue the new
/// holder of the pid when the Cont finds it changed hands.
fn undo(table: &mut dyn ProcessTable, id: Identity) -> NotKilled {
    match table.signal(id, Sig::Cont, false) {
        Err(SignalError::Mismatch) => lost(table, id),
        _ => NotKilled::Failed,
    }
}

/// The pid stopped naming `id` after our stop: the stop may sit on whoever holds
/// the pid now, so the rescue looks.
fn lost(table: &mut dyn ProcessTable, id: Identity) -> NotKilled {
    match table.rescue(id) {
        Rescue::Resumed | Rescue::NothingToDo => NotKilled::Identity,
        Rescue::Failed => NotKilled::Failed,
    }
}

#[cfg(target_os = "linux")]
#[path = "stdio_sweep_linux.rs"]
mod linux;
#[cfg(target_os = "linux")]
pub(super) use linux::LinuxTable;
#[cfg(any(target_os = "macos", test))]
#[path = "stdio_sweep_macos.rs"]
mod macos;
#[cfg(target_os = "macos")]
pub(super) use macos::MacTable;
// The macOS preview's memory watchdog reads these two, and nothing else here.
#[cfg(target_os = "macos")]
pub(crate) use macos::{
    all_pids, footprint, group_members, leader_start, marked, rescue_stray, seen, signal_same,
};

/// The table of the host the gateway runs on.
#[cfg(target_os = "linux")]
pub(super) type PlatformTable = LinuxTable;
#[cfg(target_os = "macos")]
pub(super) type PlatformTable = MacTable;

/// The share of a backend's kill reserve the sweep may spend freezing and
/// re-walking: twice the Linux freeze measured at the 4000-member cap (326 ms,
/// real children and pidfds), so a table at its cap is frozen before the kills
/// begin and no unfrozen member can still fork while they go out.
const FREEZE_SLICE: Duration = Duration::from_millis(700);
/// How long the snapshot before a stop may read: the first-snapshot p99
/// target. A reading cut short only seeds; it prunes nothing.
const SNAPSHOT_SLICE: Duration = Duration::from_millis(5);
/// How many readings one snapshot may take when they are cut. Each reading
/// has one slice plus the read in flight when the slice passes, so a host
/// stall stretches it: 80 runs on Spark (t9477snap7c) saw three cuts in a
/// row twice, the fourth reading completing, 38.8 ms for the whole snapshot.
/// The time is charged to the stop's plan (`plan::ending_around_snapshot`).
const SNAPSHOT_SLICES: u32 = 4;
/// The wait between two polls of a frozen process's state, and the first
/// pause between two unsettled readings (design delta D5'''').
const PAUSE_FLOOR: Duration = Duration::from_millis(1);
/// The longest pause between two unsettled readings: about the longest wait
/// for one state change plus scheduling seen under the 2-core, 16-thread load
/// repro (16.4 ms). Provisional: the acceptance run measures it.
const PAUSE_CAP: Duration = Duration::from_millis(16);
/// The room the terminal kills are guaranteed after the freeze, checked at
/// compile time against the reaper's kill reserve: five times the Linux kill
/// phase measured at the cap (141 ms), as the margin for macOS, whose cost per
/// member (a libproc read, then stop, verify and kill) is not measured. The
/// kills themselves are never cut, since a cut would leave stopped processes.
pub(super) const TERMINAL_ROOM: Duration = Duration::from_millis(750);
const _: () = assert!(
    FREEZE_SLICE.as_millis() + TERMINAL_ROOM.as_millis()
        <= super::reaper::KILL_RESERVE.as_millis() / 2,
    "the sweep may take at most half of the reaper's kill reserve"
);
/// Descriptors the gateway keeps for its own sockets and files.
const FD_RESERVE: usize = 512;

/// The one limit that bounds both the descendants a sweep holds and the
/// pidfds all sweeps hold together: the descriptor limit less a reserve, never
/// above 4096 and never below 64 (the reviewed design's formula).
fn fd_limit() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        let nofile = rustix::process::getrlimit(rustix::process::Resource::Nofile)
            .current
            .and_then(|limit| usize::try_from(limit).ok())
            .unwrap_or(1024);
        let limit = PidfdBudget::limit_for(nofile, FD_RESERVE);
        if limit < 4096 {
            tracing::info!(limit, nofile, "descendant sweep: limit below its cap");
        }
        limit
    })
}

/// The bounds every backend's sweep runs under.
pub(super) fn config() -> SweepConfig {
    SweepConfig {
        freeze_slice: FREEZE_SLICE,
        cap: fd_limit(),
    }
}

/// The one pidfd budget of this process.
pub(super) fn process_budget() -> &'static PidfdBudget {
    static BUDGET: std::sync::OnceLock<PidfdBudget> = std::sync::OnceLock::new();
    BUDGET.get_or_init(|| PidfdBudget::new(fd_limit()))
}

#[cfg(tp5)]
#[cfg(test)]
#[path = "stdio_sweep_tests.rs"]
mod tests;
#[cfg(tp5)]
#[cfg(test)]
#[path = "stdio_sweep_walk_tests.rs"]
mod walk_tests;
