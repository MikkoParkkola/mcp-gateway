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
    /// The tree was dropped before its leader was reaped or signalled: its child handle is gone, so the pid may
    /// already name another process. Nothing is sent to it; R names it `refused_gone`.
    Released,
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
    /// No member is on record from a view taken while the leader anchored its tree, so K cannot reach its
    /// descendants and R names the leader `unvisited`. Set when the ending is inserted, in the same hold, whatever
    /// the admission; cleared only by a view taken while the leader ran, in the hold that stores its members. From
    /// the return on, a marked ending is never pruned and settle never drops its `unvisited`.
    pub(super) unrecorded: bool,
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
            unrecorded: false,
        }
    }

    /// The end a handover publishes: marked unrecorded until a view of its tree is on record.
    fn published(pid: Pid) -> Self {
        Self {
            unrecorded: true,
            ..Self::new(pid)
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

/// Why a member was not killed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MemberRefused {
    /// Its pid no longer names it, or it could not be shown to be the same process.
    Identity,
    /// The signal failed, or the member could not be held still in time.
    Failed,
}

/// The calls K makes, so the in-memory rows can stage each one.
pub(super) trait Ports {
    fn now(&self) -> Instant;
    fn probe(&self, leader: Pid) -> Probe;
    /// One first-escalation group SIGKILL to the leader's group; `Err` carries the errno.
    fn kill_group(&self, leader: Pid) -> Result<(), i32>;
    /// SIGKILL to one member by the sweep's own gate (a handle, or a stopped process by pid), giving up at `by`.
    fn kill_member(&self, member: Member, by: Instant) -> Result<(), MemberRefused>;
}

/// What every R line opens with: the return's own, and a late handover's line naming itself.
pub(super) const R_PREFIX: &str =
    "unresolved shutdown outcomes for stdio trees at the stop's return:";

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
    /// Members the pass never reached by the deadline, and leaders whose members were never recorded (published
    /// past the return's snapshot budget): either way, descendants the stop could not account for.
    pub(super) unvisited: Vec<Pid>,
    pub(super) hurried: Vec<Pid>,
    /// Members this pass killed: not a key of the warn line, read only when the passes are folded, so no list
    /// names a pid the stop killed.
    pub(super) killed: Vec<Pid>,
    /// Leaders named `unvisited` because their members were never recorded: not a key of the warn line; the
    /// fold keeps them `unvisited` even once signalled or reaped.
    pub(super) unrecorded: Vec<Pid>,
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
        let mut line = String::from(R_PREFIX);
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
/// deadline. Each entry carries its leader pid beside its lock, as published. A lock never blocks the stop: one
/// pass tries every leader once with `try_lock` (the deadline checked before each), then the members of every
/// tree it could reach are walked, then the held entries are tried again until the deadline, so one held lock
/// costs no other tree its members. An entry still held then is named `busy` by that pid, never counted as
/// signalled (its holder is the reaper inside `try_reap` or `start_kill`, which reaps or signals it); one the
/// pass never reached is named `unvisited`.
pub(super) fn kill_published(
    published: &[(Pid, Arc<Mutex<TreeEnd>>)],
    ports: &impl Ports,
    deadline: Instant,
) -> Report {
    let mut report = Report::default();
    let mut members = Queue::default();
    let mut held = Vec::new();
    for entry in published {
        if ports.now() >= deadline {
            report.unvisited.push(entry.0);
            continue;
        }
        if !try_leader(entry, ports, &mut report, &mut members) {
            held.push(entry);
        }
    }
    members.walk(ports, deadline, &mut report);
    while !held.is_empty() && ports.now() < deadline {
        // A short pause between rounds, never past the deadline: the holder is a bounded syscall section.
        std::thread::sleep(
            std::time::Duration::from_millis(1)
                .min(deadline.saturating_duration_since(ports.now())),
        );
        // Past the deadline an entry is not tried again: it stays held, named busy.
        held.retain(|entry| {
            ports.now() >= deadline || !try_leader(entry, ports, &mut report, &mut members)
        });
        members.walk(ports, deadline, &mut report);
    }
    report.busy = held.iter().map(|(pid, _)| *pid).collect();
    report
}

/// The members K still has to walk: those of the trees it signalled itself come first, since they have no
/// other owner in time; those of trees found already signalled (their sweep ran and may have left survivors)
/// have had one try already and come after.
#[derive(Default)]
struct Queue {
    now: Vec<Member>,
    later: Vec<Member>,
}

impl Queue {
    /// Kill the queued members, each through the sweep's one-member kill, until the deadline; the rest are
    /// `unvisited`.
    fn walk(&mut self, ports: &impl Ports, deadline: Instant, report: &mut Report) {
        for member in self.now.drain(..).chain(self.later.drain(..)) {
            if ports.now() >= deadline {
                report.unvisited.push(member.pid);
                continue;
            }
            match ports.kill_member(member, deadline) {
                Ok(()) => report.killed.push(member.pid),
                Err(MemberRefused::Identity) => report.skipped_identity.push(member.pid),
                Err(MemberRefused::Failed) => report.failed.push(member.pid),
            }
        }
    }
}

/// One try at a leader's lock: `false` when it is held.
fn try_leader(
    entry: &(Pid, Arc<Mutex<TreeEnd>>),
    ports: &impl Ports,
    report: &mut Report,
    members: &mut Queue,
) -> bool {
    match entry.1.try_lock() {
        Ok(mut end) => kill_leader(&mut end, ports, report, members),
        Err(std::sync::TryLockError::Poisoned(poisoned)) => {
            kill_leader(&mut poisoned.into_inner(), ports, report, members);
        }
        Err(std::sync::TryLockError::WouldBlock) => return false,
    }
    true
}

/// One leader's turn: nothing for a reaped tree; for one already signalled, its members queued after the
/// others; the gated group kill for a pending one whose leader is still ours, with its members queued first;
/// the reason named otherwise.
fn kill_leader(end: &mut TreeEnd, ports: &impl Ports, report: &mut Report, members: &mut Queue) {
    // Whatever its state, a tree whose members were never recorded has descendants K cannot reach.
    if end.unrecorded {
        report.unvisited.push(end.pid);
        report.unrecorded.push(end.pid);
    }
    match end.state {
        EndState::Reaped => return,
        EndState::Signalled => {
            members.later.extend_from_slice(&end.members);
            return;
        }
        EndState::Released => {
            report.refused_gone.push(end.pid);
            members.later.extend_from_slice(&end.members);
            return;
        }
        EndState::Pending => {}
    }
    // Every member goes through the identity gate, whatever its leader's answer below.
    members.now.extend_from_slice(&end.members);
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

/// What the stop keeps back before its deadline for its return: three minimum phases, taken from the backend
/// stage's own budget, never added to it. One share each, in order: the snapshots of the handovers the stop's
/// retire makes (from the return point), K and the wait for handovers in flight (to [`k_cutoff`]), and the final
/// pass (to the deadline). A process killed by SIGKILL outside an uninterruptible wait exits within milliseconds,
/// so a minimum phase is room for the reaper to collect what a pass killed.
pub(crate) const FINAL_RESERVE: std::time::Duration = super::reaper::MIN_PHASE.saturating_mul(3);

// The three shares are one minimum phase each: snapshots that use their whole share still leave K one. Block
// form: a bare `assert!` as the const's expression trips semicolon_in_expressions_from_non_local_macros under
// Kani's toolchain.
const _: () = {
    assert!(FINAL_RESERVE.as_nanos() == 3 * super::reaper::MIN_PHASE.as_nanos());
};

/// One published handover: its leader pid beside its lock, and whether its first step is still to run.
#[derive(Debug)]
struct Entry {
    pid: Pid,
    end: Arc<Mutex<TreeEnd>>,
    in_flight: bool,
}

/// How far the stop's return has got, as a handover sees it when it publishes. Ordered: admission only moves on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Admission {
    /// No return yet: the handover goes on as planned.
    #[default]
    Open,
    /// K has read the list: the handover is killed on its own first step, before its sweep.
    Finalized,
    /// The final pass has taken its copy: nothing will look at the list again, so the handover kills at once,
    /// on the handing thread, before any other work.
    Closed,
}

/// Every tree handed over under one stop deadline, and how far the stop's return has got. Held only to push an
/// entry, read the flags or copy the list: no snapshot, probe or signal runs under it. R's copy of it is the last
/// look the return takes; a handover that publishes after admission closed is killed on its own thread and names
/// itself in its own warn line, so none goes unreported even when it lands after R's copy.
#[derive(Debug, Default)]
pub(super) struct Published {
    entries: Vec<Entry>,
    admission: Admission,
    /// The list length at which `publish` prunes next.
    prune_at: usize,
    /// Set when the stop's return begins: until then a handover published by the stop's own retire may snapshot
    /// its tree on the stop's thread; past it, the tree is published only. Shared by every such handover.
    snapshot_until: Option<Instant>,
}

impl Published {
    /// The stop's return begins: handovers from now on snapshot until `until`, and do nothing else on the
    /// handing thread before K.
    pub(super) fn begin_return(&mut self, until: Instant) {
        self.snapshot_until.get_or_insert(until);
    }

    /// The return's shared snapshot bound, while admission is still open: `None` before the return began, and
    /// once K has read the list (a handover is then killed on its own first step instead).
    pub(super) fn snapshot_until(&self) -> Option<Instant> {
        self.snapshot_until
            .filter(|_| self.admission == Admission::Open)
    }

    /// A handover's first action: publish its tree's ending, before any snapshot, and learn how far the stop's
    /// return has got. Amortized O(1) under the mutex: the list is pruned only once it has doubled since the last
    /// prune, so reaped handovers never grow it without bound; an entry not yet reaped (a Released one included)
    /// stays for the return to kill and to name.
    pub(super) fn publish(&mut self, pid: Pid) -> (Arc<Mutex<TreeEnd>>, Admission) {
        if self.entries.len() >= self.prune_at {
            self.prune();
            self.prune_at = self.entries.len().saturating_mul(2).max(16);
        }
        let end = Arc::new(Mutex::new(TreeEnd::published(pid)));
        self.entries.push(Entry {
            pid,
            end: Arc::clone(&end),
            in_flight: true,
        });
        (end, self.admission)
    }

    /// The handover of `end` has run its first step.
    pub(super) fn landed(&mut self, end: &Arc<Mutex<TreeEnd>>) {
        for entry in &mut self.entries {
            if Arc::ptr_eq(&entry.end, end) {
                entry.in_flight = false;
            }
        }
    }

    /// Move admission on to `to` (never back) and copy the list, in one hold, pruned first.
    fn take_copy(&mut self, to: Admission) -> Vec<(Pid, Arc<Mutex<TreeEnd>>)> {
        self.admission = self.admission.max(to);
        self.prune();
        self.copy()
    }

    /// Drop only entries proven reaped: one the reaper gave up on, or whose tree is gone unreaped, stays for the
    /// return to kill and to name. From the return on (its snapshots armed, or K's copy taken), a reaped entry still
    /// marked unrecorded stays too, so a pass reads it and R names it; before any return no report is pending, so
    /// it goes, and a long-lived gateway's list stays bounded.
    fn prune(&mut self) {
        let returning = self.snapshot_until.is_some() || self.admission != Admission::Open;
        self.entries.retain(|entry| {
            entry.in_flight
                || !entry.end.try_lock().is_ok_and(|end| {
                    end.state == EndState::Reaped && !(returning && end.unrecorded)
                })
        });
    }

    /// Test-only: whether K has read the list.
    #[cfg(test)]
    pub(super) fn is_returning(&self) -> bool {
        self.admission != Admission::Open
    }

    /// The list as it stands.
    fn copy(&self) -> Vec<(Pid, Arc<Mutex<TreeEnd>>)> {
        self.entries
            .iter()
            .map(|entry| (entry.pid, Arc::clone(&entry.end)))
            .collect()
    }

    /// The pids of handovers whose first step has not run yet.
    fn in_flight(&self) -> Vec<Pid> {
        self.entries
            .iter()
            .filter(|entry| entry.in_flight)
            .map(|entry| entry.pid)
            .collect()
    }
}

/// Whether a group kill landed, given its errno (`None` when the syscall returned Ok): Ok; ESRCH, no member left
/// to signal; or, on macOS, EPERM from a group with no live member left, which its killpg answers for a group of
/// zombies. Any other errno is a kill that failed: the tree stays pending, so a later step tries again.
pub(super) fn group_kill_landed(leader: Option<Pid>, errno: Option<i32>) -> bool {
    match errno {
        None => true,
        Some(errno) if errno == rustix::io::Errno::SRCH.raw_os_error() => true,
        Some(errno) if errno == rustix::io::Errno::PERM.raw_os_error() => {
            leader.is_some_and(only_zombies_left)
        }
        Some(_) => false,
    }
}

/// Whether `leader`'s group holds no live member: macOS only, where EPERM can mean that. A table that cannot be
/// read counts as live.
fn only_zombies_left(leader: Pid) -> bool {
    #[cfg(target_os = "macos")]
    {
        u32::try_from(leader.as_raw_nonzero().get())
            .ok()
            .and_then(super::sweep::PlatformTable::group_has_live_member)
            == Some(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = leader;
        false
    }
}

/// The calls K makes on this host: the same ownership probe, group kill and identity gate the reaper uses.
pub(super) struct HostPorts;

impl Ports for HostPorts {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn probe(&self, leader: Pid) -> Probe {
        use rustix::process::{WaitId, WaitIdOptions, waitid};
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        loop {
            match waitid(WaitId::Pid(leader), options) {
                Ok(None) => return Probe::Running,
                Ok(Some(_)) => return Probe::Zombie,
                Err(rustix::io::Errno::CHILD) => return Probe::Gone,
                Err(rustix::io::Errno::INTR) => {}
                Err(_) => return Probe::Unproven,
            }
        }
    }

    /// A kill that found the group already ended (ESRCH) counts as landed, as it does for `start_kill`. EPERM is a
    /// failure here, unconfirmed: the macOS zombie-only reading needs a table scan, which K's bounded pass does not
    /// make (the reaper's own kill still makes it).
    fn kill_group(&self, leader: Pid) -> Result<(), i32> {
        let sent = rustix::process::kill_process_group(leader, rustix::process::Signal::KILL);
        let errno = sent.err().map(rustix::io::Errno::raw_os_error);
        let landed = match errno {
            Some(errno) if !group_kill_landed(None, Some(errno)) => Err(errno),
            _ => Ok(()),
        };
        #[cfg(test)]
        {
            super::signal_log::record_return_kill(leader);
            super::signal_log::record(
                leader,
                match landed {
                    Ok(()) => super::signal_log::Sent::Kill,
                    Err(errno) => super::signal_log::Sent::KillFailed { errno },
                },
            );
        }
        landed
    }

    /// The sweep's own one-member kill (`sweep::kill_one_member`): through a handle when a slot gives one, else
    /// stopped by pid, confirmed stopped and then killed by pid, so a running member is never killed by bare pid.
    fn kill_member(&self, member: Member, by: Instant) -> Result<(), MemberRefused> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use super::sweep::{Identity, NotKilled, PidfdBudget};
            let pid = u32::try_from(member.pid.as_raw_nonzero().get())
                .map_err(|_| MemberRefused::Identity)?;
            let id = Identity {
                pid,
                start: member.start_time,
            };
            // A row may withhold the handle, to reach the by-pid route on any host.
            #[cfg(test)]
            let none = PidfdBudget::new(0);
            #[cfg(test)]
            let budget = if super::signal_log::member_handles_withheld() {
                &none
            } else {
                super::sweep::process_budget()
            };
            #[cfg(not(test))]
            let budget: &PidfdBudget = super::sweep::process_budget();
            super::sweep::kill_one_member(
                &mut super::sweep::PlatformTable::new(),
                budget,
                id,
                by.saturating_duration_since(Instant::now()),
            )
            .map_err(|lost| match lost {
                NotKilled::Identity => MemberRefused::Identity,
                NotKilled::Failed => MemberRefused::Failed,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (member, by);
            Err(MemberRefused::Identity)
        }
    }
}

/// The stop's return, from `deadline - FINAL_RESERVE`. Admission is `Open` until K copies the list, `Finalized`
/// from that copy on, and `Closed` from the final pass's copy on (see [`Admission`] for what each asks of a late
/// handover). K runs first; then, until `deadline - MIN_PHASE`,
/// a wait that ends early only once no handover is in flight and every published tree is reaped; then the final
/// pass over everything published by then, late ones included, until the deadline; then a wait, never past the
/// deadline, for the reaps of what was killed. R's warn line is logged when any list is not empty. Returns K's
/// report and the final pass's, apart, then R as settled.
pub(super) async fn end_at_return(
    published: &parking_lot::Mutex<Published>,
    deadline: tokio::time::Instant,
) -> [Report; 3] {
    let last_call = k_cutoff(deadline);
    let first = published.lock().take_copy(Admission::Finalized);
    let k_pass = kill_published(&first, &HostPorts, last_call.into_std());
    wait_until(last_call, || {
        let published = published.lock();
        published.in_flight().is_empty() && all_reaped(&published.copy())
    })
    .await;
    // A row may park the return right before its final copy.
    #[cfg(test)]
    seam::here_keyed(seam::At::BeforeFinalCopy, seam::key_of(published));
    // Admission closes with the final copy: a handover publishing after it
    // kills at once, so none is left between the two.
    let (last, in_flight) = {
        let mut published = published.lock();
        (
            published.take_copy(Admission::Closed),
            published.in_flight(),
        )
    };
    let mut last_pass = kill_published(&last, &HostPorts, deadline.into_std());
    last_pass.in_flight = in_flight;
    wait_until(deadline, || all_reaped(&last)).await;
    // A row may park the return right before it assembles R.
    #[cfg(test)]
    seam::here_keyed(seam::At::BeforeReport, seam::key_of(published));
    // R tells what is left at the return, so it is read from the endings now, after the passes and the wait,
    // over a fresh copy: a handover published once admission closed was killed on its own thread and is in
    // neither pass, but R still names what it left. The copy is for the report only; nothing is sent from it.
    let everything = published.lock().copy();
    let mut left = k_pass.clone();
    left.merge(last_pass.clone());
    left.settle(&everything);
    if let Some(line) = left.line() {
        tracing::warn!("{line}");
    }
    [k_pass, last_pass, left]
}

/// When K's pass and the wait for handovers in flight end: one minimum phase before `deadline`, which the final
/// pass keeps for itself.
pub(super) fn k_cutoff(deadline: tokio::time::Instant) -> tokio::time::Instant {
    deadline
        .checked_sub(super::reaper::MIN_PHASE)
        .unwrap_or(deadline)
}

/// Wait, looking again at the reaper's own tick (or at `by`, if that comes first), until `done` holds or `by`
/// passes.
async fn wait_until(by: tokio::time::Instant, mut done: impl FnMut() -> bool) {
    const LOOK_AGAIN: std::time::Duration = std::time::Duration::from_millis(10);
    while !done() {
        let now = tokio::time::Instant::now();
        if now >= by {
            break;
        }
        tokio::time::sleep(LOOK_AGAIN.min(by - now)).await;
    }
}

/// Whether every one of `ends` is done: reaped, or released with nothing left to send. One whose lock is held is
/// not known to be.
fn all_reaped(ends: &[(Pid, Arc<Mutex<TreeEnd>>)]) -> bool {
    ends.iter().all(|(_, end)| {
        end.try_lock()
            .is_ok_and(|end| matches!(end.state, EndState::Reaped | EndState::Released))
    })
}

impl Report {
    /// Fold the final pass into K's report: each pid once per list, a tree the final pass signalled no longer
    /// counted as failed, refused or unproven, and `busy` as the final pass left it (K's busy entries were
    /// tried again there).
    fn merge(&mut self, last: Self) {
        self.signalled.extend(last.signalled);
        self.refused_gone.extend(last.refused_gone);
        self.unproven.extend(last.unproven);
        self.failed.extend(last.failed);
        self.skipped_identity.extend(last.skipped_identity);
        self.unvisited.extend(last.unvisited);
        self.hurried.extend(last.hurried);
        // Kept beside `settle`'s re-read, which cannot see this case: a tree held through the final pass and
        // released, still Pending, before R is read. `settle` names the opposite one: free in the pass, held at R.
        self.busy = last.busy;
        self.in_flight = last.in_flight;
        for list in [
            &mut self.signalled,
            &mut self.refused_gone,
            &mut self.unproven,
            &mut self.failed,
            &mut self.skipped_identity,
            &mut self.unvisited,
            &mut self.hurried,
        ] {
            list.sort_unstable_by_key(|pid| pid.as_raw_nonzero().get());
            list.dedup();
        }
        let signalled = self.signalled.clone();
        for list in [&mut self.refused_gone, &mut self.unproven, &mut self.failed] {
            list.retain(|pid| !signalled.contains(pid));
        }
        // No list names a pid either pass killed, or a leader either pass signalled, except a leader whose
        // members were never recorded: it stays `unvisited`.
        self.killed.extend(last.killed);
        self.unrecorded.extend(last.unrecorded);
        let done: Vec<Pid> = self.killed.iter().chain(&signalled).copied().collect();
        let unrecorded = self.unrecorded.clone();
        for list in [&mut self.failed, &mut self.skipped_identity] {
            list.retain(|pid| !done.contains(pid));
        }
        self.unvisited
            .retain(|pid| unrecorded.contains(pid) || !done.contains(pid));
    }

    /// Bring the leader lists to what the endings show now: a reaped tree is named nowhere but `hurried` (and
    /// `unvisited` when its members were never recorded); a tree
    /// any sender signalled and not yet reaped is `signalled`; a Released one is `refused_gone` only; one whose lock
    /// is held is `busy`; a hurried mark
    /// is kept. Member lists stay as the passes left them: a reaped leader says nothing of its members.
    fn settle(&mut self, ends: &[(Pid, Arc<Mutex<TreeEnd>>)]) {
        let named = |list: &[Pid], pid: Pid| list.contains(&pid);
        for (pid, end) in ends {
            let pid = *pid;
            let Ok(end) = end.try_lock() else {
                if !named(&self.busy, pid) {
                    self.busy.push(pid);
                }
                continue;
            };
            if end.hurried && !named(&self.hurried, pid) {
                self.hurried.push(pid);
            }
            // A leader whose members were never recorded stays `unvisited`, whatever its state: read off the
            // ending itself, so one no pass reached is named too.
            if end.unrecorded {
                if !named(&self.unrecorded, pid) {
                    self.unrecorded.push(pid);
                }
                if !named(&self.unvisited, pid) {
                    self.unvisited.push(pid);
                }
            }
            let unrecorded = named(&self.unrecorded, pid);
            match end.state {
                EndState::Reaped => {
                    for list in [
                        &mut self.signalled,
                        &mut self.refused_gone,
                        &mut self.unproven,
                        &mut self.failed,
                        &mut self.busy,
                        &mut self.in_flight,
                    ] {
                        list.retain(|other| *other != pid);
                    }
                    if !unrecorded {
                        self.unvisited.retain(|other| *other != pid);
                    }
                }
                EndState::Signalled => {
                    if !named(&self.signalled, pid) {
                        self.signalled.push(pid);
                    }
                    for list in [
                        &mut self.refused_gone,
                        &mut self.unproven,
                        &mut self.failed,
                        &mut self.busy,
                    ] {
                        list.retain(|other| *other != pid);
                    }
                    if !unrecorded {
                        self.unvisited.retain(|other| *other != pid);
                    }
                }
                EndState::Released => {
                    // Its latest outcome: never signalled, its pid no longer ours. Earlier leader outcomes of
                    // the same ending are superseded, so R names one.
                    if !named(&self.refused_gone, pid) {
                        self.refused_gone.push(pid);
                    }
                    for list in [&mut self.unproven, &mut self.failed, &mut self.busy] {
                        list.retain(|other| *other != pid);
                    }
                }
                EndState::Pending => {}
            }
        }
    }
}

/// Test-only parking places inside a handover, the reap and the first kill.
#[cfg(test)]
#[path = "stdio_tree_end_seam.rs"]
pub(crate) mod seam;

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[path = "stdio_tree_end_sweep.rs"]
mod sweep_link;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) use sweep_link::{View, run_sweep_into, store_members};

#[cfg(tp5)]
#[cfg(test)]
#[path = "stdio_tree_end_tests.rs"]
mod tests;
