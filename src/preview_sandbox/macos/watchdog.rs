// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The macOS preview's memory bound (ADR-027's 4 GiB). macOS refuses
//! `RLIMIT_AS` at that size, so the bound is kept from outside: a thread
//! that, every 100 ms for the preview's whole life, sums the physical
//! footprint of every process in the preview's process group and kills the
//! group when the sum passes the bound. A fast allocation can overshoot the
//! bound by what it allocates within one poll; a process that left the group
//! is not counted (the marker scan's to find).
//!
//! When the memory cannot be measured, the bound cannot be kept, so the
//! group is killed for that instead: a live member whose footprint cannot be
//! read, or three failed listings of the group in a row.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// ADR-027's bound on a preview's memory: 4 GiB.
pub(crate) const BOUND: u64 = 4 << 30;

/// How often the group is measured.
pub(crate) const EVERY: Duration = Duration::from_millis(100);

/// The macOS memory bound, as the report states it.
pub(crate) const MEMORY: &str = "polled every 100 ms: the preview is killed once its processes \
     together pass 4 GiB; a fast allocation can overshoot that briefly, and a process that \
     leaves the preview's process group is not counted";

/// Failed listings in a row that end the preview.
const LISTING_FAILURES: u32 = 3;

/// Kill passes a finishing watchdog still makes for a decided stop while the
/// group lists members: about a second at the design's interval, so a
/// SIGKILL'd group is seen empty before the leader is handed back, and a
/// group that never empties cannot hold the teardown.
const DRAIN_PASSES: u32 = 10;

/// Why the watchdog stopped the preview.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The group's footprint passed the bound; the sum seen, in bytes.
    OverBound { seen: u64 },
    /// The group's memory could not be measured, so the bound could not be
    /// kept.
    Unmeasurable,
}

impl Stop {
    /// The reason as an answer gives it, in either phase.
    #[cfg_attr(
        all(test, not(target_os = "macos")),
        expect(dead_code, reason = "only the macOS launch reads it")
    )]
    pub(crate) fn words(self) -> &'static str {
        match self {
            Self::OverBound { .. } => "its processes together passed 4 GiB",
            Self::Unmeasurable => "its memory could not be measured",
        }
    }
}

/// The process group the watchdog measures; the real one reads libproc,
/// rows supply their own.
pub(crate) trait Group: Send {
    /// The group's live members; `None` when they cannot be listed.
    fn members(&mut self) -> Option<Vec<u32>>;
    /// One member's physical footprint in bytes; `None` when unreadable.
    fn footprint(&mut self, pid: u32) -> Option<u64>;
    /// The group id still names the process the group was started with (its
    /// leader's pid was not reused).
    fn same_leader(&mut self) -> bool;
    /// Kill every process in the group, and say how that went.
    fn kill(&mut self) -> Kill;
}

/// What one kill of the group did.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Kill {
    /// The signal was delivered; the group is not yet seen empty.
    Signalled,
    /// The signal was refused, and a listing that worked showed no live
    /// member: the group is empty.
    SeenEmpty,
    /// The kill did not take.
    NotTaken,
}

/// The right to reap the preview's group leader is its child handle, the one
/// the launch path holds (`tokio::process::Child`). The watchdog takes that
/// handle, so nobody else can wait on (reap) the leader while it lives, and
/// the leader's pid, which is the group id, cannot be handed to another
/// process while the watchdog may signal the group. Only a real child handle
/// is accepted: nothing that merely names a pid can stand in for it.
#[cfg(target_os = "macos")]
pub(crate) type Leader = tokio::process::Child;

/// How the watchdog's kill ended, as finishing reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Killing {
    /// No stop was decided, so nothing was killed.
    NotNeeded,
    /// A stop was decided and its kill left the group with no live member.
    Emptied,
    /// A stop was decided, but the group was never confirmed empty when the
    /// watchdog gave up: members were still listed, or every listing after
    /// a kill failed, through [`DRAIN_PASSES`] kill passes; or its thread
    /// ended some other way (a panic). The group is not known to be
    /// stopped. The launcher must treat this as a teardown that could not
    /// finish: the preview answers as overdue (500), and its home is kept,
    /// not removed.
    Survived,
}

/// What finishing a watchdog gives back.
#[derive(Debug)]
pub(crate) struct Finished<L> {
    /// Why the watchdog decided to stop the preview, if it did: the
    /// decision, recorded before any kill; whether the kill finished is
    /// `killing`'s to say.
    pub(crate) stop: Option<Stop>,
    /// How that stop's kill ended; `Emptied` only after a listing that
    /// worked showed no live member.
    pub(crate) killing: Killing,
    /// The leader's handle, the only way back to it, so it is reaped only
    /// once the watchdog can no longer signal its group.
    pub(crate) leader: L,
}

/// The watchdog of one preview, holding `L`, its group leader's handle
/// (`()` for rows with a scripted group). `running` is declared before
/// `leader`, so on drop the thread is ended before the handle drops.
pub(crate) struct Watchdog<L = ()> {
    running: Running,
    outcome: Arc<OnceLock<Stop>>,
    leader: L,
}

/// The measuring thread and its stop flag. Its own `Drop` ends the thread,
/// at most the passes [`Watchdog::finish`] allows, so a dropped watchdog
/// never lets its leader's handle go while the thread may still signal.
struct Running {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Killing>>,
}

impl Running {
    /// Stop the thread and wait for it; how its kill ended, `None` when the
    /// thread was already joined or panicked.
    fn end(&mut self) -> Option<Killing> {
        self.stop.store(true, Ordering::SeqCst);
        let thread = self.thread.take()?;
        thread.thread().unpark();
        thread.join().ok()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.end();
    }
}

#[cfg(target_os = "macos")]
impl Watchdog<Leader> {
    /// Watch the process group `leader` leads, every `every` against `bound`.
    /// The watchdog owns `leader` until [`Self::finish`] hands it back, so
    /// the group cannot be reaped, and its id reused, under a kill. Refused,
    /// with the handle back, when `leader` was already reaped (tokio's `id()`
    /// is then `None`), does not lead its own group (it must be spawned with
    /// `process_group(0)`), or its start time cannot be read. The refusal is
    /// boxed: a child handle is large, and `Ok` should not carry its size.
    pub(crate) fn over(
        leader: Leader,
        bound: u64,
        every: Duration,
    ) -> Result<Self, Box<(Leader, std::io::Error)>> {
        let Some(group) = leader.id().and_then(ProcessGroup::led_by) else {
            let err =
                std::io::Error::other("the preview's leader does not lead its own process group");
            return Err(Box::new((leader, err)));
        };
        match start(group, bound, every) {
            Ok((running, outcome)) => Ok(Self {
                running,
                outcome,
                leader,
            }),
            Err(err) => Err(Box::new((leader, err))),
        }
    }
}

impl Watchdog {
    /// Watch a scripted group, holding no leader.
    #[cfg(test)]
    pub(crate) fn scripted(
        group: impl Group + 'static,
        bound: u64,
        every: Duration,
    ) -> std::io::Result<Self> {
        Self::scripted_holding((), group, bound, every)
    }
}

impl<L> Watchdog<L> {
    /// Watch a scripted group while holding `leader`, for the rows that end
    /// a real preview under a scripted watchdog.
    #[cfg(test)]
    pub(crate) fn scripted_holding(
        leader: L,
        group: impl Group + 'static,
        bound: u64,
        every: Duration,
    ) -> std::io::Result<Self> {
        let (running, outcome) = start(group, bound, every)?;
        Ok(Self {
            running,
            outcome,
            leader,
        })
    }

    /// Why the watchdog decided to stop the preview, if it did; recorded
    /// before its kill, so it does not say the group is gone (finishing does).
    pub(crate) fn outcome(&self) -> Option<Stop> {
        self.outcome.get().copied()
    }

    /// End the watchdog (the teardown's first step) and wait for its thread:
    /// at most one measuring pass, or, when it decided a stop and the group
    /// still lists members, up to [`DRAIN_PASSES`] more kill passes. Then why
    /// it stopped the preview, if it did, how its kill ended, and the
    /// leader's handle, now safe to reap. Blocking.
    pub(crate) fn finish(mut self) -> Finished<L> {
        let ended = self.running.end();
        let stop = self.outcome();
        // A thread that did not hand back how it ended (it panicked) is read
        // as the worst case once a stop was decided.
        let killing = match (ended, stop) {
            (Some(killing), _) => killing,
            (None, None) => Killing::NotNeeded,
            (None, Some(_)) => Killing::Survived,
        };
        let Self { leader, .. } = self;
        Finished {
            stop,
            killing,
            leader,
        }
    }
}

/// Spawn the measuring thread over `group`.
fn start(
    group: impl Group + 'static,
    bound: u64,
    every: Duration,
) -> std::io::Result<(Running, Arc<OnceLock<Stop>>)> {
    let stop = Arc::new(AtomicBool::new(false));
    let outcome = Arc::new(OnceLock::new());
    let thread = std::thread::Builder::new()
        .name("preview-memory".to_owned())
        .spawn({
            let (stop, outcome) = (stop.clone(), outcome.clone());
            move || {
                let mut group = group;
                watch(&mut group, bound, every, &stop, &outcome)
            }
        })?;
    let running = Running {
        stop,
        thread: Some(thread),
    };
    Ok((running, outcome))
}

/// The measuring loop; returns when its leader's pid was reused, its kill left
/// the group with no live member, or the watchdog is stopped. Stopping with a
/// stop decided does not drop the kill: the loop keeps killing for up to
/// [`DRAIN_PASSES`] more passes, until the group lists empty, so the caller
/// never gets the leader back while the group it was told was killed still
/// runs. An empty group is watched on: it counts as nothing. A pass starts at
/// most every 100 ms on a fixed beat; one that overran starts the next at
/// once, and the beat restarts from there.
fn watch(
    group: &mut dyn Group,
    bound: u64,
    every: Duration,
    stop: &AtomicBool,
    outcome: &OnceLock<Stop>,
) -> Killing {
    let mut failed_listings = 0;
    // Once a stop is decided it holds: a kill that did not take is tried
    // again each pass, with no new measuring that could call it off, and the
    // group is killed again each pass until a listing shows it empty.
    let mut decided: Option<Stop> = None;
    let mut drain = DRAIN_PASSES;
    let mut next = Instant::now();
    loop {
        let stopping = stop.load(Ordering::SeqCst);
        // Past this point a decided stop whose group is still listed ends
        // only as `Survived`: never reported as an emptied group.
        let unfinished = if decided.is_some() {
            Killing::Survived
        } else {
            Killing::NotNeeded
        };
        if stopping {
            if decided.is_none() || drain == 0 {
                return unfinished;
            }
            drain -= 1;
        }
        if !group.same_leader() {
            return unfinished;
        }
        if decided.is_none() {
            decided = match measure(group) {
                Measured::ListingFailed => {
                    failed_listings += 1;
                    (failed_listings >= LISTING_FAILURES).then_some(Stop::Unmeasurable)
                }
                Measured::Unreadable => Some(Stop::Unmeasurable),
                Measured::Sum(seen) => {
                    failed_listings = 0;
                    (seen > bound).then_some(Stop::OverBound { seen })
                }
            };
            // The reason is recorded the moment the stop is decided, before
            // any kill: a thread that ends after this point, even by a
            // panic, is reported as a decided stop (lanes/lane-9847 states,
            // I1), and `Killing` says whether the kill finished.
            if let Some(why) = decided {
                let _ = outcome.set(why);
            }
        }
        if decided.is_some() {
            match group.kill() {
                // The kill's own listing already showed the group empty.
                Kill::SeenEmpty => return Killing::Emptied,
                // A delivered signal is not yet an empty group: the watchdog
                // stays, killing again each pass, until a listing that works
                // shows no live member. A failed listing confirms nothing.
                Kill::Signalled => {
                    if group.members().is_some_and(|left| left.is_empty()) {
                        return Killing::Emptied;
                    }
                }
                Kill::NotTaken => {}
            }
        }
        next = (next + every).max(Instant::now());
        // An early wake (a spurious unpark) waits on to the deadline. Only
        // `stop` cuts the wait short, and while draining a decided stop not
        // even that: the kill passes keep their beat.
        while stopping || !stop.load(Ordering::SeqCst) {
            let left = next.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::park_timeout(left);
        }
    }
}

/// One pass over the group.
enum Measured {
    ListingFailed,
    Unreadable,
    Sum(u64),
}

/// List the group and sum its members' footprints. A member whose read fails
/// is looked for again: gone, it is skipped (it ended between the listing
/// and the read); still there, the pass is unreadable; and a listing that
/// fails then counts as a failed listing, not as a live member.
fn measure(group: &mut dyn Group) -> Measured {
    let Some(members) = group.members() else {
        return Measured::ListingFailed;
    };
    let mut sum = 0u64;
    for pid in members {
        match group.footprint(pid) {
            Some(bytes) => sum = sum.saturating_add(bytes),
            None => match group.members() {
                None => return Measured::ListingFailed,
                Some(now) if now.contains(&pid) => return Measured::Unreadable,
                Some(_) => {}
            },
        }
    }
    Measured::Sum(sum)
}

/// A real process group, read through libproc: its id is its leader's pid.
#[cfg(target_os = "macos")]
pub(crate) struct ProcessGroup {
    pgid: u32,
    leader_start: u64,
}

#[cfg(target_os = "macos")]
impl ProcessGroup {
    /// The group `leader` leads, read from its handle: the launch keeps one
    /// for the teardown's own group kill while the watchdog holds the handle.
    /// `None` as for [`Self::led_by`].
    pub(crate) fn of(leader: &Leader) -> Option<Self> {
        leader.id().and_then(Self::led_by)
    }

    /// The group `leader` leads, remembered with the leader's start time;
    /// `None` when `leader` is not its own group's leader or its start time
    /// cannot be read. Only built from a leader's handle ([`Watchdog::over`],
    /// [`Self::of`]), so no group is ever named by a bare pid.
    fn led_by(leader: u32) -> Option<Self> {
        let pid = i32::try_from(leader)
            .ok()
            .and_then(rustix::process::Pid::from_raw)?;
        if rustix::process::getpgid(Some(pid)) != Ok(pid) {
            return None;
        }
        Some(Self {
            pgid: leader,
            leader_start: crate::transport::leader_start(leader)?,
        })
    }
}

#[cfg(target_os = "macos")]
impl Group for ProcessGroup {
    fn members(&mut self) -> Option<Vec<u32>> {
        crate::transport::group_members(self.pgid)
    }

    fn footprint(&mut self, pid: u32) -> Option<u64> {
        crate::transport::footprint(pid)
    }

    /// A leader that has ended reads as `None`, and is no reuse: the watchdog
    /// itself holds the leader's handle ([`Watchdog::over`]), so the leader
    /// is not reaped and its pid, and with it the group id, is still taken;
    /// the members left are still the preview's. A start time that differs
    /// cannot happen while the handle is held, and the group is then left
    /// alone.
    fn same_leader(&mut self) -> bool {
        crate::transport::leader_start(self.pgid).is_none_or(|start| start == self.leader_start)
    }

    /// Signalled when the signal was delivered (or the group is gone); seen
    /// empty when it was refused but nothing live is left: macOS answers a
    /// group of zombies with EPERM, so that answer is checked against the
    /// listing rather than believed.
    fn kill(&mut self) -> Kill {
        use rustix::io::Errno;
        use rustix::process::{Pid, Signal, kill_process_group};
        let Some(group) = i32::try_from(self.pgid).ok().and_then(Pid::from_raw) else {
            return Kill::NotTaken;
        };
        match kill_process_group(group, Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => Kill::Signalled,
            Err(_) if crate::transport::group_members(self.pgid).is_some_and(|m| m.is_empty()) => {
                Kill::SeenEmpty
            }
            Err(_) => Kill::NotTaken,
        }
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "watchdog_tests.rs"]
mod tests;
