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
pub(crate) const MEMORY: &str = "polled every 100 ms: the preview is stopped once its processes \
     together pass 4 GiB; a fast allocation can overshoot that briefly, and a process that \
     leaves the preview's process group is not counted";

/// Failed listings in a row that end the preview.
const LISTING_FAILURES: u32 = 3;

/// Why the watchdog stopped the preview.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// The group's footprint passed the bound; the sum seen, in bytes.
    OverBound { seen: u64 },
    /// The group's memory could not be measured, so the bound could not be
    /// kept.
    Unmeasurable,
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
    /// Kill every process in the group; whether that took: the signal was
    /// delivered, or no live member was left to receive it.
    fn kill(&mut self) -> bool;
}

/// The watchdog of one preview.
pub(crate) struct Watchdog {
    stop: Arc<AtomicBool>,
    outcome: Arc<OnceLock<Stop>>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Start measuring `group` every `every` against `bound`, on a thread of
    /// its own (no runtime needed).
    ///
    /// The caller keeps the group's leader as its own child and does not reap
    /// it until [`Self::finish`] has returned. An unreaped leader keeps its
    /// pid, and so the group id, from being handed to another process, which
    /// is what makes the group kill safe: without it, a group whose members
    /// had all ended could have its id reused by an unrelated group between
    /// a pass and its kill.
    pub(crate) fn start(
        group: impl Group + 'static,
        bound: u64,
        every: Duration,
    ) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let outcome = Arc::new(OnceLock::new());
        let thread = std::thread::Builder::new()
            .name("preview-memory".to_owned())
            .spawn({
                let (stop, outcome) = (stop.clone(), outcome.clone());
                move || {
                    let mut group = group;
                    watch(&mut group, bound, every, &stop, &outcome);
                }
            })?;
        Ok(Self {
            stop,
            outcome,
            thread: Some(thread),
        })
    }

    /// Why the preview was stopped, if the watchdog stopped it.
    pub(crate) fn outcome(&self) -> Option<Stop> {
        self.outcome.get().copied()
    }

    /// End the watchdog (the teardown's first step) and wait for its thread,
    /// at most one measuring pass; then why it stopped the preview, if it
    /// did. Blocking.
    pub(crate) fn finish(mut self) -> Option<Stop> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            let _ = thread.join();
        }
        self.outcome()
    }
}

impl Drop for Watchdog {
    /// A dropped watchdog is told to stop and is not waited for.
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
    }
}

/// The measuring loop; returns when its leader's pid was reused, the watchdog
/// is stopped, or it has killed the group. An empty group is watched on: it
/// counts as nothing, and the caller ends the watchdog. Passes start on a
/// fixed 100 ms beat, so a slow pass does not stretch the interval.
fn watch(
    group: &mut dyn Group,
    bound: u64,
    every: Duration,
    stop: &AtomicBool,
    outcome: &OnceLock<Stop>,
) {
    let mut failed_listings = 0;
    // The outcome is set only once the kill took, so whoever reads it knows
    // the group was stopped; a kill that did not take is tried again on the
    // next pass.
    let end = |group: &mut dyn Group, why: Stop| {
        let took = group.kill();
        if took {
            let _ = outcome.set(why);
        }
        took
    };
    let mut next = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        if !group.same_leader() {
            return;
        }
        let why = match measure(group) {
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
        if let Some(why) = why
            && end(group, why)
        {
            return;
        }
        next = (next + every).max(Instant::now());
        std::thread::park_timeout(next.saturating_duration_since(Instant::now()));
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
    /// The group led by `leader`, remembered with the leader's start time;
    /// `None` when that cannot be read.
    pub(crate) fn of(leader: u32) -> Option<Self> {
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

    /// A leader that has ended reads as `None`, and is no reuse: under
    /// [`Watchdog::start`]'s contract the caller has not reaped it, so its
    /// pid, and with it the group id, is still taken and the members left
    /// are still the preview's. A start time that differs is a contract
    /// break, and the group is then left alone.
    fn same_leader(&mut self) -> bool {
        crate::transport::leader_start(self.pgid).is_none_or(|start| start == self.leader_start)
    }

    /// Took when the signal was delivered, or when nothing live is left:
    /// macOS answers a group of zombies with EPERM, so that answer is
    /// checked against the listing rather than believed.
    fn kill(&mut self) -> bool {
        use rustix::io::Errno;
        use rustix::process::{Pid, Signal, kill_process_group};
        let Some(group) = i32::try_from(self.pgid).ok().and_then(Pid::from_raw) else {
            return false;
        };
        match kill_process_group(group, Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => true,
            Err(_) => crate::transport::group_members(self.pgid).is_some_and(|m| m.is_empty()),
        }
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "watchdog_tests.rs"]
mod tests;
