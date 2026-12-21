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
use std::time::Duration;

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
    /// Kill every process in the group.
    fn kill(&mut self);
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
                    // MUTANT m-no-watchdog: the thread starts but never watches.
                    if std::hint::black_box(false) {
                        watch(&mut group, bound, every, &stop, &outcome);
                    }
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

/// The measuring loop; returns when the group is empty, its leader's pid was
/// reused, the watchdog is stopped, or it has killed the group.
fn watch(
    group: &mut dyn Group,
    bound: u64,
    every: Duration,
    stop: &AtomicBool,
    outcome: &OnceLock<Stop>,
) {
    let mut failed_listings = 0;
    let end = |group: &mut dyn Group, why: Stop| {
        let _ = outcome.set(why);
        group.kill();
    };
    while !stop.load(Ordering::SeqCst) {
        if !group.same_leader() {
            return;
        }
        match measure(group) {
            Measured::Empty => return,
            Measured::ListingFailed => {
                failed_listings += 1;
                if failed_listings >= LISTING_FAILURES {
                    end(group, Stop::Unmeasurable);
                    return;
                }
            }
            Measured::Unreadable => {
                end(group, Stop::Unmeasurable);
                return;
            }
            Measured::Sum(seen) => {
                failed_listings = 0;
                if seen > bound {
                    end(group, Stop::OverBound { seen });
                    return;
                }
            }
        }
        std::thread::park_timeout(every);
    }
}

/// One pass over the group.
enum Measured {
    Empty,
    ListingFailed,
    Unreadable,
    Sum(u64),
}

/// List the group and sum its members' footprints. A member whose read fails
/// is looked for again: gone, it is skipped (it ended between the listing
/// and the read); still there, or not knowable, the pass is unreadable.
fn measure(group: &mut dyn Group) -> Measured {
    let Some(members) = group.members() else {
        return Measured::ListingFailed;
    };
    if members.is_empty() {
        return Measured::Empty;
    }
    let mut sum = 0u64;
    for pid in members {
        match group.footprint(pid) {
            Some(bytes) => sum = sum.saturating_add(bytes),
            None => {
                let still_there = group.members().is_none_or(|now| now.contains(&pid));
                if still_there {
                    return Measured::Unreadable;
                }
            }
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

    /// A leader that has ended reads as `None`, and is no reuse: a pid is not
    /// handed out again while a process group with that id still has
    /// members, so the members left are still the preview's.
    fn same_leader(&mut self) -> bool {
        crate::transport::leader_start(self.pgid).is_none_or(|start| start == self.leader_start)
    }

    fn kill(&mut self) {
        use rustix::process::{Pid, Signal, kill_process_group};
        if let Some(group) = i32::try_from(self.pgid).ok().and_then(Pid::from_raw) {
            let _ = kill_process_group(group, Signal::KILL);
        }
    }
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "watchdog_tests.rs"]
mod tests;
