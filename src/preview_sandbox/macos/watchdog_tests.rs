//! The memory watchdog, through a scripted process group: the sum of every
//! member's footprint is what is held to the bound; an emptied group is
//! watched on without a kill and a reused leader pid ends it without one; a
//! member that vanishes between the listing and the read is skipped, while a
//! live unreadable member, or three failed listings in a row, stop the
//! preview as unmeasurable; a kill that does not take is tried again before
//! the stop is reported; and finishing it ends it promptly. Every wait is on
//! an event from the script, never on elapsed time. Runs on every unix
//! system.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{BOUND, EVERY, Group, Stop, Watchdog};

/// The longest a row waits for an event that a working watchdog gives within
/// a few passes.
const PATIENCE: Duration = Duration::from_secs(30);

/// What the fake group answers, shared with the row.
#[derive(Default)]
struct Script {
    /// Each listing in turn; the last one repeats once the rest are used.
    listings: Mutex<VecDeque<Option<Vec<u32>>>>,
    /// Each member's footprint; a member missing here is unreadable.
    footprints: Mutex<HashMap<u32, u64>>,
    reused: AtomicBool,
    kills: AtomicUsize,
    /// How many kills, from the first, do not take.
    failed_kills: AtomicUsize,
    /// How many times the last listing was served.
    last_served: AtomicUsize,
    /// Told once, when the last listing is first served or a reused leader
    /// is first reported: the script has nothing more to say.
    ran_out: Mutex<Option<Sender<()>>>,
}

impl Script {
    fn tell_ran_out(&self) {
        if let Some(tx) = self.ran_out.lock().expect("lock").take() {
            let _ = tx.send(());
        }
    }
}

struct Fake(Arc<Script>);

impl Group for Fake {
    fn members(&mut self) -> Option<Vec<u32>> {
        let mut listings = self.0.listings.lock().expect("lock");
        if listings.len() > 1 {
            return listings.pop_front().flatten();
        }
        let last = listings.front().cloned().flatten();
        drop(listings);
        self.0.last_served.fetch_add(1, Ordering::SeqCst);
        self.0.tell_ran_out();
        last
    }

    fn footprint(&mut self, pid: u32) -> Option<u64> {
        self.0.footprints.lock().expect("lock").get(&pid).copied()
    }

    fn same_leader(&mut self) -> bool {
        let reused = self.0.reused.load(Ordering::SeqCst);
        if reused {
            self.0.tell_ran_out();
        }
        !reused
    }

    fn kill(&mut self) -> bool {
        let tried = self.0.kills.fetch_add(1, Ordering::SeqCst);
        tried >= self.0.failed_kills.load(Ordering::SeqCst)
    }
}

/// A script with these listings and footprints, and the receiver told when
/// it runs out.
fn script(
    listings: Vec<Option<Vec<u32>>>,
    footprints: &[(u32, u64)],
) -> (Arc<Script>, Receiver<()>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let script = Script::default();
    *script.listings.lock().expect("lock") = listings.into();
    *script.footprints.lock().expect("lock") = footprints.iter().copied().collect();
    *script.ran_out.lock().expect("lock") = Some(tx);
    (Arc::new(script), rx)
}

/// Start a watchdog over `script` with a bound of 1000 bytes, at the
/// design's interval.
fn watch(script: &Arc<Script>) -> Watchdog {
    Watchdog::start(Fake(script.clone()), 1000, EVERY).expect("the thread")
}

/// Wait for the script to run out.
fn wait_out(rx: &Receiver<()>) {
    rx.recv_timeout(PATIENCE)
        .expect("the watchdog reached the end of its script");
}

/// Wait for the watchdog to stop the preview.
fn stopped(dog: &Watchdog) -> Option<Stop> {
    let started = Instant::now();
    while started.elapsed() < PATIENCE {
        if let Some(why) = dog.outcome() {
            return Some(why);
        }
        std::thread::park_timeout(EVERY);
    }
    None
}

fn kills(script: &Script) -> usize {
    script.kills.load(Ordering::SeqCst)
}

#[test]
fn the_bound_is_four_gib_polled_every_100_ms() {
    assert_eq!(BOUND, 4 * 1024 * 1024 * 1024);
    assert_eq!(EVERY.as_millis(), 100, "the design's poll interval");
    for said in ["100 ms", "4 GiB", "overshoot", "not counted"] {
        assert!(super::MEMORY.contains(said), "the report must say {said:?}");
    }
}

#[test]
fn members_each_under_the_bound_are_stopped_when_their_sum_passes_it() {
    let (script, _rx) = script(vec![Some(vec![11, 12])], &[(11, 600), (12, 600)]);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::OverBound { seen: 1200 }));
    assert_eq!(kills(&script), 1, "one group kill");
}

#[test]
fn an_emptied_group_is_watched_on_and_a_reused_leader_ends_it_without_a_kill() {
    // Emptied: the watchdog keeps watching (an empty listing is never taken
    // as the end), kills nothing, and stops only when finished.
    let (script, rx) = script(
        vec![Some(vec![11]), Some(vec![11]), Some(Vec::new())],
        &[(11, 10)],
    );
    let dog = watch(&script);
    wait_out(&rx);
    let started = Instant::now();
    while script.last_served.load(Ordering::SeqCst) < 2 {
        assert!(
            started.elapsed() < PATIENCE,
            "no pass after the group emptied"
        );
        std::thread::park_timeout(EVERY);
    }
    assert_eq!(dog.finish(), None);
    assert_eq!(kills(&script), 0);

    let (script, rx) = script(vec![Some(vec![11])], &[(11, 5000)]);
    script.reused.store(true, Ordering::SeqCst);
    let dog = watch(&script);
    wait_out(&rx);
    assert_eq!(dog.finish(), None, "a reused leader pid is never killed");
    assert_eq!(kills(&script), 0);
}

#[test]
fn a_member_that_vanished_before_its_read_is_skipped() {
    // The read of 12 fails, and the listing made to check on it no longer
    // holds it: it ended in between, which does not stop the preview.
    let (script, rx) = script(
        vec![Some(vec![11, 12]), Some(vec![11]), Some(Vec::new())],
        &[(11, 10)],
    );
    let dog = watch(&script);
    wait_out(&rx);
    assert_eq!(dog.finish(), None);
    assert_eq!(kills(&script), 0);
}

#[test]
fn a_live_member_that_cannot_be_measured_stops_the_preview() {
    let (script, _rx) = script(vec![Some(vec![11, 12])], &[(11, 10)]);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::Unmeasurable));
    assert_eq!(kills(&script), 1);
}

#[test]
fn a_kill_that_does_not_take_is_tried_again_before_the_stop_is_reported() {
    let (script, _rx) = script(vec![Some(vec![11])], &[(11, 5000)]);
    script.failed_kills.store(1, Ordering::SeqCst);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::OverBound { seen: 5000 }));
    assert_eq!(kills(&script), 2, "the failed kill, then the one that took");
}

#[test]
fn a_failed_listing_while_checking_on_a_member_is_a_listing_failure() {
    // The read of 12 fails and the listing made to check on it fails too:
    // that is one failed listing, not a live unreadable member.
    let (script, rx) = script(vec![Some(vec![11, 12]), None, Some(vec![11])], &[(11, 10)]);
    let dog = watch(&script);
    wait_out(&rx);
    assert_eq!(dog.finish(), None);
    assert_eq!(kills(&script), 0);
}

#[test]
fn three_failed_listings_in_a_row_stop_it_and_two_do_not() {
    let (script, _rx) = script(vec![None, None, None], &[]);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::Unmeasurable));

    let (script, rx) = script(
        vec![None, None, Some(vec![11]), None, None, Some(Vec::new())],
        &[(11, 10)],
    );
    let dog = watch(&script);
    wait_out(&rx);
    assert_eq!(
        dog.finish(),
        None,
        "the count restarts after a good listing"
    );
    assert_eq!(kills(&script), 0);
}

#[test]
fn finishing_it_ends_it_within_a_pass() {
    let (script, rx) = script(vec![Some(vec![11])], &[(11, 10)]);
    let dog =
        Watchdog::start(Fake(script.clone()), 1000, Duration::from_secs(60)).expect("the thread");
    // The first pass has listed the group; the thread now waits out its
    // minute-long interval unless finishing wakes it.
    wait_out(&rx);
    let started = Instant::now();
    assert_eq!(dog.finish(), None);
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "finishing does not wait out the interval"
    );
    assert_eq!(kills(&script), 0);
}

/// A process in a group of its own that holds `mib` MiB, then sleeps.
#[cfg(target_os = "macos")]
fn holder(mib: u32, sleep_secs: u32) -> std::process::Child {
    use std::os::unix::process::CommandExt as _;
    std::process::Command::new("/usr/bin/perl")
        .arg("-e")
        .arg(format!(
            "my $x = 'a' x ({mib} * 1024 * 1024); sleep {sleep_secs}"
        ))
        .process_group(0)
        .spawn()
        .expect("start perl")
}

#[cfg(target_os = "macos")]
#[test]
fn a_real_group_past_a_lowered_bound_is_killed_and_one_under_it_ends_unharmed() {
    use std::os::unix::process::ExitStatusExt as _;
    const MIB: u64 = 1024 * 1024;

    let mut grower = holder(400, 60);
    let group = super::ProcessGroup::of(grower.id()).expect("the group's leader reads");
    let dog = Watchdog::start(group, 256 * MIB, EVERY).expect("the thread");
    let why = stopped(&dog);
    let status = grower.wait().expect("reap the grower");
    assert!(
        matches!(why, Some(Stop::OverBound { seen }) if seen > 256 * MIB),
        "{why:?}"
    );
    assert_eq!(status.signal(), Some(9), "the group was killed");

    // The watchdog's contract: the leader is not reaped until it is finished.
    // So wait for the group to hold no live member (a zombie is not listed),
    // finish the watchdog, and only then reap.
    let mut small = holder(16, 1);
    let group = super::ProcessGroup::of(small.id()).expect("the group's leader reads");
    let dog = Watchdog::start(group, 256 * MIB, EVERY).expect("the thread");
    let started = Instant::now();
    while crate::transport::group_members(small.id()).is_none_or(|m| !m.is_empty()) {
        assert!(started.elapsed() < PATIENCE, "the small holder did not end");
        std::thread::park_timeout(EVERY);
    }
    assert_eq!(dog.finish(), None, "nothing was stopped");
    let status = small.wait().expect("reap the small one");
    assert!(status.success(), "under the bound it runs to its end");
}
