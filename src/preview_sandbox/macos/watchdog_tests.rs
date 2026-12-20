//! The memory watchdog, through a scripted process group: the sum of every
//! member's footprint is what is held to the bound; an emptied group or a
//! reused leader pid ends it without a kill; a member that vanishes between
//! the listing and the read is skipped, while a live unreadable member, or
//! three failed listings in a row, stop the preview as unmeasurable; and
//! finishing it ends it promptly. Runs on every unix system.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{BOUND, EVERY, Group, Stop, Watchdog};

/// What the fake group answers, shared with the row.
#[derive(Default)]
struct Script {
    /// Each listing in turn; the last one repeats once the rest are used.
    listings: Mutex<VecDeque<Option<Vec<u32>>>>,
    /// Each member's footprint; a member missing here is unreadable.
    footprints: Mutex<HashMap<u32, u64>>,
    reused: AtomicBool,
    kills: AtomicUsize,
}

struct Fake(Arc<Script>);

impl Group for Fake {
    fn members(&mut self) -> Option<Vec<u32>> {
        let mut listings = self.0.listings.lock().expect("lock");
        if listings.len() > 1 {
            listings.pop_front().flatten()
        } else {
            listings.front().cloned().flatten()
        }
    }

    fn footprint(&mut self, pid: u32) -> Option<u64> {
        self.0.footprints.lock().expect("lock").get(&pid).copied()
    }

    fn same_leader(&mut self) -> bool {
        !self.0.reused.load(Ordering::SeqCst)
    }

    fn kill(&mut self) {
        self.0.kills.fetch_add(1, Ordering::SeqCst);
    }
}

/// A script with these listings and footprints.
fn script(listings: Vec<Option<Vec<u32>>>, footprints: &[(u32, u64)]) -> Arc<Script> {
    let script = Script::default();
    *script.listings.lock().expect("lock") = listings.into();
    *script.footprints.lock().expect("lock") = footprints.iter().copied().collect();
    Arc::new(script)
}

/// Start a watchdog over `script` with a bound of 1000 bytes and a 1 ms poll.
fn watch(script: &Arc<Script>) -> Watchdog {
    Watchdog::start(Fake(script.clone()), 1000, Duration::from_millis(1)).expect("the thread")
}

/// Wait up to 5 s for the watchdog to stop the preview.
fn stopped(dog: &Watchdog) -> Option<Stop> {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) {
        if let Some(why) = dog.outcome() {
            return Some(why);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    None
}

#[test]
fn the_bound_is_four_gib_polled_every_100_ms() {
    assert_eq!(BOUND, 4 * 1024 * 1024 * 1024);
    assert_eq!(EVERY, Duration::from_millis(100));
    for said in ["100 ms", "4 GiB", "overshoot", "not counted"] {
        assert!(super::MEMORY.contains(said), "the report must say {said:?}");
    }
}

#[test]
fn members_each_under_the_bound_are_stopped_when_their_sum_passes_it() {
    let script = script(vec![Some(vec![11, 12])], &[(11, 600), (12, 600)]);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::OverBound { seen: 1200 }));
    assert_eq!(script.kills.load(Ordering::SeqCst), 1, "one group kill");
}

#[test]
fn an_emptied_group_or_a_reused_leader_ends_it_without_a_kill() {
    let script = script(
        vec![Some(vec![11]), Some(vec![11]), Some(Vec::new())],
        &[(11, 10)],
    );
    let dog = watch(&script);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(dog.finish(), None);
    assert_eq!(script.kills.load(Ordering::SeqCst), 0);

    let script = script(vec![Some(vec![11])], &[(11, 5000)]);
    script.reused.store(true, Ordering::SeqCst);
    let dog = watch(&script);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(dog.finish(), None, "a reused leader pid is never killed");
    assert_eq!(script.kills.load(Ordering::SeqCst), 0);
}

#[test]
fn a_member_that_vanished_before_its_read_is_skipped() {
    // The read of 12 fails, and the listing made to check on it no longer
    // holds it: it ended in between, which does not stop the preview.
    let script = script(
        vec![Some(vec![11, 12]), Some(vec![11]), Some(Vec::new())],
        &[(11, 10)],
    );
    let dog = watch(&script);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(dog.finish(), None);
    assert_eq!(script.kills.load(Ordering::SeqCst), 0);
}

#[test]
fn a_live_member_that_cannot_be_measured_stops_the_preview() {
    let script = script(vec![Some(vec![11, 12])], &[(11, 10)]);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::Unmeasurable));
    assert_eq!(script.kills.load(Ordering::SeqCst), 1);
}

#[test]
fn three_failed_listings_in_a_row_stop_it_and_two_do_not() {
    let script = script(vec![None, None, None], &[]);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::Unmeasurable));

    let script = script(
        vec![None, None, Some(vec![11]), None, None, Some(Vec::new())],
        &[(11, 10)],
    );
    let dog = watch(&script);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        dog.finish(),
        None,
        "the count restarts after a good listing"
    );
    assert_eq!(script.kills.load(Ordering::SeqCst), 0);
}

#[test]
fn finishing_it_ends_it_within_a_pass() {
    let script = script(vec![Some(vec![11])], &[(11, 10)]);
    let dog =
        Watchdog::start(Fake(script.clone()), 1000, Duration::from_secs(30)).expect("the thread");
    std::thread::sleep(Duration::from_millis(50));
    let started = Instant::now();
    assert_eq!(dog.finish(), None);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "finishing does not wait out the interval"
    );
    assert_eq!(script.kills.load(Ordering::SeqCst), 0);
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

    let mut small = holder(16, 1);
    let group = super::ProcessGroup::of(small.id()).expect("the group's leader reads");
    let dog = Watchdog::start(group, 256 * MIB, EVERY).expect("the thread");
    let status = small.wait().expect("reap the small one");
    assert!(status.success(), "under the bound it runs to its end");
    assert_eq!(dog.finish(), None, "and nothing was stopped");
}
