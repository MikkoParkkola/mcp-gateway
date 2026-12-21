//! The memory watchdog, through a scripted process group: the sum of every
//! member's footprint is what is held to the bound; an emptied group is
//! watched on without a kill and a reused leader pid ends it without one; a
//! member that vanishes between the listing and the read is skipped, while a
//! live unreadable member, or three failed listings in a row, stop the
//! preview as unmeasurable; a kill that does not take is tried again before
//! the stop is reported; and finishing it ends it promptly. Every wait is for
//! an event from the script or the watchdog; elapsed time only bounds a wait
//! (`PATIENCE`), it never decides a row. The scripted rows run on every unix
//! system; the real-group rows on macOS.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{BOUND, EVERY, Group, Killing, Stop, Watchdog};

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
    /// How many kills that took the group outlives (still listed after).
    lingers: AtomicUsize,
    /// Set once a kill took that the group did not outlive: it is empty.
    emptied: AtomicBool,
    /// When set, the first kill that takes waits here until told to go on:
    /// the row's pause point between the first delivery and the next pass.
    hold_first_kill: Mutex<Option<Receiver<()>>>,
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
        if self.0.emptied.load(Ordering::SeqCst) {
            return Some(Vec::new());
        }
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
        let took = tried >= self.0.failed_kills.load(Ordering::SeqCst);
        if took {
            let outlived = self
                .0
                .lingers
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok();
            if !outlived {
                self.0.emptied.store(true, Ordering::SeqCst);
            }
            let hold = self.0.hold_first_kill.lock().expect("lock").take();
            if let Some(go_on) = hold {
                let _ = go_on.recv_timeout(PATIENCE);
            }
        }
        took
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
    Watchdog::scripted(Fake(script.clone()), 1000, EVERY).expect("the thread")
}

/// Wait for the script to run out.
fn wait_out(rx: &Receiver<()>) {
    rx.recv_timeout(PATIENCE)
        .expect("the watchdog reached the end of its script");
}

/// Wait for the watchdog to stop the preview.
fn stopped<L>(dog: &Watchdog<L>) -> Option<Stop> {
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
    assert_eq!(dog.finish().stop, None);
    assert_eq!(kills(&script), 0);

    let (script, rx) = script(vec![Some(vec![11])], &[(11, 5000)]);
    script.reused.store(true, Ordering::SeqCst);
    let dog = watch(&script);
    wait_out(&rx);
    assert_eq!(
        dog.finish().stop,
        None,
        "a reused leader pid is never killed"
    );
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
    assert_eq!(dog.finish().stop, None);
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
    // The first pass passes the bound and its kill does not take; the next
    // listing would read as healthy, but a decided stop is not called off.
    let (script, _rx) = script(
        vec![Some(vec![11]), Some(vec![12])],
        &[(11, 5000), (12, 10)],
    );
    script.failed_kills.store(1, Ordering::SeqCst);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::OverBound { seen: 5000 }));
    assert_eq!(kills(&script), 2, "the failed kill, then the one that took");
}

#[test]
fn finishing_after_a_delivered_kill_kills_again_before_handing_back() {
    // The first delivered kill is held at a pause point until finish has
    // asked the watchdog to stop, with the group still listed. The leader
    // comes back only after a second kill emptied the group.
    let (script, _rx) = script(vec![Some(vec![11])], &[(11, 5000)]);
    script.lingers.store(1, Ordering::SeqCst);
    let (go_on, held) = std::sync::mpsc::channel();
    *script.hold_first_kill.lock().expect("lock") = Some(held);
    let dog = watch(&script);
    let started = Instant::now();
    while kills(&script) < 1 {
        assert!(started.elapsed() < PATIENCE, "no first kill");
        std::thread::park_timeout(EVERY);
    }
    let asked = dog.stop.clone();
    let release = std::thread::spawn(move || {
        let started = Instant::now();
        while !asked.load(Ordering::SeqCst) && started.elapsed() < PATIENCE {
            std::thread::park_timeout(EVERY);
        }
        let _ = go_on.send(());
    });
    let finished = dog.finish();
    release.join().expect("the release thread");
    assert_eq!(finished.stop, Some(Stop::OverBound { seen: 5000 }));
    assert_eq!(finished.killing, Killing::Emptied);
    assert_eq!(kills(&script), 2, "finish kept the kill going");
}

#[test]
fn a_group_that_never_empties_is_reported_survived_and_does_not_hold_finishing() {
    let (script, _rx) = script(vec![Some(vec![11])], &[(11, 5000)]);
    script.lingers.store(usize::MAX, Ordering::SeqCst);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::OverBound { seen: 5000 }));
    // Finished on a helper thread, so a finish that never returns fails
    // the row instead of hanging it.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(dog.finish());
    });
    let Ok(finished) = rx.recv_timeout(PATIENCE) else {
        script.emptied.store(true, Ordering::SeqCst);
        panic!("finishing was held by a group that never empties");
    };
    assert_eq!(finished.stop, Some(Stop::OverBound { seen: 5000 }));
    assert_eq!(
        finished.killing,
        Killing::Survived,
        "never reported as stopped"
    );
}

#[test]
fn a_group_still_listed_after_a_delivered_kill_is_killed_again() {
    let (script, _rx) = script(vec![Some(vec![11])], &[(11, 5000)]);
    script.lingers.store(1, Ordering::SeqCst);
    let dog = watch(&script);
    assert_eq!(stopped(&dog), Some(Stop::OverBound { seen: 5000 }));
    let started = Instant::now();
    while kills(&script) < 2 {
        assert!(
            started.elapsed() < PATIENCE,
            "the survivor was never killed again"
        );
        std::thread::park_timeout(EVERY);
    }
    assert_eq!(dog.finish().stop, Some(Stop::OverBound { seen: 5000 }));
}

#[test]
fn a_failed_listing_while_checking_on_a_member_is_a_listing_failure() {
    // The read of 12 fails and the listing made to check on it fails too:
    // that is one failed listing, not a live unreadable member.
    let (script, rx) = script(vec![Some(vec![11, 12]), None, Some(vec![11])], &[(11, 10)]);
    let dog = watch(&script);
    wait_out(&rx);
    assert_eq!(dog.finish().stop, None);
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
        dog.finish().stop,
        None,
        "the count restarts after a good listing"
    );
    assert_eq!(kills(&script), 0);
}

#[test]
fn finishing_it_ends_it_within_a_pass() {
    let (script, rx) = script(vec![Some(vec![11])], &[(11, 10)]);
    let dog = Watchdog::scripted(Fake(script.clone()), 1000, Duration::from_secs(60))
        .expect("the thread");
    // The first pass has listed the group; the thread now waits out its
    // minute-long interval unless finishing wakes it.
    wait_out(&rx);
    let started = Instant::now();
    let super::Finished { stop, leader: () } = dog.finish();
    assert_eq!(stop, None);
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "finishing does not wait out the interval"
    );
    assert_eq!(kills(&script), 0);
}

/// A process in a group of its own that holds `mib` MiB, then sleeps; the
/// handle is tokio's, as the launch path's is.
#[cfg(target_os = "macos")]
fn holder(mib: u32, sleep_secs: u32) -> tokio::process::Child {
    tokio::process::Command::new("/usr/bin/perl")
        .arg("-e")
        .arg(format!(
            "my $x = 'a' x ({mib} * 1024 * 1024); sleep {sleep_secs}"
        ))
        .process_group(0)
        .spawn()
        .expect("start perl")
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_real_group_past_a_lowered_bound_is_killed_and_one_under_it_ends_unharmed() {
    use std::os::unix::process::ExitStatusExt as _;
    const MIB: u64 = 1024 * 1024;

    // The watchdog takes the leader's handle; finishing it is the only way
    // back to the handle, so the row cannot reap the leader while the
    // watchdog may still signal its group.
    let dog =
        Watchdog::over(holder(400, 60), 256 * MIB, EVERY).expect("the leader leads its group");
    let why = stopped(&dog);
    let finished = dog.finish();
    assert_eq!(
        finished.killing,
        Killing::Emptied,
        "the killed group was seen empty"
    );
    let mut grower = finished.leader;
    let status = grower.wait().await.expect("reap the grower");
    assert!(
        matches!(why, Some(Stop::OverBound { seen }) if seen > 256 * MIB),
        "{why:?}"
    );
    assert_eq!(status.signal(), Some(9), "the group was killed");

    let small = holder(16, 1);
    let pid = small.id().expect("not yet reaped");
    let dog = Watchdog::over(small, 256 * MIB, EVERY).expect("the leader leads its group");
    // Wait until the group holds no live member (an unreaped leader is a
    // zombie, which the listing leaves out), then finish and reap.
    let started = Instant::now();
    while crate::transport::group_members(pid).is_none_or(|m| !m.is_empty()) {
        assert!(started.elapsed() < PATIENCE, "the small holder did not end");
        std::thread::park_timeout(EVERY);
    }
    let finished = dog.finish();
    assert_eq!(finished.stop, None, "nothing was stopped");
    let mut small = finished.leader;
    let status = small.wait().await.expect("reap the small one");
    assert!(status.success(), "under the bound it runs to its end");
}

/// A process that does not lead its own group, or a handle already reaped,
/// is refused, and its handle comes back.
#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_leader_not_leading_its_group_or_already_reaped_is_refused_with_its_handle() {
    let child = tokio::process::Command::new("/bin/sleep")
        .arg("5")
        .spawn()
        .expect("start sleep");
    let (mut child, err) = match Watchdog::over(child, super::BOUND, EVERY) {
        Ok(_) => panic!("a process in the test's own group must be refused"),
        Err(refused) => refused,
    };
    assert!(err.to_string().contains("own process group"), "{err}");
    child.kill().await.expect("end and reap sleep");

    // Reaped: its pid may already belong to another process.
    match Watchdog::over(child, super::BOUND, EVERY) {
        Ok(_) => panic!("a reaped handle must be refused"),
        Err((child, _)) => assert_eq!(child.id(), None),
    }
}
