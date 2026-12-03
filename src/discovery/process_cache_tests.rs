// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! PLAN SEAT PENDING: committed locally only; not pushed or queued until the
//! test plan's last reviews are seated.
//!
//! The process half of the discovery cache: one attempt per window, owned by
//! the cache and not by a reader, bounded by the scan timeout, never serving
//! an old result, and never more than one at a time. Times are literals on a
//! paused clock; P0 pins the constants they stand for.

use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::{Notify, watch};
use tokio::time::{Duration as TDuration, advance};

use super::*;
use crate::discovery::listing::ProcessSource;
use crate::test_stall_bound::{clock_runtime, within_thirty_real_seconds};

/// What the scripted process source answers once its gate is open.
#[derive(Clone)]
enum Outcome {
    Finds(Vec<&'static str>),
    Fail,
}

/// A process source the test drives: a gate it waits on, what it answers,
/// and counts of starts and of attempts running at once.
struct Proc {
    /// Open (true) or shut; every scan waits until it reads open.
    gate: watch::Sender<bool>,
    outcome: std::sync::Mutex<Outcome>,
    starts: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    started: Notify,
}

impl Proc {
    fn new(outcome: Outcome) -> Arc<Self> {
        Arc::new(Self {
            gate: watch::Sender::new(false),
            outcome: std::sync::Mutex::new(outcome),
            starts: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            started: Notify::new(),
        })
    }
    /// Open the gate until `shut`: every attempt till then answers.
    fn open(&self) {
        self.gate.send_replace(true);
    }
    /// Shut the gate: attempts from now on wait out their timeout.
    fn shut(&self) {
        self.gate.send_replace(false);
    }
    fn set(&self, outcome: Outcome) {
        *self.outcome.lock().expect("outcome") = outcome;
    }
    fn starts(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }
}

/// Counts an attempt as running until it is dropped, finished or not.
struct Running<'a>(&'a AtomicUsize);
impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ProcessSource for Proc {
    fn scan(&self) -> BoxFuture<'_, crate::Result<Vec<DiscoveredServer>>> {
        Box::pin(async move {
            self.starts.fetch_add(1, Ordering::SeqCst);
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(now, Ordering::SeqCst);
            let _running = Running(&self.in_flight);
            self.started.notify_one();
            // Wait for an open gate. The Ref holds a read guard that is not
            // Send; map drops it here, so none lives on in this Send future.
            self.gate
                .subscribe()
                .wait_for(|open| *open)
                .await
                .map(|_| ())
                .expect("the sender lives in Proc");
            match self.outcome.lock().expect("outcome").clone() {
                Outcome::Finds(names) => Ok(names
                    .into_iter()
                    .map(|name| find(name, &json!({"command": "npx"})))
                    .map(|mut server| {
                        server.source = DiscoverySource::RunningProcess;
                        server
                    })
                    .collect()),
                Outcome::Fail => Err(crate::Error::Internal(
                    "scripted process scan failure".into(),
                )),
            }
        })
    }
}

fn process_cache(proc: &Arc<Proc>) -> (DiscoveryCache, tempfile::TempDir) {
    let (fake, dir) = fake_in_dir(Vec::new());
    let cache = cache(&fake).with_processes(Arc::clone(proc) as Arc<dyn ProcessSource>);
    (cache, dir)
}

/// The names of the process assets one read returns, in order.
async fn names(cache: &DiscoveryCache) -> Vec<String> {
    cache
        .process_assets()
        .await
        .iter()
        .map(|asset| asset.name.clone())
        .collect()
}

/// P0: the literals below stand for these two constants.
#[test]
fn the_window_and_the_timeout_are_thirty_and_ten_seconds() {
    assert_eq!(CACHE_WINDOW, Duration::from_secs(30));
    assert_eq!(SCAN_TIMEOUT, Duration::from_secs(10));
}

/// P2(a): an answer serves its window; the first read after it starts again.
#[tokio::test(start_paused = true)]
async fn an_answer_serves_thirty_seconds_and_no_longer() {
    let proc = Proc::new(Outcome::Finds(vec!["p-alpha"]));
    proc.open();
    let (cache, _dir) = process_cache(&proc);
    assert_eq!(names(&cache).await, ["p-alpha"]);
    assert_eq!(proc.starts(), 1);
    advance(TDuration::from_millis(29_999)).await;
    assert_eq!(names(&cache).await, ["p-alpha"]);
    assert_eq!(proc.starts(), 1, "inside the window nothing starts");
    // limit-under-test (paused-clock): a manual step past the window or timeout edge
    advance(TDuration::from_millis(2)).await;
    assert_eq!(names(&cache).await, ["p-alpha"]);
    assert_eq!(proc.starts(), 2, "past the window one attempt starts");
}

/// P2(b): a timed-out attempt counts for its window too.
#[tokio::test(start_paused = true)]
async fn a_timed_out_attempt_holds_its_window() {
    let proc = Proc::new(Outcome::Finds(vec!["p-alpha"]));
    let (cache, _dir) = process_cache(&proc);
    let first = names(&cache);
    tokio::pin!(first);
    tokio::select! {
        _ = &mut first => panic!("a shut gate answered"),
        // limit-under-test (paused-clock): the start is owed with no time passing
        r = tokio::time::timeout(TDuration::from_millis(1), proc.started.notified()) => {
            r.expect("the attempt started at once");
        }
    }
    advance(TDuration::from_millis(10_001)).await;
    // limit-under-test (paused-clock): the timeout has fired, so the answer is in hand
    let answer = tokio::time::timeout(TDuration::from_millis(1), first)
        .await
        .expect("the timed-out answer came at once");
    assert!(answer.is_empty(), "a timed-out attempt gives no finds");
    advance(TDuration::from_millis(29_999 - 10_001)).await;
    assert!(names(&cache).await.is_empty());
    assert_eq!(
        proc.starts(),
        1,
        "inside the window a timeout is not retried"
    );
    // limit-under-test (paused-clock): a manual step past the window or timeout edge
    advance(TDuration::from_millis(2)).await;
    proc.open();
    assert_eq!(names(&cache).await, ["p-alpha"]);
    assert_eq!(proc.starts(), 2);
}

/// P2(c): two readers at once share one attempt and one answer.
#[tokio::test(start_paused = true)]
async fn two_readers_at_once_share_one_attempt() {
    let proc = Proc::new(Outcome::Finds(vec!["p-alpha"]));
    let (cache, _dir) = process_cache(&proc);
    let (a, b) = (names(&cache), names(&cache));
    let opener = async {
        // limit-under-test (paused-clock): the reader's start needs no clock step
        tokio::time::timeout(TDuration::from_millis(1), proc.started.notified())
            .await
            .expect("the attempt started for the opener");
        proc.open();
    };
    let (a, b, ()) = tokio::join!(a, b, opener);
    assert_eq!(a, ["p-alpha"]);
    assert_eq!(b, ["p-alpha"]);
    assert_eq!(proc.starts(), 1);
}

/// P2(d): readers dropped one after another leave the attempt running for the
/// reader still waiting, and start nothing new.
#[tokio::test(start_paused = true)]
async fn dropped_readers_leave_the_attempt_to_the_one_waiting() {
    let proc = Proc::new(Outcome::Finds(vec!["p-alpha"]));
    let (cache, _dir) = process_cache(&proc);
    let cache = Arc::new(cache);
    let reader = |cache: &Arc<DiscoveryCache>| {
        let cache = Arc::clone(cache);
        tokio::spawn(async move { names(&cache).await })
    };
    let a = reader(&cache);
    // limit-under-test (paused-clock): reader a starts the attempt before any advance
    tokio::time::timeout(TDuration::from_millis(1), proc.started.notified())
        .await
        .expect("reader a started the attempt");
    advance(TDuration::from_secs(1)).await;
    let cancel = |task: tokio::task::JoinHandle<Vec<String>>| async move {
        assert!(!task.is_finished(), "the reader was still waiting");
        task.abort();
        assert!(task.await.expect_err("aborted").is_cancelled());
    };
    cancel(a).await;
    let d = reader(&cache);
    for _ in 0..2 {
        let dropped = reader(&cache);
        advance(TDuration::from_secs(1)).await;
        cancel(dropped).await;
    }
    advance(TDuration::from_secs(2)).await;
    proc.open();
    assert_eq!(d.await.expect("reader d"), ["p-alpha"]);
    assert_eq!(proc.starts(), 1, "no dropped reader restarted the attempt");
}

/// P2(e): an old answer is never served once a later attempt fails.
/// Bounded twice (lead 11-29, after t10390c2 parked forever on the red base):
/// the timed-out leg's read must answer by `10_001` ms on the paused clock,
/// and the whole row ends within thirty real seconds.
#[test]
fn a_failed_later_attempt_drops_the_old_finds() {
    within_thirty_real_seconds(|| clock_runtime().block_on(failed_later_attempt()));
}

async fn failed_later_attempt() {
    tokio::time::pause();
    for later in [Outcome::Fail, Outcome::Finds(vec!["p-never"])] {
        let timed_out = matches!(later, Outcome::Finds(_));
        let proc = Proc::new(Outcome::Finds(vec!["p-alpha"]));
        proc.open();
        let (cache, _dir) = process_cache(&proc);
        assert_eq!(names(&cache).await, ["p-alpha"]);
        advance(TDuration::from_millis(30_001)).await;
        proc.set(later);
        if timed_out {
            proc.shut();
            let read = names(&cache);
            tokio::pin!(read);
            // Wait on the start count, not the Notify: the first attempt's
            // signal may still be stored, and would pass this wait early.
            tokio::select! {
                _ = &mut read => panic!("a shut gate answered"),
                () = async {
                    // Bounded: a spin keeps the runtime busy, so a timer
                    // could never end it; 100 yields is ample for one start.
                    for _ in 0..100 {
                        if proc.starts() >= 2 {
                            return;
                        }
                        tokio::task::yield_now().await;
                    }
                    panic!("the later attempt never started");
                } => {}
            }
            advance(TDuration::from_millis(10_001)).await;
            // limit-under-test (paused-clock): 10_001 ms has passed, so the read must be done
            let finds = tokio::time::timeout(TDuration::from_millis(1), read)
                .await
                .expect("a timed-out later attempt answers by 10_001 ms");
            assert!(finds.is_empty(), "a timeout serves no old finds");
        } else {
            assert!(
                names(&cache).await.is_empty(),
                "a failure serves no old finds"
            );
        }
        assert_eq!(proc.starts(), 2);
    }
}

/// P10: an attempt's deadline counts from its recorded start, not from its
/// task's first poll. The read is polled once, which records the start and
/// spawns the task without yielding; the paused clock then moves 9 s before
/// the task runs at all (advance moves the clock, then yields). The read must
/// answer once the clock passes start + 10 s; a timeout counted from the first
/// poll would still be waiting until start + 19 s.
#[test]
fn a_late_first_poll_does_not_stretch_the_deadline() {
    within_thirty_real_seconds(|| clock_runtime().block_on(late_first_poll()));
}

async fn late_first_poll() {
    tokio::time::pause();
    let proc = Proc::new(Outcome::Finds(vec!["p-alpha"]));
    let (cache, _dir) = process_cache(&proc);
    let read = names(&cache);
    tokio::pin!(read);
    assert!(
        futures::poll!(&mut read).is_pending(),
        "a shut gate answered"
    );
    assert_eq!(proc.starts(), 0, "the task has not run yet");
    advance(TDuration::from_millis(9_000)).await;
    assert_eq!(proc.starts(), 1, "the task ran only after the clock moved");
    assert!(
        futures::poll!(&mut read).is_pending(),
        "at 9 s the read still waits"
    );
    advance(TDuration::from_millis(1_001)).await;
    // limit-under-test (paused-clock): the answer is already due on the paused clock
    let answered = tokio::time::timeout(TDuration::from_millis(1), &mut read).await;
    assert!(
        answered
            .expect("answered by start + 10 s, not first poll + 10 s")
            .is_empty()
    );
}

/// P2(f): a scan that fails at once waits out its window before the next.
#[tokio::test(start_paused = true)]
async fn a_failing_scan_is_not_retried_inside_its_window() {
    let proc = Proc::new(Outcome::Fail);
    proc.open();
    let (cache, _dir) = process_cache(&proc);
    assert!(names(&cache).await.is_empty());
    advance(TDuration::from_millis(29_999)).await;
    assert!(names(&cache).await.is_empty());
    assert_eq!(
        proc.starts(),
        1,
        "a failure is not retried inside the window"
    );
    // limit-under-test (paused-clock): a manual step past the window or timeout edge
    advance(TDuration::from_millis(2)).await;
    assert!(names(&cache).await.is_empty());
    assert_eq!(proc.starts(), 2);
}

/// P5: the two halves keep apart. A process attempt held open does not hold
/// up a listing read, and a changed client file does not drop process finds.
#[tokio::test(start_paused = true)]
async fn the_process_half_and_the_listing_keep_apart() {
    let (fake, dir) = fake_in_dir(vec![find("c-alpha", &json!({"command": "npx"}))]);
    let proc = Proc::new(Outcome::Finds(vec!["p-alpha"]));
    let cache = Arc::new(cache(&fake).with_processes(Arc::clone(&proc) as Arc<dyn ProcessSource>));
    let held = {
        let cache = Arc::clone(&cache);
        tokio::spawn(async move { names(&cache).await })
    };
    // limit-under-test (paused-clock): with time paused the attempt begins before any time passes
    tokio::time::timeout(TDuration::from_millis(1), proc.started.notified())
        .await
        .expect("the held attempt started");
    // The first listing read on a fresh cache, so it is a scan and not a hit.
    let (listing, _stale) = cache.listing().await.expect("listing");
    let client: Vec<&str> = listing
        .finds
        .iter()
        .map(|find| find.radar.name.as_str())
        .collect();
    assert_eq!(
        client,
        ["c-alpha"],
        "the listing answered while the process attempt was held"
    );
    proc.open();
    assert_eq!(held.await.expect("held reader"), ["p-alpha"]);

    advance(TDuration::from_secs(5)).await;
    crate::gateway::test_helpers::write_owner_only(&dir.path().join("w.json"), "{}")
        .expect("touch");
    cache.listing().await.expect("listing");
    assert_eq!(
        fake.scans(),
        2,
        "the client file change rescanned the listing"
    );
    assert_eq!(names(&cache).await, ["p-alpha"]);
    assert_eq!(proc.starts(), 1, "and left the process finds in place");
}

/// P8: never two attempts at once, the window counting from an attempt's start.
#[tokio::test(start_paused = true)]
async fn at_most_one_attempt_runs_at_a_time() {
    let proc = Proc::new(Outcome::Finds(vec!["p-alpha"]));
    let (cache, _dir) = process_cache(&proc);
    let cache = Arc::new(cache);
    let reader = |cache: &Arc<DiscoveryCache>| {
        let cache = Arc::clone(cache);
        tokio::spawn(async move { names(&cache).await })
    };
    let t0 = reader(&cache);
    // limit-under-test (paused-clock): t0's read starts the attempt with the clock still
    tokio::time::timeout(TDuration::from_millis(1), proc.started.notified())
        .await
        .expect("t0 started the attempt");
    advance(TDuration::from_secs(5)).await;
    let t5 = reader(&cache);
    // Let t5, and any attempt it would spawn, run now at 5 s, so it meets
    // the attempt still in flight; a second attempt would count a start.
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    assert!(
        !t5.is_finished(),
        "at 5 s t5 waits on the attempt in flight"
    );
    assert_eq!(proc.starts(), 1, "t5 joined it and started none");
    advance(TDuration::from_millis(10_001 - 5_000)).await;
    assert!(t0.await.expect("t0").is_empty());
    assert!(t5.await.expect("t5").is_empty());
    advance(TDuration::from_millis(15_000 - 10_001)).await;
    assert!(
        names(&cache).await.is_empty(),
        "15 s: inside the window, nothing starts"
    );
    assert_eq!(proc.starts(), 1, "and the 15 s read started none");
    advance(TDuration::from_millis(30_001 - 15_000)).await;
    let t30 = reader(&cache);
    // limit-under-test (paused-clock): the window has ended, so t30 starts a new attempt now
    tokio::time::timeout(TDuration::from_millis(1), proc.started.notified())
        .await
        .expect("t30 started a new attempt");
    proc.open();
    assert_eq!(t30.await.expect("t30"), ["p-alpha"]);
    assert_eq!(proc.starts(), 2);
    assert_eq!(proc.max_in_flight.load(Ordering::SeqCst), 1);
}

/// The long sleep P3 and P7 run in place of a scan, on each platform: on
/// Windows the scan's own program.
fn long_sleep() -> tokio::process::Command {
    #[cfg(windows)]
    let mut command = crate::discovery::process_scanner::listing_command("powershell");
    #[cfg(windows)]
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Start-Sleep 60",
    ]);
    #[cfg(not(windows))]
    let mut command = crate::discovery::process_scanner::listing_command("sleep");
    #[cfg(not(windows))]
    command.arg("60");
    command
}

/// A process source whose attempt is a real child that outlives the timeout;
/// it records the child's pid.
struct Child {
    pid: std::sync::Mutex<Option<u32>>,
    started: Notify,
}

impl ProcessSource for Child {
    fn scan(&self) -> BoxFuture<'_, crate::Result<Vec<DiscoveredServer>>> {
        Box::pin(async move {
            let child = long_sleep().spawn().expect("spawn the long sleep");
            *self.pid.lock().expect("pid") = child.id();
            self.started.notify_one();
            let _ = child.wait_with_output().await;
            Ok(Vec::new())
        })
    }
}

/// P9: a failed and a timed-out attempt each leave the warning an operator
/// reads, naming the process scan. A current-thread runtime keeps the cache's
/// spawned attempt on the capturing thread.
#[test]
fn a_failed_or_timed_out_attempt_warns() {
    for outcome in [Outcome::Fail, Outcome::Finds(vec!["p-alpha"])] {
        let timed_out = matches!(outcome, Outcome::Finds(_));
        let ((), warnings) = within_thirty_real_seconds(move || {
            crate::test_log_capture::capture_warnings(|| {
                clock_runtime().block_on(async {
                    tokio::time::pause();
                    let proc = Proc::new(outcome);
                    if !timed_out {
                        proc.open();
                    }
                    let (cache, _dir) = process_cache(&proc);
                    assert!(names(&cache).await.is_empty());
                });
            })
        });
        assert!(
            warnings.contains("Process scan failed"),
            "timed out: {timed_out}; the warning names the process scan: {warnings}"
        );
    }
}

/// P4: a cache built with `new`, as every test fixture builds one, has no
/// process source; one attached with `with_processes` has, and is used.
#[tokio::test]
async fn a_new_cache_runs_no_process_scan_until_one_is_attached() {
    let (fake, _dir) = fake_in_dir(Vec::new());
    let bare = DiscoveryCache::new(Arc::clone(&fake) as Arc<dyn ScanSource>);
    assert!(!bare.has_process_source(), "a new cache spawns nothing");
    assert!(names(&bare).await.is_empty());
    let proc = Proc::new(Outcome::Finds(vec!["p-alpha"]));
    proc.open();
    let attached = DiscoveryCache::new(Arc::clone(&fake) as Arc<dyn ScanSource>)
        .with_processes(Arc::clone(&proc) as Arc<dyn ProcessSource>);
    assert!(
        attached.has_process_source(),
        "the accessor is not a constant"
    );
    assert_eq!(names(&attached).await, ["p-alpha"]);
    assert_eq!(proc.starts(), 1);
}

/// P3: a child built by the scans' shared helper is killed when its wait is
/// dropped, as a timed-out attempt drops it. Real time: the poll must not be
/// skipped by a paused clock.
#[tokio::test]
async fn a_dropped_wait_kills_the_child_the_helper_built() {
    let child = long_sleep().spawn().expect("spawn the long sleep");
    let pid = child.id().expect("a running child has a pid");
    // Poll the wait once, as an attempt polls its scan, and see it still
    // pending: the 60 s sleep has not ended. Then drop it, as a timeout does.
    let mut wait = Box::pin(child.wait_with_output());
    assert!(
        futures::poll!(wait.as_mut()).is_pending(),
        "the long sleep ended before its wait was dropped"
    );
    drop(wait);
    assert!(
        crate::test_process_alive::gone_within_five_seconds(pid).await,
        "the helper's child was killed when its wait was dropped"
    );
}

/// P7: an attempt left with no reader still ends at the timeout and kills its child.
#[tokio::test(start_paused = true)]
async fn an_attempt_with_no_reader_left_ends_at_the_timeout_and_kills_its_child() {
    let source = Arc::new(Child {
        pid: std::sync::Mutex::new(None),
        started: Notify::new(),
    });
    let (fake, _dir) = fake_in_dir(Vec::new());
    let cache =
        Arc::new(cache(&fake).with_processes(Arc::clone(&source) as Arc<dyn ProcessSource>));
    let reader = {
        let cache = Arc::clone(&cache);
        tokio::spawn(async move { names(&cache).await })
    };
    // limit-under-test (paused-clock): the spawn is immediate on the paused clock
    tokio::time::timeout(TDuration::from_millis(1), source.started.notified())
        .await
        .expect("the child started");
    reader.abort();
    let _ = reader.await;
    let pid = source.pid.lock().expect("pid").expect("the child started");
    advance(TDuration::from_millis(9_999)).await;
    assert!(
        crate::test_process_alive::alive(pid),
        "before the timeout the child runs"
    );
    assert!(
        cache.process_attempt_running(),
        "before the timeout the attempt runs"
    );
    // limit-under-test (paused-clock): a manual step past the window or timeout edge
    advance(TDuration::from_millis(2)).await;
    for _ in 0..100 {
        if !cache.process_attempt_running() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        !cache.process_attempt_running(),
        "the attempt ended at the timeout, before real time resumed"
    );
    tokio::time::resume();
    assert!(
        crate::test_process_alive::gone_within_five_seconds(pid).await,
        "past the timeout the attempt killed its child with no reader left"
    );
}
