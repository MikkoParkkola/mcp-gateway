// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Backoff of stale-check retries over an incomplete result: the schedule, what
//! clears it, and the real watcher over a root that stops at a bound. A child
//! of `watcher_tests`, so it shares that module's helpers and imports.

use tracing::Level;

use super::super::backoff::Backoff;
use super::*;

/// Stale-check results the rows tell apart: the walk gave up, or a
/// fingerprint.
fn bounded() -> u64 {
    Backoff::sig_of(None)
}

fn known(tag: &str) -> u64 {
    Backoff::sig_of(Some(&vec![(0, tag.to_string(), 1, 1)]))
}

/// The world of one root that is incomplete on every reload with the same
/// result: reloads are tried whenever the backoff is due. Returns the ticks
/// (after the first reload, made at tick 0) at which a retry ran, and how many
/// of the reloads asked for a warning.
fn drive(backoff: &mut Backoff, sig: u64, last_tick: u64) -> (Vec<u64>, usize) {
    let mut retries = Vec::new();
    let mut warnings = usize::from(backoff.incomplete(0, sig));
    for tick in 1..=last_tick {
        if backoff.due(tick) {
            retries.push(tick);
            warnings += usize::from(backoff.incomplete(tick, sig));
        }
    }
    (retries, warnings)
}

/// MIK-11362.BOUND.1: an unchanged incomplete result is retried at exactly the
/// schedule's ticks, through two full 32-tick gaps, and every tick between
/// causes no reload; one warning in all.
#[test]
fn an_unchanged_result_retries_on_the_schedule_and_warns_once() {
    let mut backoff = Backoff::default();

    let (retries, warnings) = drive(&mut backoff, bounded(), 130);

    assert_eq!(retries, [1, 3, 7, 15, 31, 63, 95, 127]);
    assert_eq!(warnings, 1);
}

/// The retry stays due once its tick has passed, until a reload is made.
#[test]
fn a_due_retry_stays_due_until_it_runs() {
    let mut backoff = Backoff::default();
    backoff.incomplete(0, known("a"));

    assert!(backoff.due(1));
    assert!(backoff.due(2));
    assert!(backoff.due(50));
}

/// A transient failure retries on the very next stale tick, as it always did.
#[test]
fn the_first_retry_is_due_on_the_next_tick() {
    let mut backoff = Backoff::default();
    backoff.incomplete(10, known("a"));

    assert!(!backoff.due(10));
    assert!(backoff.due(11));
}

/// A held result stays held whatever the tick: `holds` does not look at the
/// clock, so the stale check skips it until a retry reloads, a file event, a
/// changed result or a complete reload. Only `due` follows the schedule: not
/// due before the retry tick, due from it.
#[test]
fn a_held_result_stays_held_and_only_due_follows_the_schedule() {
    let mut backoff = Backoff::default();
    backoff.incomplete(0, known("a"));
    backoff.incomplete(1, known("a"));

    assert!(backoff.holds(known("a")));
    assert!(!backoff.due(2));
    assert!(backoff.due(3));
    assert!(
        backoff.holds(known("a")),
        "still held once its retry is due"
    );
}

/// A complete reload with the same result and no file event clears the entry:
/// the next incomplete state starts again at one tick and warns again.
#[test]
fn a_complete_reload_clears_the_entry() {
    let mut backoff = Backoff::default();
    let _ = drive(&mut backoff, bounded(), 8);

    assert!(backoff.complete(), "a state was held");
    assert!(!backoff.holds(bounded()));
    assert!(backoff.due(9));
    assert!(
        backoff.incomplete(9, bounded()),
        "the next incomplete state warns again"
    );
    assert!(!backoff.due(9));
    assert!(backoff.due(10), "streak 1 again: due on the next tick");
}

/// A file event clears the entry.
#[test]
fn a_file_event_clears_the_entry() {
    let mut backoff = Backoff::default();
    let _ = drive(&mut backoff, bounded(), 8);

    backoff.clear();

    assert!(!backoff.holds(bounded()));
    assert!(backoff.due(9));
}

/// The walk's result changes during backoff, in either direction, with no file
/// event and the reload still incomplete: the old schedule is not held for the
/// new result, the next retry is due at once, the cadence restarts at one tick
/// and the new state warns once.
#[test]
fn a_changed_result_restarts_the_cadence_in_both_directions() {
    for (from, to) in [(bounded(), known("a")), (known("a"), bounded())] {
        let mut backoff = Backoff::default();
        let _ = drive(&mut backoff, from, 8);
        assert!(!backoff.holds(to), "the new result is not the held one");

        backoff.clear();
        assert!(backoff.due(9), "a changed result retries at the next tick");
        assert!(backoff.incomplete(9, to), "one warning for the new state");
        assert!(backoff.holds(to));
        assert!(!backoff.due(9));
        assert!(backoff.due(10), "the cadence restarts at one tick");
        assert!(!backoff.incomplete(10, to), "no second warning for it");
        assert!(!backoff.due(11));
        assert!(backoff.due(12), "then two ticks");
    }
}

/// How long the bounded-root row watches the retries after the first one ran:
/// 36 stale ticks of 100 ms.
const OBSERVE_WINDOW: Duration = Duration::from_millis(3600);

/// A root whose walk stops at the reader's depth bound, so every reload of it
/// is incomplete. Nested 18 deep: the bound is 16.
fn deep_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("a tempdir for caps");
    let mut deepest = dir.path().to_path_buf();
    for level in 0..18 {
        deepest.push(format!("d{level}"));
    }
    std::fs::create_dir_all(&deepest).expect("nested directories");
    std::fs::write(deepest.join("x.yaml"), cap_yaml("deep", "d")).expect("write deep");
    std::fs::write(dir.path().join("a.yaml"), cap_yaml("a", "v1")).expect("write a");
    dir
}

/// MIK-11362.BOUND.1 (the ticket's row): a root that is bounded on every scan
/// does not reload on every stale tick. One event starts the first reload; the
/// row waits (up to the hang bound) until a retry has run, then watches 36
/// ticks of 100 ms: the scheduled reloads are at ticks 0, 1, 3, 7, 15 and 31,
/// so six at most, and one more is the margin, and the incomplete warning is
/// logged once. Only the upper bound is asserted inside the window, so a slow
/// runner cannot fail it.
/// Mutant: no backoff: a reload and a warning on every tick.
#[tokio::test(flavor = "current_thread")]
async fn a_bounded_root_is_not_reloaded_on_every_stale_tick() {
    let (_guard, mut counts) = crate::test_log_capture::live_counts_at(&[
        (Level::INFO, "Hot-reloading capabilities"),
        (Level::WARN, "reload incomplete"),
    ]);
    let dir = deep_root();
    let backend = backend_over(dir.path()).await;
    let (event_tx, event_rx) = mpsc::channel(100);
    let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let tuning = ReloadTuning {
        // limit-under-test (absorbed-by: OBSERVE_WINDOW): the 3.6 s window holds 36 stale ticks, and only its upper bound is asserted
        stale_check: Some(Duration::from_millis(100)),
        debounce: Duration::from_millis(20),
        ..ReloadTuning::default()
    };
    CapabilityWatcher::spawn_reload_task_tuned(backend, event_rx, shutdown_rx, None, tuning);
    event_tx.send(()).await.expect("the task takes the event");
    tokio::time::timeout(crate::test_wait::HANG_BOUND, counts.wait_for(|v| v[0] >= 2))
        .await
        .expect("a retry runs within the hang bound")
        .expect("the log counter is alive");
    // timing: absence
    tokio::time::sleep(OBSERVE_WINDOW).await;

    let seen = counts.borrow().clone();
    assert!(seen[0] <= 7, "reloads stay within the schedule: {seen:?}");
    assert_eq!(seen[1], 1, "one incomplete warning for the state: {seen:?}");
}

/// A real edit in the bounded root still reloads at once, inside the backoff.
#[tokio::test(flavor = "current_thread")]
async fn a_real_edit_in_a_bounded_root_reloads_at_once() {
    let (_guard, mut counts) =
        crate::test_log_capture::live_counts_at(&[(Level::INFO, "Hot-reloading capabilities")]);
    let dir = deep_root();
    let backend = backend_over(dir.path()).await;
    let (event_tx, event_rx) = mpsc::channel(100);
    let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let tuning = ReloadTuning {
        // limit-under-test (absorbed-by: HANG_BOUND): the waits on the reloads are bounded by it, the tick only sets the pace
        stale_check: Some(Duration::from_millis(100)),
        debounce: Duration::from_millis(20),
        ..ReloadTuning::default()
    };
    CapabilityWatcher::spawn_reload_task_tuned(
        Arc::clone(&backend),
        event_rx,
        shutdown_rx,
        None,
        tuning,
    );
    event_tx.send(()).await.expect("the task takes the event");
    tokio::time::timeout(crate::test_wait::HANG_BOUND, counts.wait_for(|v| v[0] >= 3))
        .await
        .expect("three reloads within the hang bound")
        .expect("the log counter is alive");

    std::fs::write(dir.path().join("a.yaml"), cap_yaml("a", "v2-much-longer")).expect("write v2");
    event_tx.send(()).await.expect("the task takes the event");

    assert!(
        eventually(crate::test_wait::HANG_BOUND, || {
            description_of(&backend, "a").as_deref() == Some("v2-much-longer")
        })
        .await,
        "the edit reloads inside the backoff window"
    );
}

/// What a finished reload leaves in the loop state, driven through
/// `reap_in_flight` with a reload task that returns `reloaded`; `bounded` says
/// whether the catalogue it installed is partial.
async fn reaped(
    state: &mut LoopState,
    backend: &Arc<CapabilityBackend>,
    reloaded: bool,
    bounded: bool,
) {
    backend.set_catalogue_partial(bounded);
    let handle = tokio::spawn(async move { reloaded });
    // The task finishes at once; reap only takes a finished one.
    while !handle.is_finished() {
        tokio::task::yield_now().await;
    }
    let active = InFlight {
        started: Instant::now(),
        stage: Arc::new(std::sync::atomic::AtomicU8::new(0)),
        warned: false,
    };
    state.in_flight = Some((handle, active, None));
    CapabilityWatcher::reap_in_flight(state, backend, true).await;
}

/// A hard reload failure (an I/O or backend error) is not a bound: each one is
/// retried on the next stale tick and arms no backoff, and a bound after them
/// starts the schedule from its first step.
/// One line that makes it fail: the `state.backoff.clear()` in the `!reloaded`
/// arm of `reap_in_flight` (without it, or with the failure routed to
/// `incomplete`, the second failure postpones the retry to tick 3). Not checked
/// by deleting it: nothing is compiled here.
#[tokio::test(flavor = "current_thread")]
async fn hard_failures_keep_the_next_tick_retry_and_a_bound_starts_the_schedule() {
    let dir = tempfile::tempdir().expect("a tempdir for caps");
    let backend = backend_over(dir.path()).await;
    let mut state = LoopState::default();

    reaped(&mut state, &backend, false, false).await;
    assert!(state.backoff.due(state.stale_ticks + 1), "next tick");
    state.stale_ticks = 1;
    reaped(&mut state, &backend, false, false).await;
    assert!(
        state.backoff.due(2),
        "the second failure is retried next tick too"
    );
    state.stale_ticks = 2;
    reaped(&mut state, &backend, true, true).await;

    assert!(!state.backoff.due(2), "a bound arms the backoff");
    assert!(state.backoff.due(3), "from its first step: one tick");
}

/// The stale check meets, during a backoff, the same result the incomplete
/// reload started from: it is left to the schedule, so no heal is queued even
/// though the result differs from the baseline.
/// One line that makes it fail: the `if state.backoff.holds(sig) { return; }`
/// at the top of `on_fingerprint_found` (without it the drift heal is queued).
/// Not checked by deleting it: nothing is compiled here.
#[test]
fn a_held_result_is_left_to_the_schedule() {
    let baseline: Fingerprint = vec![(0, "a.yaml".to_string(), 1, 1)];
    let held: Fingerprint = vec![(0, "a.yaml".to_string(), 2, 2)];
    let mut state = LoopState {
        baseline: Some(baseline),
        ..LoopState::default()
    };
    state.backoff.incomplete(0, Backoff::sig_of(Some(&held)));

    // limit-under-test (injected-clock): the row passes the debounce in and waits on nothing
    CapabilityWatcher::on_fingerprint_found(&mut state, Some(held), Duration::from_millis(50));

    assert!(!state.pending_reload, "no heal for a held result");
}

/// A different result clears the backoff, so the stale check retries at the
/// next tick (and the drift heal is queued as it always was).
/// One line that makes it fail: the `state.backoff.clear()` after the `holds`
/// check in `on_fingerprint_found` (without it the retry stays far off).
/// Not checked by deleting it: nothing is compiled here.
#[test]
fn a_changed_result_clears_the_backoff() {
    let baseline: Fingerprint = vec![(0, "a.yaml".to_string(), 1, 1)];
    let held: Fingerprint = vec![(0, "a.yaml".to_string(), 2, 2)];
    let changed: Fingerprint = vec![(0, "a.yaml".to_string(), 3, 3)];
    let mut state = LoopState {
        baseline: Some(baseline),
        ..LoopState::default()
    };
    for tick in 0..5 {
        state.backoff.incomplete(tick, Backoff::sig_of(Some(&held)));
    }
    assert!(!state.backoff.due(5), "deep in the schedule");

    // limit-under-test (injected-clock): the row passes the debounce in and waits on nothing
    CapabilityWatcher::on_fingerprint_found(&mut state, Some(changed), Duration::from_millis(50));

    assert!(state.backoff.due(5), "a changed result retries at once");
    assert!(state.pending_reload, "and the drift heal is queued");
}

/// A file event during a deep backoff clears it: the next incomplete reload
/// starts the schedule again and warns again.
/// One line that makes it fail: the `state.backoff.clear()` in the file-event
/// arm of the select loop (without it the next incomplete reload continues the
/// streak and stays silent, so the second warning never comes). Not checked by
/// deleting it: nothing is compiled here.
#[tokio::test(flavor = "current_thread")]
async fn a_file_event_during_backoff_makes_the_next_incomplete_reload_warn_again() {
    let (_guard, mut counts) = crate::test_log_capture::live_counts_at(&[
        (Level::INFO, "Hot-reloading capabilities"),
        (Level::WARN, "reload incomplete"),
    ]);
    let dir = deep_root();
    let backend = backend_over(dir.path()).await;
    let (event_tx, event_rx) = mpsc::channel(100);
    let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let tuning = ReloadTuning {
        // limit-under-test (absorbed-by: HANG_BOUND): the waits on the reloads are bounded by it, the tick only sets the pace
        stale_check: Some(Duration::from_millis(100)),
        debounce: Duration::from_millis(20),
        ..ReloadTuning::default()
    };
    CapabilityWatcher::spawn_reload_task_tuned(backend, event_rx, shutdown_rx, None, tuning);
    event_tx.send(()).await.expect("the task takes the event");
    tokio::time::timeout(crate::test_wait::HANG_BOUND, counts.wait_for(|v| v[0] >= 3))
        .await
        .expect("three reloads within the hang bound")
        .expect("the log counter is alive");
    assert_eq!(counts.borrow()[1], 1, "one warning so far");

    event_tx.send(()).await.expect("the task takes the event");

    tokio::time::timeout(crate::test_wait::HANG_BOUND, counts.wait_for(|v| v[1] >= 2))
        .await
        .expect("the next incomplete reload warns again within the hang bound")
        .expect("the log counter is alive");
}
