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

/// Before the retry tick the held result is skipped; after it, not.
#[test]
fn a_held_result_is_skipped_until_its_retry_tick() {
    let mut backoff = Backoff::default();
    backoff.incomplete(0, known("a"));
    backoff.incomplete(1, known("a"));

    assert!(backoff.holds(known("a")));
    assert!(!backoff.due(2));
    assert!(backoff.due(3));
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

/// How long the bounded-root row watches the retries: thirty-six stale ticks.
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
/// does not reload on every stale tick. One event starts the first reload; over
/// the next 35 ticks of 100 ms the reloads stay within the schedule and the
/// incomplete warning is logged once.
/// Mutant: no backoff: a reload and a warning on every tick.
#[tokio::test(flavor = "current_thread")]
async fn a_bounded_root_is_not_reloaded_on_every_stale_tick() {
    let (_guard, counts) = crate::test_log_capture::live_counts_at(&[
        (Level::INFO, "Hot-reloading capabilities"),
        (Level::WARN, "reload incomplete"),
    ]);
    let dir = deep_root();
    let backend = backend_over(dir.path()).await;
    let (event_tx, event_rx) = mpsc::channel(100);
    let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let tuning = ReloadTuning {
        // limit-under-test (absorbed-by: OBSERVE_WINDOW): the 3.6 s window holds thirty stale ticks, so a stall cannot flip the count
        stale_check: Some(Duration::from_millis(100)),
        debounce: Duration::from_millis(20),
        ..ReloadTuning::default()
    };
    CapabilityWatcher::spawn_reload_task_tuned(backend, event_rx, shutdown_rx, None, tuning);
    event_tx.send(()).await.expect("the task takes the event");
    // timing: absence
    tokio::time::sleep(OBSERVE_WINDOW).await;

    let seen = counts.borrow().clone();
    // Ticks 0, 1, 3, 7, 15, 31 within 3.5 s: six reloads at most, with margin.
    assert!(seen[0] >= 2, "the retries still run: {seen:?}");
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
        eventually(Duration::from_millis(1000), || {
            description_of(&backend, "a").as_deref() == Some("v2-much-longer")
        })
        .await,
        "the edit reloads inside the backoff window"
    );
}
