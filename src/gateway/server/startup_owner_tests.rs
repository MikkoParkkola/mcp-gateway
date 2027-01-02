// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The startup owner: an attempt runs as a child task, a failed one is retried
//! on a backoff, and the scan completes only through an attempt that publishes.
//! The rows run on a paused clock, so a backoff costs no real time.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::broadcast;

use super::{Bound, ScanEnd, backoff, own_startup};
use crate::capability::{CapabilityBackend, CapabilityExecutor};

fn scanning_backend() -> Arc<CapabilityBackend> {
    let backend = Arc::new(CapabilityBackend::new(
        "caps",
        Arc::new(CapabilityExecutor::new()),
    ));
    backend.begin_initial_scan();
    backend
}

/// Let the owner run until `n` attempts have failed. The failure is noted in
/// the same poll that starts its backoff timer, so the clock may be advanced
/// as soon as this returns.
async fn until_failed(backend: &CapabilityBackend, n: u32) {
    for _ in 0..1000 {
        if backend.scan_attempts_failed() >= n {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the owner never recorded failure {n}");
}

/// The schedule is fixed: 1, 2, 4, 8, 16 seconds, then every 30 s with no end.
#[test]
fn the_backoff_runs_one_two_four_eight_sixteen_then_thirty_seconds() {
    let got: Vec<u64> = (1..=8).map(|n| backoff(n).as_secs()).collect();
    assert_eq!(got, [1, 2, 4, 8, 16, 30, 30, 30]);
}

/// A panicking attempt is retried after its backoff; during the wait the scan
/// is not complete, and only the attempt that publishes completes it, once.
#[tokio::test(start_paused = true)]
async fn a_panicking_attempt_is_retried_and_only_a_publish_completes_the_scan() {
    let backend = scanning_backend();
    let calls = Arc::new(AtomicUsize::new(0));
    let (_tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, calls) = (Arc::clone(&backend), Arc::clone(&calls));
        tokio::spawn(async move {
            let publisher = Arc::clone(&backend);
            own_startup(&backend, rx, Bound::Forever, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let publisher = Arc::clone(&publisher);
                async move {
                    assert!(n > 0, "test: the first attempt panics");
                    publisher.mark_initial_scan_complete();
                    Ok(ScanEnd::Published)
                }
            })
            .await
        })
    };

    until_failed(&backend, 1).await;
    assert!(
        !backend.initial_scan_complete(),
        "a failed attempt never completes the scan"
    );
    assert_eq!(backend.scan_completions(), 0);

    tokio::time::advance(Duration::from_secs(1)).await;
    owner.await.expect("the owner ends").expect("no refusal");

    assert_eq!(calls.load(Ordering::SeqCst), 2, "one retry");
    assert!(backend.initial_scan_complete());
    assert_eq!(
        backend.scan_completions(),
        1,
        "completed once, by the publish"
    );
}

/// The operator log names the attempt that failed and its error. Fails if the
/// retry warning drops either.
#[test]
fn a_failed_attempt_is_logged_with_its_number_and_its_error() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("a paused runtime");
    let (outcome, log) = crate::test_log_capture::capture_warnings(|| {
        runtime.block_on(async {
            let backend = scanning_backend();
            let (_tx, rx) = broadcast::channel(1);
            own_startup(&backend, rx, Bound::Attempts(2), || async {
                panic!("test: the scan broke")
            })
            .await
        })
    });
    assert!(outcome.is_err(), "both attempts failed");
    let line = log
        .lines()
        .find(|line| line.contains("capability startup scan failed; retrying"))
        .unwrap_or_else(|| panic!("no retry warning in {log}"));
    assert!(line.contains("attempt=1"), "{line}");
    assert!(line.contains("error=test: the scan broke"), "{line}");
}

/// After five failed attempts the backend says it failed to load, in a fixed
/// text with no error in it; before that it says nothing.
#[tokio::test(start_paused = true)]
async fn five_failed_attempts_make_the_backend_say_failed_to_load_without_the_error() {
    let backend = scanning_backend();
    let calls = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, calls) = (Arc::clone(&backend), Arc::clone(&calls));
        tokio::spawn(async move {
            own_startup(&backend, rx, Bound::Forever, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    assert!(n == 0, "boom {n}");
                    Ok(ScanEnd::Published)
                }
            })
            .await
        })
    };

    for (made, wait) in [(1_u32, 1), (2, 2), (3, 4), (4, 8)] {
        until_failed(&backend, made).await;
        assert_eq!(
            backend.scan_failure_reason(),
            None,
            "after {made} failures the scan is still just loading"
        );
        tokio::time::advance(Duration::from_secs(wait)).await;
    }
    until_failed(&backend, 5).await;

    assert_eq!(
        backend.scan_failure_reason(),
        Some("capabilities failed to load, retrying"),
        "five failures give the fixed reason, and nothing of the panic text"
    );
    assert!(
        !backend.initial_scan_complete(),
        "retries never complete it"
    );

    tx.send(()).expect("the owner listens");
    owner.await.expect("the owner ends").expect("no refusal");
}

/// PUB.3: past the fifth failure the unbounded owner goes on: a sixth attempt
/// runs once the fifth backoff (16 s) has passed, and not before. Knock-outs:
/// an owner that stops at five (no sixth attempt ever runs), and one that skips
/// the fifth backoff (the sixth attempt runs before 16 s).
#[tokio::test(start_paused = true)]
async fn the_unbounded_owner_starts_a_sixth_attempt_after_the_fifth_backoff() {
    let backend = scanning_backend();
    let ran = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, ran) = (Arc::clone(&backend), Arc::clone(&ran));
        tokio::spawn(async move {
            own_startup(&backend, rx, Bound::Forever, move || {
                let ran = Arc::clone(&ran);
                async move {
                    // Counted when the attempt runs, not when its future is made.
                    let n = ran.fetch_add(1, Ordering::SeqCst) + 1;
                    panic!("test: every attempt fails ({n})")
                }
            })
            .await
        })
    };

    for (made, wait) in [(1_u32, 1), (2, 2), (3, 4), (4, 8)] {
        until_failed(&backend, made).await;
        tokio::time::advance(Duration::from_secs(wait)).await;
    }
    until_failed(&backend, 5).await;
    tokio::time::advance(Duration::from_secs(15)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        ran.load(Ordering::SeqCst),
        5,
        "no sixth attempt runs before the fifth backoff has passed"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    let mut sixth = false;
    for _ in 0..1000 {
        if ran.load(Ordering::SeqCst) >= 6 {
            sixth = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        sixth,
        "a sixth attempt runs once the fifth backoff has passed; ran {}",
        ran.load(Ordering::SeqCst)
    );
    assert!(
        !backend.initial_scan_complete(),
        "failed attempts never complete the scan"
    );

    // The owner may have stopped in the knock-out: the send then has no receiver.
    let _ = tx.send(());
    let _ = owner.await;
}

/// The operation lock is not held across a backoff: a reload can take it.
/// During the second wait (2 s) a 1 s timeout on the lock must still succeed.
#[tokio::test(start_paused = true)]
async fn the_operation_lock_is_free_while_the_owner_waits() {
    let backend = scanning_backend();
    let calls = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, calls) = (Arc::clone(&backend), Arc::clone(&calls));
        tokio::spawn(async move {
            own_startup(&backend, rx, Bound::Forever, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert!(n > 99, "test: every attempt panics");
                    Ok(ScanEnd::Published)
                }
            })
            .await
        })
    };
    until_failed(&backend, 1).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    until_failed(&backend, 2).await;

    let held = tokio::time::timeout(Duration::from_secs(1), backend.lock_operation()).await;
    assert!(held.is_ok(), "the owner holds no lock between attempts");

    tx.send(()).expect("the owner listens");
    owner.await.expect("the owner ends").expect("no refusal");
}

/// Shutdown stops the owner during a backoff: no further attempt runs.
#[tokio::test(start_paused = true)]
async fn shutdown_stops_the_owner_during_a_backoff() {
    let backend = scanning_backend();
    let calls = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, calls) = (Arc::clone(&backend), Arc::clone(&calls));
        tokio::spawn(async move {
            own_startup(&backend, rx, Bound::Forever, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert!(n > 99, "test: every attempt panics");
                    Ok(ScanEnd::Published)
                }
            })
            .await
        })
    };
    until_failed(&backend, 1).await;
    tx.send(()).expect("the owner listens");
    owner.await.expect("the owner ends").expect("no refusal");

    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(calls.load(Ordering::SeqCst), 1, "no attempt after shutdown");
    assert!(
        !backend.initial_scan_complete(),
        "shutdown does not complete a scan that never published"
    );
}

/// Shutdown during an attempt aborts it and waits for it to drop before the
/// owner returns: nothing of the attempt outlives the owner, checked inside the
/// owner's own task the moment `own_startup` returns, and the scan that never
/// published stays incomplete.
#[tokio::test(start_paused = true)]
async fn shutdown_during_an_attempt_drops_the_attempt_before_the_owner_returns() {
    let backend = scanning_backend();
    let probe = Arc::new(());
    let started = Arc::new(tokio::sync::Notify::new());
    let (tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, held, started, seen) = (
            Arc::clone(&backend),
            Arc::clone(&probe),
            Arc::clone(&started),
            Arc::clone(&probe),
        );
        tokio::spawn(async move {
            let outcome = own_startup(&backend, rx, Bound::Forever, move || {
                let (held, started) = (Arc::clone(&held), Arc::clone(&started));
                async move {
                    assert!(
                        Arc::strong_count(&held) > 1,
                        "test: the attempt holds the probe"
                    );
                    started.notify_one();
                    std::future::pending::<crate::Result<ScanEnd>>().await
                }
            })
            .await;
            // The closure and the attempt are both gone when it returns: only
            // the test's probe and this task's own handle remain.
            (outcome, Arc::strong_count(&seen))
        })
    };
    tokio::time::timeout(Duration::from_secs(30), started.notified())
        .await
        .expect("the attempt starts before shutdown is sent");

    tx.send(()).expect("the owner listens");
    let (outcome, count_at_return) = tokio::time::timeout(Duration::from_secs(30), owner)
        .await
        .expect("the owner ends on shutdown, it does not wait on the attempt")
        .expect("the owner task joins");

    outcome.expect("no refusal");
    assert_eq!(
        count_at_return, 2,
        "the attempt is gone when the owner returns"
    );
    assert!(
        !backend.initial_scan_complete(),
        "shutdown does not complete a scan that never published"
    );
}

/// A refusal the scan returns (the account gate) is final: handed back, not
/// retried.
#[tokio::test(start_paused = true)]
async fn a_refusal_is_returned_and_not_retried() {
    let backend = scanning_backend();
    let calls = Arc::new(AtomicUsize::new(0));
    let (_tx, rx) = broadcast::channel(1);
    let seen = Arc::clone(&calls);
    let outcome = own_startup(&backend, rx, Bound::Forever, move || {
        seen.fetch_add(1, Ordering::SeqCst);
        async { Err(crate::Error::Config("refused".to_owned())) }
    })
    .await;

    assert!(outcome.is_err(), "the refusal is handed back");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "and not retried");
}

/// A discarded attempt (the lock changed while the roots were read, nothing
/// installed) is retried after the same backoff, and only the attempt that
/// publishes completes the scan, once.
/// Mutants: `Discarded` handled as `Published` (the owner returns after the
/// first attempt and the scan never completes); `Discarded` handled as final
/// (the owner returns the discard). Not checked by deleting them: nothing is
/// compiled here.
#[tokio::test(start_paused = true)]
async fn a_discarded_attempt_is_retried_and_the_next_one_publishes() {
    let backend = scanning_backend();
    let calls = Arc::new(AtomicUsize::new(0));
    let (_tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, calls) = (Arc::clone(&backend), Arc::clone(&calls));
        tokio::spawn(async move {
            let publisher = Arc::clone(&backend);
            own_startup(&backend, rx, Bound::Forever, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let publisher = Arc::clone(&publisher);
                async move {
                    if n == 0 {
                        return Ok(ScanEnd::Discarded);
                    }
                    publisher.mark_initial_scan_complete();
                    Ok(ScanEnd::Published)
                }
            })
            .await
        })
    };

    until_failed(&backend, 1).await;
    assert!(
        !backend.initial_scan_complete(),
        "a discard completes nothing"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    owner.await.expect("the owner ends").expect("no refusal");

    assert_eq!(calls.load(Ordering::SeqCst), 2, "one retry");
    assert_eq!(
        backend.scan_completions(),
        1,
        "completed once, by the publish"
    );
}

/// Discards and panics share one count and one backoff: a mix of five of them
/// gives the fixed readiness text with nothing of either in it, and shutdown in
/// the next backoff starts no further attempt.
/// Mutant: discards counted apart from panics (the text then comes only after
/// five of one kind).
#[tokio::test(start_paused = true)]
async fn discards_and_panics_share_one_count_and_one_backoff() {
    let backend = scanning_backend();
    let calls = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, calls) = (Arc::clone(&backend), Arc::clone(&calls));
        tokio::spawn(async move {
            own_startup(&backend, rx, Bound::Forever, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    // Attempts 0, 2 and 4 are discarded; 1 and 3 panic.
                    assert!(n % 2 == 0, "test: odd attempts panic");
                    Ok(ScanEnd::Discarded)
                }
            })
            .await
        })
    };

    for (made, wait) in [(1_u32, 1), (2, 2), (3, 4), (4, 8)] {
        until_failed(&backend, made).await;
        assert_eq!(backend.scan_failure_reason(), None, "after {made} failures");
        tokio::time::advance(Duration::from_secs(wait)).await;
    }
    until_failed(&backend, 5).await;
    assert_eq!(
        backend.scan_failure_reason(),
        Some("capabilities failed to load, retrying"),
        "five mixed failures give the fixed text and nothing else"
    );

    tx.send(()).expect("the owner listens");
    owner.await.expect("the owner ends").expect("no refusal");
    let after_shutdown = calls.load(Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        after_shutdown,
        "no attempt starts after shutdown"
    );
}

/// An attempt that is discarded and then, after its retry, refused: the refusal
/// is final, handed back, and no third attempt runs.
/// Mutant: a refusal after a discard retried like a discard.
#[tokio::test(start_paused = true)]
async fn a_refusal_after_a_discard_is_final() {
    let backend = scanning_backend();
    let calls = Arc::new(AtomicUsize::new(0));
    let (_tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, calls) = (Arc::clone(&backend), Arc::clone(&calls));
        tokio::spawn(async move {
            own_startup(&backend, rx, Bound::Forever, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Ok(ScanEnd::Discarded)
                    } else {
                        Err(crate::Error::Config("refused".to_owned()))
                    }
                }
            })
            .await
        })
    };
    until_failed(&backend, 1).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let outcome = owner.await.expect("the owner ends");

    assert!(outcome.is_err(), "the refusal is handed back");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "no third attempt");
}

/// The account-bound HTTP path and stdio run the same loop with a bound of five
/// attempts. A panic on the first attempt is now retried, which 5961's single
/// inline attempt was not (it failed startup at once): the second attempt
/// publishes and startup succeeds. This row is the behaviour change the PR body
/// and the changelog name.
/// Mutant: `Attempts(5)` behaving as one attempt (the owner returns the panic).
#[tokio::test(start_paused = true)]
async fn a_bounded_owner_retries_a_panic_within_its_attempts() {
    let backend = scanning_backend();
    let calls = Arc::new(AtomicUsize::new(0));
    let (_tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, calls) = (Arc::clone(&backend), Arc::clone(&calls));
        tokio::spawn(async move {
            let publisher = Arc::clone(&backend);
            own_startup(&backend, rx, Bound::Attempts(5), move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let publisher = Arc::clone(&publisher);
                async move {
                    assert!(n > 0, "test: the first attempt panics");
                    publisher.mark_initial_scan_complete();
                    Ok(ScanEnd::Published)
                }
            })
            .await
        })
    };
    until_failed(&backend, 1).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    owner
        .await
        .expect("the owner ends")
        .expect("startup succeeds");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "the panic was retried once"
    );
}

/// Five attempts that all fail end the bounded owner with an error that names
/// the lock's directory, after four waits of 1, 2, 4 and 8 s and no fifth wait.
/// Mutant: the bound counted as retries (a sixth attempt runs), or the final
/// error without the lock path.
#[tokio::test(start_paused = true)]
async fn a_bounded_owner_fails_after_five_attempts_naming_the_lock() {
    let config = std::path::PathBuf::from("/srv/gateway-lock-dir/gateway.yaml");
    let backend = Arc::new(
        CapabilityBackend::new("caps", Arc::new(CapabilityExecutor::new()))
            .with_config_path(config),
    );
    backend.begin_initial_scan();
    let calls = Arc::new(AtomicUsize::new(0));
    let (_tx, rx) = broadcast::channel(1);
    let owner = {
        let (backend, calls) = (Arc::clone(&backend), Arc::clone(&calls));
        tokio::spawn(async move {
            own_startup(&backend, rx, Bound::Attempts(5), move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert!(n > 99, "test: every attempt panics");
                    Ok(ScanEnd::Published)
                }
            })
            .await
        })
    };
    for (made, wait) in [(1_u32, 1), (2, 2), (3, 4), (4, 8)] {
        until_failed(&backend, made).await;
        tokio::time::advance(Duration::from_secs(wait)).await;
    }
    let outcome = owner.await.expect("the owner ends");

    let error = outcome.expect_err("the bounded owner fails when its attempts are spent");
    assert!(
        error.to_string().contains("/srv/gateway-lock-dir"),
        "the final error names the lock: {error}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 5, "five attempts, no sixth");
    assert!(!backend.initial_scan_complete(), "nothing published");
}
