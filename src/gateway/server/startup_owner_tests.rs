// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The startup owner: an attempt runs as a child task, a failed one is retried
//! on a backoff, and the scan completes only through an attempt that publishes.
//! The rows run on a paused clock, so a backoff costs no real time.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::broadcast;

use super::{backoff, own_startup};
use crate::capability::{CapabilityBackend, CapabilityExecutor};

fn scanning_backend() -> Arc<CapabilityBackend> {
    let backend = Arc::new(CapabilityBackend::new(
        "caps",
        Arc::new(CapabilityExecutor::new()),
    ));
    backend.begin_initial_scan();
    backend
}

/// The registry the owner ends an unpublished scan against on shutdown.
fn registry() -> Arc<crate::backend::BackendRegistry> {
    Arc::new(crate::backend::BackendRegistry::new())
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
            own_startup(&backend, &registry(), rx, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                let publisher = Arc::clone(&publisher);
                async move {
                    assert!(n > 0, "test: the first attempt panics");
                    publisher.mark_initial_scan_complete();
                    Ok(())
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
            own_startup(&backend, &registry(), rx, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    assert!(n == 0, "boom {n}");
                    Ok(())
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
            own_startup(&backend, &registry(), rx, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert!(n > 99, "test: every attempt panics");
                    Ok(())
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
            own_startup(&backend, &registry(), rx, move || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    assert!(n > 99, "test: every attempt panics");
                    Ok(())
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
            let outcome = own_startup(&backend, &registry(), rx, move || {
                let (held, started) = (Arc::clone(&held), Arc::clone(&started));
                async move {
                    assert!(
                        Arc::strong_count(&held) > 1,
                        "test: the attempt holds the probe"
                    );
                    started.notify_one();
                    std::future::pending::<crate::Result<()>>().await
                }
            })
            .await;
            // The closure and the attempt are both gone when it returns: only
            // the test's probe and this task's own handle remain.
            (outcome, Arc::strong_count(&seen))
        })
    };
    started.notified().await;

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
    let outcome = own_startup(&backend, &registry(), rx, move || {
        seen.fetch_add(1, Ordering::SeqCst);
        async { Err(crate::Error::Config("refused".to_owned())) }
    })
    .await;

    assert!(outcome.is_err(), "the refusal is handed back");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "and not retried");
}
