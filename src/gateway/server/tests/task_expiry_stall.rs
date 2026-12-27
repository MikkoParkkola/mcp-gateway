// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A stalled expiry delete does not hold shutdown past its budget. The stalled
//! store write is in `task_shutdown_tail`; this is the other half of the tail.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use super::super::task_runtime::{self, ShutdownBudget};
use super::owner2_stdio_tasks::{dispatch, fixture_on_with, held_backend, modern_call};

const BOUND: Duration = Duration::from_secs(10);

/// Mutant: the expiry join is not under the `close` bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_expiry_delete_does_not_hold_shutdown_past_its_budget() {
    let (url, _arrived, answer) = held_backend().await;
    let backend = (url, Arc::new(AtomicUsize::new(0)));
    let mut fixture = fixture_on_with(backend, None, |config| {
        // The task has aged out by the time it settles, and is swept at once.
        config.tasks.default_ttl_ms = 1;
        config.tasks.expiry_interval = Duration::from_millis(20);
    })
    .await;
    let expiry = fixture.expiry.take().expect("the fixture's expiry sweep");

    let (entered, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let entered = std::sync::Mutex::new(Some(entered));
    let (go, go_rx) = std::sync::mpsc::channel::<()>();
    let go_rx = std::sync::Mutex::new(go_rx);
    fixture
        .tasks
        .executor
        .barrier_on_deletion(Arc::new(move || {
            if let Some(entered) = entered.lock().expect("unpoisoned").take() {
                let _ = entered.send(());
            }
            let _ = go_rx
                .lock()
                .expect("unpoisoned")
                .recv_timeout(Duration::from_secs(30));
        }))
        .await;

    let created = dispatch(&fixture, modern_call(1, "held", "expiring", true)).await;
    assert!(created.pointer("/result/taskId").is_some(), "{created}");
    answer.send(true).expect("the backend still listens");
    tokio::time::timeout(BOUND, entered_rx)
        .await
        .expect("the sweep reaches its delete")
        .expect("the hook fired");

    let close = Duration::from_millis(500);
    let started = tokio::time::Instant::now();
    let shutdown = tokio::time::timeout(
        Duration::from_secs(5),
        task_runtime::shutdown(
            expiry,
            &fixture.tasks.executor,
            &fixture.tasks.service,
            ShutdownBudget {
                drain: Duration::from_millis(200),
                cancel: Duration::from_millis(200),
                close,
            },
        ),
    )
    .await;
    let took = started.elapsed();
    let _ = go.send(());

    assert!(
        shutdown.is_ok(),
        "shutdown must return inside its budget while an expiry delete is stalled"
    );
    assert!(
        took >= close,
        "premise: the stalled delete held the join until the bound, not {took:?}"
    );
}
