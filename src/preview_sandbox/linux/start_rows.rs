// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Rows for the one start (`start_with`): the prepare runs off the runtime's
//! thread, the deadline is checked after it, and a launch happens at most once.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::start_with;
use crate::preview_sandbox::{Refusal, StartFailed};

/// The launch closure's answer.
type Launched = std::future::Ready<Result<u8, Box<StartFailed>>>;

/// A launch closure that counts its calls and answers the prepared value.
fn counting(launches: &Arc<AtomicUsize>) -> impl FnOnce(u8) -> Launched {
    let launches = Arc::clone(launches);
    move |x| {
        launches.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(x))
    }
}

/// R21a, kills "the deadline is not checked after the prepare" and "a late
/// prepare still launches": an instant prepare launches once; a 600 ms one
/// against a 300 ms deadline is refused no sooner than 600 ms, unlaunched.
#[tokio::test]
async fn r21a_the_deadline_is_checked_after_the_prepare() {
    let launches = Arc::new(AtomicUsize::new(0));
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    let quick = start_with(|| Ok(7_u8), counting(&launches), deadline).await;
    assert_eq!(quick.map_err(|f| f.refusal), Ok(7));
    assert_eq!(launches.load(Ordering::SeqCst), 1);

    let launches = Arc::new(AtomicUsize::new(0));
    let begun = tokio::time::Instant::now();
    let deadline = begun + Duration::from_millis(300);
    let slow = || {
        std::thread::sleep(Duration::from_millis(600));
        Ok(7_u8)
    };
    let late = start_with(slow, counting(&launches), deadline).await;
    assert!(begun.elapsed() >= Duration::from_millis(600));
    assert_eq!(
        late.map_err(|f| f.refusal),
        Err(Refusal::Step(
            "the preview's deadline passed before the launch".into()
        ))
    );
    assert_eq!(
        launches.load(Ordering::SeqCst),
        0,
        "a late prepare launched"
    );
}

/// A 10 ms heartbeat on the test's own (current-thread) runtime: its count.
fn heartbeat() -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let beats = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&beats);
    let task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            counted.fetch_add(1, Ordering::SeqCst);
        }
    });
    (beats, task)
}

/// R21c, kills "the prepare runs on the runtime's thread": on a
/// current-thread runtime a prepare that blocks 2 s leaves a 10 ms heartbeat
/// beating at least 100 times.
#[tokio::test(flavor = "current_thread")]
async fn r21c_a_blocking_prepare_leaves_the_runtime_free() {
    let (beats, task) = heartbeat();
    let launches = Arc::new(AtomicUsize::new(0));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let blocking = || {
        std::thread::sleep(Duration::from_secs(2));
        Ok(1_u8)
    };
    let started = start_with(blocking, counting(&launches), deadline).await;
    task.abort();
    assert!(started.is_ok());
    let beaten = beats.load(Ordering::SeqCst);
    assert!(beaten >= 100, "the heartbeat beat {beaten} times in 2 s");
}
