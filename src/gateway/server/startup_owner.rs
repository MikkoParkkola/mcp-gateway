// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The owner of the capability startup scan: each attempt runs as a child task,
//! and a failed one is retried on a backoff until the scan publishes. The scan
//! is completed only by a publish, never by a failed attempt, so a panic cannot
//! leave the gateway ready and empty.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;
use tracing::warn;

use crate::backend::BackendRegistry;
use crate::capability::CapabilityBackend;

/// The wait after `failed` failed attempts: 1, 2, 4, 8, 16 seconds, then every
/// 30 s with no end. A fixed schedule, not a setting.
pub(super) fn backoff(failed: u32) -> Duration {
    Duration::from_secs(match failed {
        0 | 1 => 1,
        2 => 2,
        3 => 4,
        4 => 8,
        5 => 16,
        _ => 30,
    })
}

/// What a panicking attempt said, or the join error's own text.
fn describe(error: tokio::task::JoinError) -> String {
    if !error.is_panic() {
        return error.to_string();
    }
    let payload = error.into_panic();
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
        })
        .unwrap_or_else(|| "the startup scan panicked".to_owned())
}

/// Wait for gateway shutdown; a closed channel means the gateway is gone.
async fn stopped(shutdown: &mut broadcast::Receiver<()>) {
    loop {
        match shutdown.recv().await {
            Err(broadcast::error::RecvError::Lagged(_)) => {}
            Ok(()) | Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

/// Run `attempt` until it publishes. A refusal the scan returns (the account
/// gate) is final and handed back; a panic or join failure is noted on the
/// backend and retried after its backoff. No lock is held between attempts.
/// Shutdown ends the owner: a scan that never published is ended as it always
/// was when its task was dropped.
pub(super) async fn own_startup<F, Fut>(
    backend: &Arc<CapabilityBackend>,
    registry: &Arc<BackendRegistry>,
    mut shutdown: broadcast::Receiver<()>,
    mut attempt: F,
) -> crate::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = crate::Result<()>> + Send + 'static,
{
    let mut failed: u32 = 0;
    loop {
        let mut running = tokio::spawn(attempt());
        let joined = tokio::select! {
            joined = &mut running => joined,
            () = stopped(&mut shutdown) => {
                // The attempt is dropped before the scan is ended, so it
                // cannot publish or write while the scan is being ended.
                running.abort();
                let _ = running.await;
                backend.end_failed(registry);
                return Ok(());
            }
        };
        match joined {
            Ok(outcome) => return outcome,
            Err(error) => {
                let error = describe(error);
                // A panic after the publish leaves the catalogue as published:
                // nothing to retry, and a rescan would reload a live one.
                if backend.initial_scan_published() {
                    warn!(%error, "capability startup scan failed after publishing; not retried");
                    return Ok(());
                }
                failed += 1;
                let wait = backoff(failed);
                // The operator log keeps the error; readiness never shows it.
                warn!(attempt = failed, %error, retry_in = ?wait, "capability startup scan failed; retrying");
                backend.note_scan_attempt_failed();
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    () = stopped(&mut shutdown) => {
                        backend.end_failed(registry);
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "startup_owner_tests.rs"]
mod startup_owner_tests;
