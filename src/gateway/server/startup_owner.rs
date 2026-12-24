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

/// How an attempt ended when it returned: the scan published, or the lock
/// changed while the roots were read and nothing was installed or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ScanEnd {
    Published,
    Discarded,
}

/// How many attempts the owner makes. The background HTTP scan retries with no
/// end; the paths that wait for it before serving (an account-bound gateway,
/// stdio) stop after five and fail startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Bound {
    Forever,
    Attempts(u32),
}

/// Run `attempt` until it publishes. A refusal the scan returns (the account
/// gate) is final and handed back. A panic (in builds that unwind), a join
/// failure or a discarded
/// attempt is noted on the backend and retried after its backoff, one rule for
/// all three; a bounded owner whose attempts are spent fails with the lock's
/// directory named. No lock is held between attempts. Shutdown ends the owner:
/// a scan that never published stays incomplete, as the gateway is going away
/// and nothing may announce an empty catalogue.
pub(super) async fn own_startup<F, Fut>(
    backend: &Arc<CapabilityBackend>,
    mut shutdown: broadcast::Receiver<()>,
    bound: Bound,
    mut attempt: F,
) -> crate::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = crate::Result<ScanEnd>> + Send + 'static,
{
    let mut failed: u32 = 0;
    loop {
        let mut running = tokio::spawn(attempt());
        let joined = tokio::select! {
            joined = &mut running => joined,
            () = stopped(&mut shutdown) => {
                running.abort();
                let _ = running.await;
                return Ok(());
            }
        };
        let error = match joined {
            Ok(Ok(ScanEnd::Published)) => return Ok(()),
            // A refusal the scan returns is final, handed back untried again.
            Ok(Err(refusal)) => return Err(refusal),
            Ok(Ok(ScanEnd::Discarded)) => {
                "the capability lock changed while the roots were read".to_owned()
            }
            Err(error) => {
                let error = describe(error);
                // A panic after the publish leaves the catalogue as published:
                // nothing to retry, and a rescan would reload a live one.
                if backend.initial_scan_published() {
                    warn!(%error, "capability startup scan failed after publishing; not retried");
                    return Ok(());
                }
                error
            }
        };
        failed += 1;
        backend.note_scan_attempt_failed();
        // Knock-outs (red proof, never merged), picked by RED_KO: the owner
        // stops at five, or skips the fifth backoff.
        let ko = std::env::var("RED_KO").unwrap_or_default();
        if ko == "stop5" && failed >= 5 {
            return Ok(());
        }
        if ko == "skip5" && failed == 5 {
            continue;
        }
        if let Bound::Attempts(limit) = bound
            && failed >= limit
        {
            let lock = backend.lock_dir().map_or_else(String::new, |dir| {
                format!(" (lock directory {})", dir.display())
            });
            return Err(crate::Error::Internal(format!(
                "the capability startup scan failed {failed} times{lock}: {error}"
            )));
        }
        let wait = backoff(failed);
        // The operator log keeps the error; readiness never shows it.
        warn!(attempt = failed, %error, retry_in = ?wait, "capability startup scan failed; retrying");
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = stopped(&mut shutdown) => return Ok(()),
        }
    }
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "startup_owner_tests.rs"]
mod startup_owner_tests;
