// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The owner of the capability startup scan (stub: one attempt, no retry).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::broadcast;

use crate::backend::BackendRegistry;
use crate::capability::CapabilityBackend;

/// The wait after `failed` failed attempts (stub: none).
pub(super) fn backoff(_failed: u32) -> Duration {
    Duration::ZERO
}

/// Run `attempt` once and hand back its result; a panic is not retried (stub).
pub(super) async fn own_startup<F, Fut>(
    _backend: &Arc<CapabilityBackend>,
    _registry: &Arc<BackendRegistry>,
    _shutdown: broadcast::Receiver<()>,
    mut attempt: F,
) -> crate::Result<()>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = crate::Result<()>> + Send + 'static,
{
    tokio::spawn(attempt()).await.unwrap_or(Ok(()))
}

#[cfg(tp4)]
#[cfg(test)]
#[path = "startup_owner_tests.rs"]
mod startup_owner_tests;
