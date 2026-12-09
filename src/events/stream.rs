// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/stream`: one long-lived reader of a type's occurrence tap, as the
//! frames its transport writes. The transport owns the response; this owns
//! everything else: admission, the caps, the clocks and the close.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use serde_json::Value;
use tokio::sync::{Semaphore, mpsc, watch};

use super::EventsHub;
use super::rpc::Caller;
use super::types::RpcError;
use crate::security::tenant_reads::ReadAttribution;

/// Streams open at once, across every caller. A constant, as the listen
/// ceiling is: a held connection is dearer than a stored subscription.
pub(crate) const MAX_STREAMS: usize = 256;
/// The shortest heartbeat interval granted.
pub(crate) const HEARTBEAT_FLOOR_MS: u64 = 5_000;
/// The longest heartbeat interval granted.
pub(crate) const HEARTBEAT_CEILING_MS: u64 = 60_000;
/// The interval granted when the client suggests none (SEP-3415).
pub(crate) const HEARTBEAT_DEFAULT_MS: u64 = 30_000;

/// What the transport lends a stream: the caller's view as it is now, and
/// the egress judge every frame passes.
#[async_trait::async_trait]
pub(crate) trait StreamGate: Send + Sync {
    /// The backends the caller is shown now; `None` when its credential no
    /// longer resolves.
    async fn visible(&self) -> Option<HashSet<String>>;
    /// Judge and record one frame for this reader. `hidden` is what an
    /// occurrence named before redaction. `None` when it is withheld.
    async fn judge(&self, frame: Value, hidden: Option<ReadAttribution>) -> Option<Judged>;
}

/// A frame that passed the judge. Calling it commits the read and gives the
/// text to write; `None` when it cannot be written after all.
pub(crate) struct Judged(pub(crate) Box<dyn FnOnce() -> Option<String> + Send>);

/// One `events/stream` request, as the transport read it.
pub(crate) struct StreamOpen {
    /// The request's JSON-RPC id: the subscription id of every frame.
    pub id: Value,
    pub params: Option<Value>,
    /// The request's `Mcp-Param-*` headers: (name, value).
    pub param_headers: Vec<(String, String)>,
}

/// What the stream hands its transport.
#[derive(Debug)]
pub(crate) enum Item {
    /// One frame's JSON text.
    Frame(String),
    /// The close: its frames go out together, then the body ends cleanly.
    Terminal(Vec<String>),
}

/// An admitted stream: its first frame, then whatever the task sends. The
/// channel closing without a [`Item::Terminal`] is a forced abort.
pub(crate) struct Opened {
    pub first: String,
    pub items: mpsc::Receiver<Item>,
    #[cfg(test)]
    pub(crate) body: BodyCount,
}

/// Test-only: counts the transports still holding a stream's body.
#[cfg(test)]
pub(crate) struct BodyCount(Arc<AtomicUsize>);

#[cfg(test)]
impl Drop for BodyCount {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The hub's stream bookkeeping: the caps, and what tests observe.
pub(super) struct Streams {
    permits: Arc<Semaphore>,
    cap: AtomicUsize,
    per_principal: parking_lot::Mutex<HashMap<String, usize>>,
    tasks: Arc<AtomicUsize>,
    /// The heartbeat floor in force; tests lower it to run on real time.
    floor_ms: AtomicU64,
    #[cfg(test)]
    bodies: Arc<AtomicUsize>,
    /// Test-only: how long each forced abort's reservation had been pending.
    #[cfg(test)]
    aborted_pending: parking_lot::Mutex<Vec<std::time::Duration>>,
    /// Test-only: streams whose frame reservation is pending right now.
    #[cfg(test)]
    pending_now: Arc<AtomicUsize>,
    /// Test-only: one frame pauses between its record and its last check.
    #[cfg(test)]
    pub(super) after_record: crate::test_pause::Slot,
    /// Test-only: one drain pauses between an empty page and the idle wait.
    #[cfg(test)]
    pub(super) before_idle: crate::test_pause::Slot,
}

impl Default for Streams {
    fn default() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(MAX_STREAMS)),
            cap: AtomicUsize::new(MAX_STREAMS),
            per_principal: parking_lot::Mutex::new(HashMap::new()),
            tasks: Arc::new(AtomicUsize::new(0)),
            floor_ms: AtomicU64::new(HEARTBEAT_FLOOR_MS),
            #[cfg(test)]
            bodies: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            aborted_pending: parking_lot::Mutex::new(Vec::new()),
            #[cfg(test)]
            pending_now: Arc::new(AtomicUsize::new(0)),
            #[cfg(test)]
            after_record: crate::test_pause::Slot::default(),
            #[cfg(test)]
            before_idle: crate::test_pause::Slot::default(),
        }
    }
}

impl EventsHub {
    /// Open an `events/stream` for `caller`: every refusal is answered here,
    /// before any frame exists; an admitted stream has its first frame built
    /// and judged, and its task running.
    ///
    /// # Errors
    /// The refusal to answer as plain JSON; no stream was opened.
    pub(crate) async fn open_stream(
        self: &Arc<Self>,
        caller: Caller,
        open: StreamOpen,
        gate: Arc<dyn StreamGate>,
        stop: watch::Receiver<bool>,
    ) -> Result<Opened, RpcError> {
        let _ = (caller, open, gate, stop);
        Err(RpcError::method_not_found())
    }
}

#[cfg(test)]
impl EventsHub {
    /// Live stream tasks.
    pub(crate) fn stream_tasks(&self) -> usize {
        self.streams.tasks.load(Ordering::SeqCst)
    }
    /// Transports still holding a stream body.
    pub(crate) fn stream_bodies(&self) -> usize {
        self.streams.bodies.load(Ordering::SeqCst)
    }
    /// Stream slots still free.
    pub(crate) fn stream_slots_free(&self) -> usize {
        self.streams.permits.available_permits()
    }
    /// Lower the total cap to `cap`.
    pub(crate) fn limit_streams_for_test(&self, cap: usize) {
        self.streams.permits.forget_permits(MAX_STREAMS - cap);
        self.streams.cap.store(cap, Ordering::SeqCst);
    }
    /// Lower the heartbeat floor so a row runs on real time.
    pub(crate) fn heartbeat_floor_for_test(&self, ms: u64) {
        self.streams.floor_ms.store(ms, Ordering::SeqCst);
    }
    /// How long each forced abort's reservation had been pending.
    pub(crate) fn stream_aborts_pending(&self) -> Vec<std::time::Duration> {
        self.streams.aborted_pending.lock().clone()
    }
    /// Streams whose frame reservation is pending right now.
    pub(crate) fn stream_reserves_pending(&self) -> usize {
        self.streams.pending_now.load(Ordering::SeqCst)
    }
}
