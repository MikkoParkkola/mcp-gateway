// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! `events/stream`: one long-lived reader of a type's occurrence tap, as the
//! frames its transport writes. The transport owns the response; this owns
//! everything else: admission, the caps, the clocks and the close.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use serde_json::Value;
use tokio::sync::{Semaphore, mpsc};

use super::EventsHub;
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
    /// Whether the judge would let this reader have `frame`: the verdict
    /// alone, nothing recorded and nothing committed.
    async fn admits(&self, frame: Value, hidden: Option<ReadAttribution>) -> bool;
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
    /// The stream's place under the caps. The response body takes it
    /// ([`Opened::take_place`]) and holds it for as long as the body lives.
    pub(super) place: Option<Place>,
    /// Test-only: counted until the transport drops the body.
    #[cfg(test)]
    pub(crate) _body: BodyCount,
}

impl Opened {
    /// The hold on the stream's place, for the body to keep.
    pub(crate) fn take_place(&mut self) -> Option<Place> {
        self.place.take()
    }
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
    /// Test-only: one event frame pauses after its last check and before it
    /// asks for the rings lock, the wait the commit's own deadline check covers.
    #[cfg(test)]
    pub(super) before_commit: crate::test_pause::Slot,
    /// Test-only: one release stops just before the permit goes back.
    #[cfg(test)]
    pub(super) in_release: crate::test_pause::Slot,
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
            #[cfg(test)]
            before_commit: crate::test_pause::Slot::default(),
            #[cfg(test)]
            in_release: crate::test_pause::Slot::default(),
        }
    }
}

/// What one admitted stream holds under both caps: a total permit, and (by
/// its principal) a place in that principal's count. Shared by the stream's
/// two [`Place`]s.
struct Cell {
    permit: parking_lot::Mutex<Option<tokio::sync::OwnedSemaphorePermit>>,
    hub: std::sync::Weak<EventsHub>,
    principal: String,
    /// Set by the task before it gives the place back at its deadline: the
    /// stream is over, and the body hands over nothing more.
    reclaimed: AtomicBool,
}

/// Who holds a [`Place`].
enum Holder {
    /// The response body: it gives the place back when it is dropped or ends.
    Body,
    /// The stream task: it gives the place back only by asking, at its write
    /// deadline, for a body nobody polls.
    Task,
}

/// A stream's place under the caps, held by two parties: its response body
/// and its task. Whoever lets go first gives it back, once.
pub(crate) struct Place {
    cell: Arc<Cell>,
    holder: Holder,
}

impl Place {
    /// Whether the task has given this stream's place back at its deadline.
    /// The latch becomes visible before the release completes (the task sets
    /// it first), so it says "this body is over", not "the capacity is free".
    /// The response body checks it before each frame it hands over.
    pub(crate) fn reclaimed(&self) -> bool {
        self.cell.reclaimed.load(Ordering::SeqCst)
    }

    /// The task gives the place back at its deadline: the latch first, so the
    /// body stops handing over frames, then the place itself.
    pub(super) fn reclaim(&self) {
        self.cell.reclaimed.store(true, Ordering::SeqCst);
        self.release();
    }

    /// Give the place back: the count and the permit together, under the one
    /// lock openers take, so none sees one without the other. Later calls,
    /// from either holder, do nothing.
    pub(super) fn release(&self) {
        let Some(hub) = self.cell.hub.upgrade() else {
            return;
        };
        let mut counts = hub.streams.per_principal.lock();
        let Some(permit) = self.cell.permit.lock().take() else {
            return;
        };
        if let Some(count) = counts.get_mut(&self.cell.principal) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.cell.principal);
            }
        }
        #[cfg(test)]
        hub.streams.in_release.pause_on_thread();
        drop(permit);
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        match self.holder {
            Holder::Body => self.release(),
            Holder::Task => {}
        }
    }
}
/// A running stream task, counted while it lives.
pub(super) struct TaskCount(Arc<AtomicUsize>);

impl Drop for TaskCount {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Streams {
    /// The heartbeat floor in force.
    pub(super) fn floor_ms(&self) -> u64 {
        self.floor_ms.load(Ordering::SeqCst)
    }

    /// Take one stream slot for `principal`, under its own cap and the
    /// total. Both are taken or neither: the count is raised under its lock
    /// only once the permit is held. Hands out the body's place, the task's
    /// place (for its write deadline) and the task's count.
    pub(super) fn admit(
        &self,
        hub: &Arc<EventsHub>,
        principal: &str,
        per_principal: usize,
    ) -> Result<(Place, Place, TaskCount), RpcError> {
        let mut counts = self.per_principal.lock();
        let mine = counts.get(principal).copied().unwrap_or(0);
        if mine >= per_principal {
            return Err(RpcError::exhausted("streams", Some(per_principal)));
        }
        let total = self.cap.load(Ordering::SeqCst);
        let permit = Arc::clone(&self.permits)
            .try_acquire_owned()
            .map_err(|_| RpcError::exhausted("streams", Some(total)))?;
        *counts.entry(principal.to_owned()).or_insert(0) += 1;
        self.tasks.fetch_add(1, Ordering::SeqCst);
        let cell = Arc::new(Cell {
            permit: parking_lot::Mutex::new(Some(permit)),
            hub: Arc::downgrade(hub),
            principal: principal.to_owned(),
            reclaimed: AtomicBool::new(false),
        });
        Ok((
            Place {
                cell: Arc::clone(&cell),
                holder: Holder::Body,
            },
            Place {
                cell,
                holder: Holder::Task,
            },
            TaskCount(Arc::clone(&self.tasks)),
        ))
    }

    /// Test-only: count one more transport holding a stream body.
    #[cfg(test)]
    pub(super) fn body(&self) -> BodyCount {
        self.bodies.fetch_add(1, Ordering::SeqCst);
        BodyCount(Arc::clone(&self.bodies))
    }
}

/// Test-only: marks one reservation as pending for as long as it lives.
#[cfg(test)]
pub(super) struct Pending(Arc<AtomicUsize>);

#[cfg(test)]
impl Pending {
    pub(super) fn start(hub: &EventsHub) -> Self {
        hub.streams.pending_now.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(&hub.streams.pending_now))
    }
}

#[cfg(test)]
impl Drop for Pending {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
impl EventsHub {
    /// A forced abort, and how long after the last frame.
    pub(super) fn note_abort(&self, since_last_send: std::time::Duration) {
        self.streams.aborted_pending.lock().push(since_last_send);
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
    /// Whether some thread holds the lock openers and releases take.
    pub(crate) fn stream_openers_locked(&self) -> bool {
        self.streams.per_principal.is_locked()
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
