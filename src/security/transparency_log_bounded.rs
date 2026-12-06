// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! F20: a bounded audit append for async callers.
//!
//! A blocked `write(2)` cannot be cancelled, and the thread doing it holds
//! the chain lock until the kernel returns. So the bound works around the
//! lock rather than through it: the append runs on the blocking pool, never
//! on a runtime worker; a one-permit semaphore keeps at most one blocking
//! thread parked on a stuck write; a timeout marks the log `stalled`, which
//! fail-closed callers then refuse at once; the stuck write clears it when
//! it finally returns (UPGRADING item 50).

use std::io;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::time::Duration;

use super::TransparencyLogger;

/// Bound on waiting for the append permit, and, separately, on the write
/// itself. Above the 2 s probe bound because a normal append may include a
/// D6 rotation (fsyncs plus a 1 MiB reserve write).
pub(crate) const AUDIT_APPEND_TIMEOUT: Duration = Duration::from_secs(5);

/// Stall bookkeeping, a leaf lock never held across I/O.
#[derive(Default)]
pub(crate) struct StallState {
    next_gen: u64,
    in_flight: Option<u64>,
    stalled: bool,
}

/// Per-logger F20 state.
pub(crate) struct Bound {
    permit: Arc<tokio::sync::Semaphore>,
    state: std::sync::Mutex<StallState>,
    /// Blocking closures started, for the one-thread-parked rows.
    #[cfg(test)]
    pub(crate) closures_entered: std::sync::atomic::AtomicUsize,
    /// Appends refused at once because the log was stalled (D3-a).
    #[cfg(test)]
    pub(crate) refused_under_stall: std::sync::atomic::AtomicUsize,
    /// Appends that reached the permit wait (MIK-7912).
    #[cfg(test)]
    pub(crate) permit_waits: std::sync::atomic::AtomicUsize,
    /// Answers given because of a stall: a timed-out append, or a call or
    /// append refused while stalled (MIK-8171).
    #[cfg(test)]
    pub(crate) stall_answers: std::sync::atomic::AtomicUsize,
    /// D3-a R4: one-shot fault for the next append of this `kind`.
    #[cfg(test)]
    pub(crate) fail_next_kind: std::sync::Mutex<Option<String>>,
    /// [`AUDIT_APPEND_TIMEOUT`]; tests shorten it.
    pub(crate) limit: std::sync::Mutex<Duration>,
    /// Runs once when a timeout is noticed, before the stall lock is taken.
    #[cfg(test)]
    pub(crate) before_mark: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Notified when a write clears its generation, so a test waits for the
    /// clear itself rather than polling for it (MIK-8294).
    #[cfg(test)]
    cleared: std::sync::Condvar,
    /// MIK-8202 P4a R6: the blocking closure reads a clock before 1970 on
    /// its own thread (a per-thread override cannot reach it from a test).
    #[cfg(test)]
    blocking_clock_before_epoch: std::sync::atomic::AtomicBool,
}

impl Default for Bound {
    fn default() -> Self {
        Self {
            permit: Arc::new(tokio::sync::Semaphore::new(1)),
            state: std::sync::Mutex::new(StallState::default()),
            #[cfg(test)]
            closures_entered: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            refused_under_stall: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            permit_waits: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            stall_answers: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            fail_next_kind: std::sync::Mutex::new(None),
            limit: std::sync::Mutex::new(AUDIT_APPEND_TIMEOUT),
            #[cfg(test)]
            before_mark: std::sync::Mutex::new(None),
            #[cfg(test)]
            cleared: std::sync::Condvar::new(),
            #[cfg(test)]
            blocking_clock_before_epoch: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// How far a bounded append got.
pub(super) enum Dispatch<T> {
    /// No task exists: the log was stalled or the permit was not taken.
    NotStarted(io::Error),
    /// The task ran to its end; its result.
    Joined(T),
    /// The task was dispatched and its end is not confirmed.
    Unconfirmed(io::Error),
}

fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "audit append timed out: the log is stalled",
    )
}

impl TransparencyLogger {
    fn append_timeout(&self) -> Duration {
        self.bound.limit.lock().map_or(AUDIT_APPEND_TIMEOUT, |l| *l)
    }

    /// Whether a timed-out append is still stuck in the kernel.
    #[must_use]
    pub(crate) fn is_stalled(&self) -> bool {
        self.bound.state.lock().is_ok_and(|s| s.stalled)
    }

    /// Run `op` (one append) on the blocking pool, bounded twice by
    /// [`AUDIT_APPEND_TIMEOUT`]: once waiting for the single permit, once
    /// for the write. While the log is stalled it refuses at once, with no
    /// wait and no thread.
    ///
    /// # Errors
    ///
    /// The append's own error, or `ErrorKind::TimedOut` when either bound
    /// expires (the log is then marked stalled).
    pub(crate) async fn append_bounded<T, F>(self: &Arc<Self>, op: F) -> io::Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&TransparencyLogger) -> io::Result<T> + Send + 'static,
    {
        self.append_bounded_within(None, op).await
    }

    /// [`Self::append_bounded`] with an optional tighter `cap` on both bounds.
    /// The cap is one deadline shared by the permit wait and the write. A
    /// caller that wants a tighter bound passes it here rather than wrapping
    /// the future in its own timeout: dropping the future would skip the stall
    /// bookkeeping and the timeout metric (#2252).
    pub(crate) async fn append_bounded_within<T, F>(
        self: &Arc<Self>,
        cap: Option<Duration>,
        op: F,
    ) -> io::Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&TransparencyLogger) -> io::Result<T> + Send + 'static,
    {
        match self.dispatch_bounded(cap, op).await {
            Dispatch::Joined(result) => result,
            Dispatch::NotStarted(e) | Dispatch::Unconfirmed(e) => Err(e),
        }
    }

    /// Run `op` on the blocking pool under both F20 bounds, and say how far
    /// it got: never started (the permit was not taken, so no task exists),
    /// joined with its result, or dispatched and not confirmed (the task may
    /// still run: a bound expired, or it failed to join).
    pub(super) async fn dispatch_bounded<T, F>(
        self: &Arc<Self>,
        cap: Option<Duration>,
        op: F,
    ) -> Dispatch<T>
    where
        T: Send + 'static,
        F: FnOnce(&TransparencyLogger) -> T + Send + 'static,
    {
        // While stalled every append is refused at once, with no wait and no
        // thread; a best-effort caller logs it and serves anyway.
        if self.is_stalled() {
            #[cfg(test)]
            {
                self.bound
                    .refused_under_stall
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.bound
                    .stall_answers
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            return Dispatch::NotStarted(timed_out());
        }
        let limit = cap.map_or(self.append_timeout(), |c| c.min(self.append_timeout()));
        let started = tokio::time::Instant::now();
        // The write this caller queues behind, if any: a permit wait that
        // times out marks the log stalled only if that same write is still in
        // the kernel, not a fresh one that took the permit at the boundary.
        let queued_behind = self.bound.state.lock().ok().and_then(|s| s.in_flight);
        #[cfg(test)]
        self.bound.permit_waits.fetch_add(1, Ordering::SeqCst);
        let permit =
            match tokio::time::timeout(limit, Arc::clone(&self.bound.permit).acquire_owned()).await
            {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => {
                    return Dispatch::NotStarted(io::Error::other("audit append permit closed"));
                }
                Err(_) => return Dispatch::NotStarted(self.mark_stalled(queued_behind)),
            };
        let generation = {
            let Ok(mut s) = self.bound.state.lock() else {
                return Dispatch::NotStarted(io::Error::other("stall lock"));
            };
            s.next_gen += 1;
            s.in_flight = Some(s.next_gen);
            s.next_gen
        };
        let logger = Arc::clone(self);
        let task = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            logger.bound.closures_entered.fetch_add(1, Ordering::AcqRel);
            // Installed on this blocking thread and held across `op`'s read;
            // dropped with the closure, so the pooled thread reads the real
            // clock again.
            #[cfg(test)]
            let _dark = logger
                .bound
                .blocking_clock_before_epoch
                .load(Ordering::Acquire)
                .then(crate::clock::test_clock::before_epoch);
            let result = op(&logger);
            // Record first, then clear the stall, then free the permit, so a
            // caller that sees the log unstalled also sees this result.
            if let Ok(mut s) = logger.bound.state.lock()
                && s.in_flight == Some(generation)
            {
                s.in_flight = None;
                s.stalled = false;
                #[cfg(test)]
                logger.bound.cleared.notify_all();
            }
            drop(permit);
            result
        });
        // A capped caller gets one deadline across the permit wait and the
        // write; an uncapped one keeps the two full bounds (F20).
        let write_limit = if cap.is_some() {
            limit.saturating_sub(started.elapsed())
        } else {
            limit
        };
        match tokio::time::timeout(write_limit, task).await {
            Ok(Ok(result)) => Dispatch::Joined(result),
            Ok(Err(join)) => Dispatch::Unconfirmed(io::Error::other(format!(
                "audit append task failed: {join}"
            ))),
            Err(_) => Dispatch::Unconfirmed(self.mark_stalled(Some(generation))),
        }
    }

    /// Mark the log stalled, but only while `generation` is still in the
    /// kernel: a write that finished in the window since the timeout has
    /// already cleared `in_flight`, so the flag cannot stick (F20 r3).
    fn mark_stalled(&self, generation: Option<u64>) -> io::Error {
        #[cfg(test)]
        self.bound.stall_answers.fetch_add(1, Ordering::SeqCst);
        #[cfg(test)]
        {
            let hook = self.bound.before_mark.lock().expect("hook lock").take();
            if let Some(f) = hook {
                f();
            }
        }
        telemetry_metrics::counter!("mcp_audit_append_timeouts_total").increment(1);
        if let Ok(mut s) = self.bound.state.lock()
            && generation.is_some()
            && s.in_flight == generation
        {
            s.stalled = true;
            drop(s);
            tracing::error!("audit append timed out; the audit log is stalled");
        }
        timed_out()
    }
}

#[cfg(test)]
impl TransparencyLogger {
    /// Close the append permit, as a logger shutting down would.
    pub(crate) fn close_append_permit_for_test(&self) {
        self.bound.permit.close();
    }

    /// Take the one append permit, as an append in progress holds it.
    pub(crate) async fn hold_append_permit_for_test(&self) -> tokio::sync::OwnedSemaphorePermit {
        Arc::clone(&self.bound.permit)
            .acquire_owned()
            .await
            .expect("permit open")
    }

    /// Test seam for callers outside this module: bound every append at
    /// `limit`, and block the next write until the returned barrier is
    /// released or dropped (a write stuck in the kernel).
    pub(crate) fn stall_next_write_for_test(
        &self,
        limit: Duration,
    ) -> super::rotation::StallRelease {
        *self.bound.limit.lock().expect("limit lock") = limit;
        let b = Arc::new(super::rotation::StallGate::default());
        *self.hooks.stall.lock().expect("stall lock") = Some(Arc::clone(&b));
        super::rotation::StallRelease(b)
    }

    /// On a stalled log, bound every append past the stall gate's hang
    /// guard. A call that queued on the permit would then outlast the held
    /// write, which clears the stall; one refused at once leaves it stalled.
    pub(crate) fn lift_append_bound_for_test(&self) {
        assert!(self.is_stalled(), "lift the bound only while stalled");
        *self.bound.limit.lock().expect("limit lock") = super::rotation::StallGate::DEADLINE * 2;
    }

    /// Bound every append at `limit` on a log that is not stalled: a fixture
    /// on a loaded runner lifts the production bound so a slow rotation is
    /// not reported as a stall. Its only caller is the key lookup fixture;
    /// a build of only some test parts allows it unused (`tp_partial`).
    #[cfg(feature = "webui")]
    pub(crate) fn set_append_limit_for_test(&self, limit: Duration) {
        *self.bound.limit.lock().expect("limit lock") = limit;
    }

    /// The bound every append currently waits under.
    #[cfg(feature = "webui")]
    pub(crate) fn append_limit_for_test(&self) -> Duration {
        *self.bound.limit.lock().expect("limit lock")
    }

    /// Answers given because of a stall so far (MIK-8171).
    pub(crate) fn stall_answers_for_test(&self) -> usize {
        self.bound.stall_answers.load(Ordering::SeqCst)
    }

    /// Appends that reached the permit wait: a test holding the permit with a
    /// stalled write sees a later append queue behind it (MIK-7912).
    pub(crate) fn permit_waits_for_test(&self) -> usize {
        self.bound.permit_waits.load(Ordering::SeqCst)
    }

    /// Whether a write's generation is still in the kernel. Its callers are
    /// all `firewall` test modules; others drain with `release_and_drain`.
    #[cfg(feature = "firewall")]
    pub(crate) fn write_in_flight_for_test(&self) -> bool {
        self.bound
            .state
            .lock()
            .expect("stall lock")
            .in_flight
            .is_some()
    }

    /// Block until no write is in the kernel, for at most `bound`; false when
    /// the bound passed first. Woken by the write's own clear, which runs on
    /// tokio's blocking pool, so this never needs the thread it blocks.
    pub(crate) fn wait_write_cleared_for_test(&self, bound: Duration) -> bool {
        let state = self.bound.state.lock().expect("stall lock");
        let (state, _) = self
            .bound
            .cleared
            .wait_timeout_while(state, bound, |s| s.in_flight.is_some())
            .expect("stall lock");
        state.in_flight.is_none()
    }

    /// Release a stalled write and wait, on the blocking pool, until it has
    /// finished, failing the test past `HANG_BOUND`. A test whose log lives
    /// in a temporary directory calls this before that directory drops: a
    /// released write still running then rewrites `.hwm` (and the record)
    /// mid-removal, and the directory stays behind.
    pub(crate) async fn release_and_drain(self: &Arc<Self>, gate: super::rotation::StallRelease) {
        gate.release();
        drop(gate);
        let log = Arc::clone(self);
        let cleared = tokio::task::spawn_blocking(move || {
            log.wait_write_cleared_for_test(crate::test_wait::HANG_BOUND)
        })
        .await
        .expect("the wait does not panic");
        assert!(cleared, "the released audit write finished");
    }
}

#[cfg(test)]
impl TransparencyLogger {
    /// Instance-local one-shot I/O fault for the next append whose `kind`
    /// field equals `kind`; other appends pass (D3-a R4). A record without a
    /// `kind` is named by its `event`, and a routed record by its `route` (a
    /// `task_settlement`).
    pub(crate) fn fail_next_append_of_kind_for_test(&self, kind: &str) {
        *self.bound.fail_next_kind.lock().expect("fault lock") = Some(kind.to_string());
    }

    /// Bounded appends refused at once because the log was stalled (D3-a):
    /// lets a cell prove a spawned write took the bounded path.
    pub(crate) fn refused_under_stall_for_test(&self) -> usize {
        self.bound.refused_under_stall.load(Ordering::SeqCst)
    }

    /// MIK-8202 P4a R6: while `on`, each bounded append's blocking closure
    /// reads a clock before 1970 on its own thread.
    pub(crate) fn set_blocking_clock_before_epoch_for_test(&self, on: bool) {
        self.bound
            .blocking_clock_before_epoch
            .store(on, Ordering::Release);
    }

    /// Whether an injected fault fails this append: the kind-scoped one-shot,
    /// the instance one-shot, or the persistent fault.
    pub(super) fn injected_fault(
        &self,
        fields: &serde_json::Map<String, serde_json::Value>,
    ) -> bool {
        // A record without a `kind` is named by its `event` (a `tenant_read`),
        // and a routed record without either by its `route`.
        let kind = fields
            .get("kind")
            .or_else(|| fields.get("event"))
            .or_else(|| fields.get("route"))
            .and_then(serde_json::Value::as_str);
        let mut armed = self.bound.fail_next_kind.lock().expect("fault lock");
        let kind_hit = kind.is_some() && armed.as_deref() == kind && armed.take().is_some();
        drop(armed);
        kind_hit
            || self.fail_next_append.swap(false, Ordering::AcqRel)
            || self.fail_appends.load(Ordering::Acquire)
    }
}
