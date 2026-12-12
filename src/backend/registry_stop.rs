// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A gateway stop under one deadline: [`BackendRegistry::stop_all_by`] and
//! the stop deadline every backend the registry builds shares.

use std::sync::Arc;

use tracing::{debug, warn};

use super::{Backend, BackendRegistry};

/// When a backend stop hands every live stdio tree to the reaper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Handover {
    /// At the stage's entry, before any backend's stop waits for its locks, so
    /// a held restart lock cannot eat the trees' graceful phases (the HTTP stop).
    AtEntry,
    /// Only once the stop is hurried: the stdio stop, whose hurry lane owns the
    /// handover.
    WhenHurried,
}

impl BackendRegistry {
    /// The stop deadline this registry's backends share, for backends built
    /// outside it (the capability executor's MCP children).
    pub(crate) fn stop_deadline(&self) -> Arc<crate::transport::StopDeadline> {
        Arc::clone(&self.stop_deadline)
    }

    /// Hand every live tree to the reaper without waiting for lifecycle locks,
    /// each planned to end by `deadline`: the registry's and, through the
    /// deadline's participant, those of backends built outside it.
    pub(crate) fn hand_over_now(&self, deadline: tokio::time::Instant) {
        self.stop_deadline.run_participant(deadline);
        // Each backend reads what is left at its own handover: a slow scan of
        // one tree is not charged to the next twice.
        let started = std::time::Instant::now();
        let backends = self.latch_and_snapshot();
        for backend in &backends {
            backend.hand_over_now(deadline);
        }
        // The handover runs on the stop's thread; its cost is the stage's.
        debug!(
            backends = backends.len(),
            elapsed_ms = started.elapsed().as_millis(),
            "handed every live stdio tree to the reaper"
        );
    }

    /// [`Self::stop_all`], planned to end by `deadline`: the deadline is set
    /// first, so a stdio tree already in its exit waits is cut to it too, and
    /// each close plans its own waits to fit.
    ///
    /// However the stop ends (finished, timed out by the caller, or dropped),
    /// every backend's tree not yet handed to the reaper is then killed at
    /// once, so none is left running behind the parent. A tree already
    /// handed over is in the reaper's hands, cut to `deadline`.
    ///
    /// With [`Handover::AtEntry`] every live tree goes to the reaper before
    /// any backend's stop waits for its locks, so a restart holding one
    /// cannot eat the trees' graceful phases; with [`Handover::WhenHurried`]
    /// only a hurried stop does that.
    pub(crate) async fn stop_all_by(&self, deadline: tokio::time::Instant, handover: Handover) {
        // Published first: a tree's waits are cut to it from its first step.
        self.stop_deadline.move_earlier(deadline.into_std());
        if handover == Handover::AtEntry || self.stop_deadline.is_hurried() {
            self.hand_over_now(deadline);
        } else {
            // The registry's own handover waits for the hurry, but the
            // participant's backends hold no lifecycle lock that would make
            // that wait matter: they are handed over now, in both modes.
            self.stop_deadline.run_participant(deadline);
        }
        // The backends to retire are the ones the stop latched and took, in
        // one hold: a reload registering after this is refused, never stopped
        // without being retired.
        let backends = self.latch_and_snapshot();
        let sweep = RetireOnDrop(backends.clone());
        #[cfg(test)]
        seam::after_sweep();
        // The stage's last moments are the return's: the kill at the return,
        // the wait for handovers in flight and the final pass.
        let return_at = crate::transport::StopDeadline::return_at(deadline);
        let stop = crate::transport::within_stop_deadline(deadline, Self::stop_each(backends));
        // Bounded by the return as a whole: a backend waiting on a restart's
        // lifecycle lock cannot outrun the stage. What it leaves running is
        // retired below.
        if tokio::time::timeout_at(return_at, stop).await.is_err() {
            warn!(
                "backend stop did not finish by its return point, one reserve before its deadline; the kill at the return follows"
            );
        }
        // Trees handed over gracefully before this stop (an idle close, a
        // restart) are cut to `deadline` by the reaper; wait for their kills.
        self.stop_deadline.wait_handed(return_at).await;
        // The return begins: every wait is cut to now, and one snapshot
        // budget is fixed, ending one minimum phase after the return point (K
        // and the final pass keep one each after it). Each
        // tree retired below (or handed over by a release racing it) publishes
        // its ending, then records its members while that budget lasts and does
        // nothing more; a tree reached after it is only published, flagged as
        // having no members on record.
        self.stop_deadline.begin_return(deadline);
        sweep.retire();
        // K: each published tree not yet signalled or reaped gets the gated
        // group kill, and every recorded member goes through the identity
        // gate. The reaper's later steps freeze and sweep what is left, and
        // reap.
        #[cfg(unix)]
        self.stop_deadline.end_at_return(deadline).await;
        self.stop_deadline.wait_handed(deadline).await;
    }
}

/// Retires each backend when dropped: the last word of a stop, whichever way
/// it ended (see [`BackendRegistry::stop_all_by`]).
struct RetireOnDrop(Vec<Arc<Backend>>);

impl RetireOnDrop {
    /// Retire every backend now; the drop retires them again, which finds
    /// nothing left.
    fn retire(&self) {
        for backend in &self.0 {
            backend.retire_now();
        }
    }
}

impl Drop for RetireOnDrop {
    fn drop(&mut self) {
        self.retire();
    }
}

/// Test-only hook right after the stop takes the backends it will retire,
/// for the row that registers a backend in that window. Thread-local: its
/// rows run on the default current-thread runtime.
#[cfg(test)]
pub(in crate::backend) mod seam {
    use std::cell::RefCell;

    thread_local! {
        static AFTER_SWEEP: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    }

    /// Run `hook` once, the next time a stop on this thread has taken them.
    /// Unix-only, like the only row that arms it.
    #[cfg(unix)]
    pub(in crate::backend) fn after_sweep_runs(hook: impl FnOnce() + 'static) {
        AFTER_SWEEP.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(super) fn after_sweep() {
        if let Some(hook) = AFTER_SWEEP.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
    }
}
