// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The bounded waits of a callback: for the gate, and for the hold after a
//! Google revoke.

use std::time::Duration;

use super::CallbackSerial;

type Mono = tokio::time::Instant;

impl CallbackSerial {
    fn slot(&self) -> std::sync::MutexGuard<'_, Option<Mono>> {
        match self.hold.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Pushes the exchange hold out to `until`; an earlier time changes nothing.
    pub(in super::super) fn extend_hold(&self, until: Mono) {
        let mut slot = self.slot();
        let later = slot.map_or(until, |held| held.max(until));
        *slot = Some(later);
    }

    /// How long a revoke holds exchanges back: the fixed window.
    #[cfg(not(test))]
    #[allow(clippy::unused_self)] // only a test may shorten it
    pub(super) fn window(&self) -> Duration {
        HOLD_WINDOW
    }

    /// Tests may shorten the window so an ordering row need not wait 50 s.
    #[cfg(test)]
    pub(super) fn window(&self) -> Duration {
        let set = *self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        set.unwrap_or(HOLD_WINDOW)
    }

    #[cfg(test)]
    pub(in super::super) fn set_window(&self, window: Duration) {
        let mut held = self
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *held = Some(window);
    }

    /// The longest the revoke calls may run once a hold has begun.
    #[cfg(not(test))]
    #[allow(clippy::unused_self)] // only a test may shorten it
    pub(super) fn cap(&self) -> Duration {
        REVOKE_SEQUENCE_CAP
    }

    /// Tests may shorten the cap so a cut-off row need not wait 20 s.
    #[cfg(test)]
    pub(super) fn cap(&self) -> Duration {
        let set = *self
            .cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        set.unwrap_or(REVOKE_SEQUENCE_CAP)
    }

    #[cfg(test)]
    pub(in super::super) fn set_cap(&self, cap: Duration) {
        let mut held = self
            .cap
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *held = Some(cap);
    }

    /// The hold, if one was ever set; it may be over already.
    pub(super) fn hold_until(&self) -> Option<Mono> {
        *self.slot()
    }

    /// Startup only: turns the persisted unix time, read against the wall
    /// clock, into a monotonic hold. Nothing else reads it again.
    pub(in super::super) fn seed_hold(&self, persisted: Option<u64>, wall: u64) {
        let Some(left) = rebuilt_hold(persisted, wall) else {
            return;
        };
        self.extend_hold(Mono::now() + left);
    }

    /// Startup when the stored hold cannot be read or compared: assume a revoke
    /// may have just been sent and hold one whole window.
    pub(in super::super) fn seed_full_hold(&self) {
        self.extend_hold(Mono::now() + HOLD_WINDOW);
    }
}

/// Longest Google revoke sequence: two token calls at the provider's 10 s
/// request cap each. A call that cannot start inside it is skipped, so the
/// hold always outlasts the sequence.
pub(super) const REVOKE_SEQUENCE_CAP: Duration = Duration::from_secs(20);

/// Time Google may need to make a revoke effective once it has answered. A
/// stated guess: nothing is published and no signal exists to measure it.
const HOLD_AFTER_REVOKE: Duration = Duration::from_secs(30);

/// The longest hold a revoke sets; also the clamp for a stored one at startup.
pub(super) const HOLD_WINDOW: Duration =
    Duration::from_secs(REVOKE_SEQUENCE_CAP.as_secs() + HOLD_AFTER_REVOKE.as_secs());

/// A restart's hold: `stored` is the persisted unix time, `now` the wall clock.
/// Returns the remaining time capped at one window (so a corrupt far-future
/// value cannot park sign-ins), or `None` when it already passed.
pub(super) fn rebuilt_hold(stored: Option<u64>, now: u64) -> Option<Duration> {
    let secs = stored?.saturating_sub(now);
    (secs > 0).then(|| Duration::from_secs(secs).min(HOLD_WINDOW))
}

/// Everything one hold derives from its single time sample.
pub(super) struct HoldPlan {
    /// Unix seconds stored before the revoke, rounded UP so a whole-second
    /// reading can never end it before the live hold.
    pub(super) stored_until: u64,
    /// Monotonic end of the live hold, which sign-ins read.
    pub(super) live_until: Mono,
    /// Monotonic time the revoke calls must be over by. With the real
    /// constants this is 30 s before the hold ends; a test may shorten either.
    pub(super) cutoff: Mono,
}

/// One plan from one sample: `start` is taken before `wall`, so the live hold
/// and the cutoff never begin later than the stored hold.
pub(super) fn plan_hold(wall: u64, start: Mono, window: Duration, cap: Duration) -> HoldPlan {
    HoldPlan {
        stored_until: wall.saturating_add(window.as_secs()).saturating_add(1),
        live_until: start + window,
        cutoff: start + cap,
    }
}

/// Whether any of the revoke budget is left at `now`.
pub(super) fn budget_left(cutoff: Mono, now: Mono) -> bool {
    now < cutoff
}

/// Polls `fut` for up to `limit` (forever when `None`); `None` back = timed out.
pub(super) async fn bounded<T>(
    fut: impl std::future::Future<Output = T>,
    limit: Option<Duration>,
) -> Option<T> {
    let Some(limit) = limit else {
        return Some(fut.await);
    };
    tokio::time::timeout(limit, fut).await.ok()
}

/// Result of queueing for the gate.
pub(super) enum Gate<T> {
    /// Got the turn before the deadline; carry on.
    Proceed(T),
    /// Timed out, or the turn arrived at or after the deadline.
    Expired,
    /// No clock reading, so the deadline cannot be judged.
    ClockLost,
}

/// Turns the queue result into a verdict: `waited` holds the turn if it came,
/// `now` is the reading taken afterwards, `deadline` is the journey end.
pub(super) fn gate_verdict<T>(
    waited: Option<T>,
    now: Option<u64>,
    deadline: Option<u64>,
) -> Gate<T> {
    match (waited, now) {
        (None, _) => Gate::Expired,
        (Some(_), None) => Gate::ClockLost,
        (Some(turn), Some(now)) => match deadline {
            Some(end) if now >= end => Gate::Expired,
            _ => Gate::Proceed(turn),
        },
    }
}
