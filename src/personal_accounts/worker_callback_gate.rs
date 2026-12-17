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
