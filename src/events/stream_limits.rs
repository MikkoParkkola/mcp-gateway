// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! What bounds every wait of an `events/stream` task: the reader going away,
//! a stop, the credential's end, the hourly recycle and the write deadline.

use std::future::Future;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::stream::Item;

/// A stream is recycled hourly, as the upstream listen stream is: the
/// client reconnects with its cursor.
pub(super) const MAX_AGE: Duration = Duration::from_secs(3600);

/// Why a stream closes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reason {
    /// Access was withdrawn.
    Revoked,
    /// The credential reached its own end.
    Expired,
    /// The type left the catalogue.
    Removed,
    /// The type's schema changed in place; which one.
    Schema(&'static str),
    /// The judge withheld a frame the stream cannot do without.
    Blocked,
    /// A stop, or the hourly recycle.
    Graceful,
}

/// How a wait ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Exit {
    /// The reader went away: return at once, nothing to write.
    Gone,
    /// Close with this reason.
    Close(Reason),
    /// The reader took nothing through the write deadline: drop it.
    Abort,
}

/// The clocks of one stream.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    /// The granted heartbeat interval.
    pub interval: Duration,
    /// When the credential ends, if it does.
    pub expires: Option<Instant>,
    /// The hourly recycle.
    pub recycle: Instant,
    /// When the last frame went out: heartbeats and the write deadline run
    /// from it.
    pub last_send: Instant,
}

impl Limits {
    /// A reader that takes nothing for three intervals is gone.
    pub(super) fn write_deadline(&self) -> Instant {
        self.last_send + self.interval * 3
    }

    /// When the next heartbeat is due.
    pub(super) fn next_beat(&self) -> Instant {
        self.last_send + self.interval
    }

    /// The reason the hard deadlines give now, expiry first.
    /// MUTANT B2 (proof only, never merged): the recycle is judged first.
    pub(super) fn due(&self, now: Instant) -> Option<Reason> {
        if now >= self.recycle {
            Some(Reason::Graceful)
        } else if self.expires.is_some_and(|at| now >= at) {
            Some(Reason::Expired)
        } else {
            None
        }
    }
}

async fn until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Run `wait` unless the stream must end first. `write_bound` is whether the
/// wait is for the reader (a reservation, a frame being judged for it), so
/// the write deadline bounds it.
pub(super) async fn race<T>(
    limits: &Limits,
    tx: &mpsc::Sender<Item>,
    stop: &mut watch::Receiver<bool>,
    write_bound: bool,
    wait: impl Future<Output = T>,
) -> Result<T, Exit> {
    let write_deadline = write_bound.then(|| limits.write_deadline());
    tokio::select! {
        biased;
        () = tx.closed() => Err(Exit::Gone),
        // MUTANT B1 (proof only, never merged): the recycle is judged before
        // the credential's end.
        () = tokio::time::sleep_until(limits.recycle) => Err(Exit::Close(Reason::Graceful)),
        () = until(limits.expires) => Err(Exit::Close(Reason::Expired)),
        _ = stop.wait_for(|stopped| *stopped) => Err(Exit::Close(Reason::Graceful)),
        () = until(write_deadline) => Err(Exit::Abort),
        done = wait => Ok(done),
    }
}

/// Run `wait` inside the close: only the reader going away and the write
/// deadline end it early, so a close is never entered twice.
pub(super) async fn race_close<T>(
    limits: &Limits,
    tx: &mpsc::Sender<Item>,
    wait: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = tx.closed() => None,
        () = tokio::time::sleep_until(limits.write_deadline()) => None,
        done = wait => Some(done),
    }
}
