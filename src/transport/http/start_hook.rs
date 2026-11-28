// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Two points in a backend start a row can wait for: a refresh about to queue on its credential's flight (row RACE.2;
//! a signal only, the refresh does not stop), and a pause between a start's refresh answering and the check that
//! accepts it (row B14). Keyed by the backend's origin, so rows running beside it pass
//! straight through.

use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use tokio::sync::Notify;

/// Where a held start is reported.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    AtFlight,
    AfterRefresh,
}

/// One held start: told when it reaches the pause, then waits for its release.
struct Held {
    origin: String,
    point: Point,
    reached: Arc<Notify>,
    release: Arc<Notify>,
}

static HELD: LazyLock<Mutex<Vec<Held>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// Hold the next start of the backend at `origin` at `point`. Returns (reached, release).
pub(crate) fn hold(origin: &str, point: Point) -> (Arc<Notify>, Arc<Notify>) {
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    HELD.lock().push(Held {
        origin: origin.to_owned(),
        point,
        reached: Arc::clone(&reached),
        release: Arc::clone(&release),
    });
    (reached, release)
}

/// A refresh of the backend at `resource_url` is about to wait for its credential's flight: says so and goes on.
/// Synchronous on purpose: the caller's next step, in the same poll, is the flight's lock, so a row woken by this
/// runs only after that refresh is queued there. That holds on a current-thread runtime, where the woken row waits for
/// the refresh's task to yield; RACE.2 pins that flavor. On a multi-thread runtime it would prove nothing.
pub(crate) fn at_flight(resource_url: &str) {
    if let Some(held) = take(resource_url, Point::AtFlight) {
        held.reached.notify_one();
    }
}

/// The pause between a start's refresh answering and the check that accepts it.
pub(crate) async fn after_refresh(base_url: &str) {
    pause(base_url, Point::AfterRefresh).await;
}

/// The pause itself: a start of a held backend at the held point says it arrived and waits.
async fn pause(base_url: &str, point: Point) {
    if let Some(held) = take(base_url, point) {
        held.reached.notify_one();
        held.release.notified().await;
    }
}

/// The hold for `url` at `point`, removed: `url` is a held origin or one of its paths. A bare prefix is not enough:
/// origin `http://127.0.0.1:5000` must not hold port 50001's start.
fn take(url: &str, point: Point) -> Option<Held> {
    let mut all = HELD.lock();
    let at = all.iter().position(|h| {
        h.point == point
            && url
                .strip_prefix(h.origin.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    at.map(|i| all.remove(i))
}
