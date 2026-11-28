// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Two pause points in a backend start, so a row can land an event exactly there: just before the start's refresh
//! (row RACE.2: nothing is awaited between it and the credential flight), and between that refresh's answer and the
//! check that accepts it (row B14). Keyed by the backend's origin, so rows running beside it pass
//! straight through.

use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use tokio::sync::Notify;

/// Where a held start pauses.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    BeforeRefresh,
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

/// The pause just before a start's refresh.
pub(crate) async fn before_refresh(base_url: &str) {
    pause(base_url, Point::BeforeRefresh).await;
}

/// The pause between a start's refresh answering and the check that accepts it.
pub(crate) async fn after_refresh(base_url: &str) {
    pause(base_url, Point::AfterRefresh).await;
}

/// The pause itself: a start of a held backend (its URL is a held origin or one of its paths) at the held point says
/// it arrived and waits. A bare prefix is not enough: origin `http://127.0.0.1:5000` must not hold port 50001's start.
async fn pause(base_url: &str, point: Point) {
    let held = {
        let mut all = HELD.lock();
        let at = all.iter().position(|h| {
            h.point == point
                && base_url
                    .strip_prefix(h.origin.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        at.map(|i| all.remove(i))
    };
    if let Some(held) = held {
        held.reached.notify_one();
        held.release.notified().await;
    }
}
