// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A pause point in a backend start, between its refresh's answer and the check that accepts it, so a row can
//! land a stop exactly there (row B14). Keyed by the backend's origin, so rows running beside it pass
//! straight through.

use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use tokio::sync::Notify;

/// One held start: told when it reaches the pause, then waits for its release.
struct Held {
    origin: String,
    reached: Arc<Notify>,
    release: Arc<Notify>,
}

static HELD: LazyLock<Mutex<Vec<Held>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// Hold the next start of the backend at `origin` at the pause. Returns (reached, release).
pub(crate) fn hold(origin: &str) -> (Arc<Notify>, Arc<Notify>) {
    let (reached, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    HELD.lock().push(Held {
        origin: origin.to_owned(),
        reached: Arc::clone(&reached),
        release: Arc::clone(&release),
    });
    (reached, release)
}

/// The pause itself: a start of a held backend (its URL begins with a held origin) says it arrived and waits.
pub(crate) async fn after_refresh(base_url: &str) {
    let held = {
        let mut all = HELD.lock();
        let at = all.iter().position(|h| base_url.starts_with(&h.origin));
        at.map(|i| all.remove(i))
    };
    if let Some(held) = held {
        held.reached.notify_one();
        held.release.notified().await;
    }
}
