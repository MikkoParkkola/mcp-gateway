// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The schedule source writes its warnings only after the tick-state lock is
//! released.

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;

use chrono::{DateTime, TimeZone as _, Utc};
use serde_json::json;

use super::super::{EventSource, EventsHub};
use super::{NAME, ScheduleSource};

fn at(hour: u32, minute: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 10, 6, hour, minute, 0)
        .single()
        .expect("time")
}

async fn start(source: &ScheduleSource, arguments: &serde_json::Value) -> String {
    let now = crate::clock::utc_now().expect("clock");
    let key = source.lifecycle_key("p", NAME, arguments, now);
    source
        .on_first_subscriber(&key, "p", NAME, arguments)
        .await
        .expect("started");
    key
}

/// Notes, at every log event, whether `locked` says a lock is held.
struct LockProbe<F> {
    locked: F,
    notes: Arc<parking_lot::Mutex<Vec<bool>>>,
}

impl<S, F> tracing_subscriber::Layer<S> for LockProbe<F>
where
    S: tracing::Subscriber,
    F: Fn() -> bool + Send + Sync + 'static,
{
    fn on_event(&self, _: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        self.notes.lock().push((self.locked)());
    }
}

/// Makes its directory 0700 again when dropped, panic included, so a row
/// that locked one leaves nothing the temp dir's cleanup cannot remove.
struct Reopen(std::path::PathBuf);

impl Drop for Reopen {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

/// A warning about the state directory is written after the tick-state
/// lock is released, never while it is held.
#[tokio::test]
async fn a_warning_is_written_with_the_lock_released() {
    use tracing_subscriber::layer::SubscriberExt as _;
    // Root searches a 0000 directory anyway, so the outage cannot be staged.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().expect("root");
    let hub: Arc<EventsHub> =
        EventsHub::open(&crate::config::EventsConfig::default(), root.path()).expect("hub");
    let parent = root.path().join("p");
    std::fs::create_dir(&parent).expect("parent");
    let source = Arc::new(ScheduleSource::new(&hub, parent.join("schedule")));
    start(&source, &json!({"cron": "*/5 * * * *", "label": "standup"})).await;
    let watched = Arc::clone(&source);
    let notes = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let probe = LockProbe {
        locked: move || watched.state.is_locked(),
        notes: Arc::clone(&notes),
    };
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).expect("lock");
    let reopen = Reopen(parent.clone());
    crate::test_log_capture::keep_interest_open();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(probe), || {
        source.tick_at(at(10, 0));
    });
    drop(reopen);
    let notes = notes.lock();
    assert!(!notes.is_empty(), "the unusable directory was warned about");
    assert!(
        notes.iter().all(|held| !held),
        "no warning was written under the lock"
    );
}

