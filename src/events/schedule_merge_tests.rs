// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Tick state merges from the directory before the first write: a timer
//! stopped while the directory was unavailable stays stopped through it.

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

/// The stored floor of a timer stopped while the directory was unavailable
/// is not merged back: restarted, it ticks as a fresh timer does.
#[tokio::test]
async fn a_timer_stopped_while_unavailable_stays_stopped_through_the_merge() {
    // Root searches a 0000 directory anyway, so the outage cannot be staged.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().expect("root");
    let hub: Arc<EventsHub> =
        EventsHub::open(&crate::config::EventsConfig::default(), root.path()).expect("hub");
    let mut events = hub.runtime.intake.lock().take().expect("intake");
    let parent = root.path().join("p");
    std::fs::create_dir(&parent).expect("parent");
    let state = parent.join("schedule");
    let args = json!({"cron": "*/5 * * * *", "label": "standup"});
    let first = ScheduleSource::new(&hub, state.clone());
    start(&first, &args).await;
    first.tick_at(at(10, 0));
    assert!(events.try_recv().is_ok(), "the first run ticked");
    let source = ScheduleSource::new(&hub, state);
    let key = start(&source, &args).await;
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).expect("lock");
    source.on_last_subscriber(&key).await;
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).expect("unlock");
    start(&source, &args).await;
    source.tick_at(at(10, 0));
    assert!(
        events.try_recv().is_ok(),
        "the restarted timer ticks: its stopped floor was not merged back"
    );
}
