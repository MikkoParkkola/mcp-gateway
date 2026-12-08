// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The seen-set merges its stored records before its first write, and only
//! from a load that fully succeeded; capacity holds after the merge.

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tracing_subscriber::layer::SubscriberExt as _;

use super::Seen;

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

/// A warning about the directory is written after the seen-set lock is
/// released, never while it is held.
#[test]
fn a_warning_is_written_with_the_lock_released() {
    // Root searches a 0000 directory anyway, so the outage cannot be staged.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().expect("root");
    let parent = root.path().join("p");
    std::fs::create_dir(&parent).expect("parent");
    let seen = Arc::new(Seen::new(parent.join("seen"), 2));
    let watched = Arc::clone(&seen);
    let notes = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let probe = LockProbe {
        locked: move || watched.state.is_locked(),
        notes: Arc::clone(&notes),
    };
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).expect("lock");
    let reopen = Reopen(parent.clone());
    crate::test_log_capture::keep_interest_open();
    tracing::subscriber::with_default(tracing_subscriber::registry().with(probe), || {
        assert!(seen.first_sighting("r", "a", at(0)));
    });
    drop(reopen);
    let notes = notes.lock();
    assert!(!notes.is_empty(), "the unusable directory was warned about");
    assert!(
        notes.iter().all(|held| !held),
        "no warning was written under the lock"
    );
}

fn at(minute: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000 + minute * 60, 0).expect("time")
}

/// A record its owner cannot read for now (mode 0000: private, so no policy
/// refusal) fails the load rather than being skipped, so the next write
/// does not replace it and a reopen still sees its ids.
#[test]
fn an_own_record_unreadable_for_now_is_retried_not_overwritten() {
    // Root reads a 0000 file anyway, so the failure cannot be staged.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().expect("root");
    let dir = root.path().join("seen");
    assert!(Seen::new(dir.clone(), 8).first_sighting("r", "a", at(0)));
    let record = std::fs::read_dir(&dir)
        .expect("seen")
        .next()
        .expect("one")
        .expect("entry")
        .path();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o000)).expect("lock");
    let reopen = Reopen(record);
    assert!(Seen::new(dir.clone(), 8).first_sighting("r", "b", at(1)));
    drop(reopen);
    assert!(
        !Seen::new(dir, 8).first_sighting("r", "a", at(2)),
        "the unreadable record was kept, not overwritten"
    );
}

/// A load that failed after the directory check passed does not count as
/// loaded: the next write merges the stored ids first, so a reopen still
/// sees them.
#[test]
fn a_load_that_failed_is_not_counted_as_loaded() {
    let root = tempfile::tempdir().expect("root");
    let dir = root.path().join("seen");
    assert!(Seen::new(dir.clone(), 8).first_sighting("r", "a", at(0)));
    let away = root.path().join("away");
    let seen = Seen::new(dir.clone(), 8);
    let (from, to) = (dir.clone(), away.clone());
    crate::held_dir::seam::arm(move |_| std::fs::rename(&from, &to).expect("move away"));
    assert!(seen.first_sighting("r", "b", at(1)), "held in memory");
    std::fs::rename(&away, &dir).expect("move back");
    assert!(seen.first_sighting("r", "c", at(2)));
    let reopened = Seen::new(dir, 8);
    assert!(
        !reopened.first_sighting("r", "a", at(3)),
        "the stored id survives the failed load"
    );
}

/// Ids held in memory while the directory was unavailable are merged with
/// the stored ones, and the route is held to its capacity after the merge.
#[test]
fn capacity_holds_after_the_merge() {
    // Root searches a 0000 directory anyway, so the outage cannot be staged.
    if rustix::process::geteuid().is_root() {
        return;
    }
    let root = tempfile::tempdir().expect("root");
    let parent = root.path().join("p");
    std::fs::create_dir(&parent).expect("parent");
    let dir = parent.join("seen");
    let stored = Seen::new(dir.clone(), 2);
    assert!(stored.first_sighting("r", "a", at(0)));
    assert!(stored.first_sighting("r", "b", at(1)));
    let seen = Seen::new(dir, 2);
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).expect("lock");
    let reopen = Reopen(parent.clone());
    assert!(seen.first_sighting("r", "c", at(2)), "held in memory");
    drop(reopen);
    assert!(
        seen.first_sighting("q", "x", at(3)),
        "merges the stored set"
    );
    assert!(
        seen.first_sighting("r", "a", at(4)),
        "the oldest id fell out when the merged route was held to 2"
    );
}
