// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The seen-set merges its stored records before its first write, and only
//! from a load that fully succeeded; capacity holds after the merge.

use std::os::unix::fs::PermissionsExt as _;

use chrono::{DateTime, Utc};

use super::Seen;

fn at(minute: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000 + minute * 60, 0).expect("time")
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
    assert!(seen.first_sighting("r", "c", at(2)), "held in memory");
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).expect("unlock");
    assert!(
        seen.first_sighting("q", "x", at(3)),
        "merges the stored set"
    );
    assert!(
        seen.first_sighting("r", "a", at(4)),
        "the oldest id fell out when the merged route was held to 2"
    );
}
