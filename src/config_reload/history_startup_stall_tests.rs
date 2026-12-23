// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The startup rows' hand-back bound under a slow runner. With a parked open,
//! the startup still ends at its deadline, and the startup thread can start
//! late on a loaded host. That delay is the runner's, not the product's, and the
//! bound must allow it. A 3 s stall plus the 5 s deadline overran the old
//! 2 s margin; the shared hang bound allows it.

use std::sync::Arc;
use std::time::Duration;

use super::SAVE_DEADLINE;
use super::record_tests::{ONE_BACKEND, rig_in};
use super::seams::{self, ParkAt};
use super::startup_tests::{MARGIN, start_bounded_after};

/// How long the startup thread is held before it begins: more than the old
/// 2 s margin, far under the hang bound.
const STALL: Duration = Duration::from_secs(3);

/// C13a's setup with the startup thread started late: it still hands back,
/// memory-only with the startup record.
#[test]
fn a_late_scheduled_startup_with_a_parked_open_still_hands_back() {
    let dir = rig_in(Arc::new(tempfile::tempdir().expect("tempdir")), ONE_BACKEND).dir;
    let path = dir.path().to_path_buf();
    let installed = seams::install(&path);
    let gate = installed.seams.park(ParkAt::OpenBeforeRead);
    let Some((rig, _, _)) = start_bounded_after(dir, STALL) else {
        panic!(
            "a startup held {STALL:?} did not hand back within {SAVE_DEADLINE:?} and {MARGIN:?}"
        );
    };
    assert_eq!(
        rig.store.events().len(),
        1,
        "memory-only with the startup record"
    );
    gate.release();
}
