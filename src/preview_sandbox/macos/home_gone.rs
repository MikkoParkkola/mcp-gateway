// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether anything still holds a preview's image after its detach.

use std::time::Instant;

use super::super::home::{ImageDisk, Mount, PreviewDir, Unheld};
use super::{Binding, Hdiutil, POLL, bound_within};

/// What the system lists for `image`. An attach whose tool was killed can
/// still finish, and the listing can lack a new image for a moment, so "not
/// listed" counts only once a read after `settled` says it too. The first
/// read with an entry is the answer; past `end` nothing is known.
pub(super) fn listed_by(
    tool: &Hdiutil,
    image: &std::path::Path,
    settled: Instant,
    end: Instant,
) -> Binding {
    loop {
        let last = Instant::now() >= settled;
        let listed = bound_within(tool, image, end);
        let entry = !listed.none() && listed != Binding::Unknown;
        if entry || last {
            return listed;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Binding::Unknown;
        }
        std::thread::sleep(tool.pause.min(left));
    }
}

/// Evidence that nothing holds the image of `dir` whose disk is `disk`, or
/// what still does: nothing mounted at the mount point, a fresh binding that
/// lists the image nowhere, and the disk's node gone. The node can stay for a
/// moment after a detach that succeeded (macOS 26.7.3 under load: 16 of 298),
/// and a listing can fail, so those two are looked at again until `until` or
/// the listing's own deadline; a mount or an entry of ours is an answer.
pub(super) fn gone(
    tool: &Hdiutil,
    dir: &PreviewDir,
    disk: &ImageDisk,
    until: Instant,
) -> Result<Unheld, &'static str> {
    let end = until.min(Instant::now() + tool.info);
    let mut held = "no listing could be read";
    loop {
        if dir.mount() != Mount::None {
            return Err("its mount point is in use or cannot be read");
        }
        let listed = bound_within(tool, &dir.image_path(), end);
        if let Some(evidence) = Unheld::device_gone(dir, disk, &listed) {
            return Ok(evidence);
        }
        if listed.none() {
            held = "its disk entry is still there";
        } else if listed != Binding::Unknown {
            return Err("the system still lists the image");
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(held);
        }
        std::thread::sleep(POLL.min(left));
    }
}
