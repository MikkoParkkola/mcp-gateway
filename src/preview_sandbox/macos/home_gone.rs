// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether anything still holds a preview's image after its detach.

use std::time::Instant;

use super::super::home::{ImageDisk, Mount, PreviewDir, Unheld};
use super::{Binding, Hdiutil, POLL, Plain, bound_within};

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
/// the listing's own deadline. So are, only when `ended` says a detach
/// succeeded, a mount and our one entry with this disk: both can be a moment
/// old. Otherwise a mount or an entry is an answer. Every round reads the
/// mount and the listing afresh.
pub(super) fn gone(
    tool: &Hdiutil,
    dir: &PreviewDir,
    disk: &ImageDisk,
    ended: Plain,
    until: Instant,
) -> Result<Unheld, &'static str> {
    let end = until.min(Instant::now() + tool.info);
    let detached = ended == Plain::Detached;
    let mut held = "no listing could be read";
    loop {
        let mounted = dir.mount() != Mount::None;
        if mounted && !detached {
            return Err("its mount point is in use or cannot be read");
        }
        let listed = bound_within(tool, &dir.image_path(), end);
        let entry = listed != Binding::Unknown && !listed.none();
        let same = listed
            .sole()
            .is_some_and(|one| one.holds(disk.path(), None));
        if entry && !(detached && same) {
            return Err("the system still lists the image");
        }
        if mounted {
            held = "its mount point is in use or cannot be read";
        } else if let Some(evidence) = Unheld::device_gone(dir, disk, &listed) {
            return Ok(evidence);
        } else if entry {
            held = "the system still lists the image";
        } else if listed.none() {
            held = "its disk entry is still there";
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(held);
        }
        std::thread::sleep(POLL.min(left));
    }
}
