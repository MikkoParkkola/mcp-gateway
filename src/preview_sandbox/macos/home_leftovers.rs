// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Each gateway's own folder under the preview root, and clearing what an
//! earlier, dead gateway run left there.
//!
//! A gateway run picks a random name, makes and locks `<root>/<name>.lock`,
//! checks that the path still names the file it locked, and only then makes
//! `<root>/<name>/`. The lock is held for the gateway's life, and every tool
//! step gets a copy of it as stdin, so a step a crash orphaned keeps it held
//! until it ends. The cleaner walks the lock files, never the folders: a lock
//! it can take, on a path that still names that file, belongs to a dead
//! gateway, whose folder it clears with the same proof as a failed attach's
//! cleanup. A folder with no lock file beside it is not ours and is never
//! touched. Never a forced detach; nothing is removed before its evidence.
//! A gateway never waits for another that is clearing: a lock it cannot
//! take is left untouched, and its own preview goes ahead.
//! The lock is a plain open file, not `fs_lock::ExclusiveFileLock`: that one
//! unlocks on drop and hands out no copy, and here the copies held by tool
//! steps are the point.

use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::super::home::{ImageDisk, PreviewDir, Root, Unheld, private_dir};
use super::{Hdiutil, gone, listed_by, plain_tries};
use crate::preview_sandbox::Refusal;

/// Fresh names tried before the gateway gives up on its folder; a cleaner
/// holds a fresh lock only for the moment it takes to see no folder.
const NAME_TRIES: usize = 16;

/// This gateway run's folder under the root, and its held lock.
#[derive(Debug)]
pub(crate) struct GatewayFolder {
    lock: Arc<std::fs::File>,
    path: PathBuf,
    /// The folder's device and inode when it was made.
    identity: (u64, u64),
}

impl GatewayFolder {
    /// Make and lock a fresh lock file, check it is still the one at its
    /// path, then make the folder beside it (mode 0700). A name another
    /// gateway's cleaner holds for a moment, or has just unlinked, is
    /// dropped for a new one: the first preview never fails on it.
    pub(crate) fn make(root: &Root) -> Result<Self, Refusal> {
        root.check()?;
        for _ in 0..NAME_TRIES {
            let name = crate::ids::new_v4().simple().to_string();
            if let Some(made) = Self::claim(root, &name)? {
                return Ok(made);
            }
        }
        Err(Refusal::Step(
            "this gateway's preview lock could not be made".to_owned(),
        ))
    }

    /// `name` as this gateway's, or None when the name is in use or lost
    /// to another gateway's cleaner before the folder was made.
    fn claim(root: &Root, name: &str) -> Result<Option<Self>, Refusal> {
        let failed = |what: &str, e: std::io::Error| Refusal::Step(format!("{what} ({e})"));
        let lock_path = root.path().join(format!("{name}.lock"));
        let file = match new_lock(&lock_path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(None),
            Err(e) => return Err(failed("making this gateway's preview lock", e)),
        };
        if !try_lock(&file) || !names(&lock_path, &file) {
            return Ok(None);
        }
        let path = root.path().join(name);
        // A lock file left with no folder of ours could later mark one that
        // is not: when the folder cannot be made, the lock file goes too, and
        // a name already taken is dropped for a new one.
        match std::fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {}
            Err(e) => {
                let _ = std::fs::remove_file(&lock_path);
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    return Ok(None);
                }
                return Err(failed("making this gateway's preview folder", e));
            }
        }
        let made = std::fs::symlink_metadata(&path)
            .map_err(|e| failed("reading this gateway's preview folder", e))?;
        Ok(Some(Self {
            lock: Arc::new(file),
            path,
            identity: (made.dev(), made.ino()),
        }))
    }

    /// The folder and its lock file are still the ones made, and the folder
    /// is still private: the system's temporary-file cleanup can take either
    /// from a gateway that runs for days.
    pub(super) fn still_ours(&self) -> bool {
        names(&self.path.with_extension("lock"), &self.lock)
            && private_dir(&self.path, "this gateway's preview folder").is_ok()
            && std::fs::symlink_metadata(&self.path)
                .is_ok_and(|now| (now.dev(), now.ino()) == self.identity)
    }

    /// The folder this gateway run's previews go in.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The held lock, for [`Hdiutil::hold`].
    pub(crate) fn lock(&self) -> Arc<std::fs::File> {
        Arc::clone(&self.lock)
    }
}

/// A fresh lock file at `path`, owner-only, no link followed.
fn new_lock(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
}

/// An existing lock file at `path`, never created, no link followed.
fn existing_lock(path: &Path) -> Option<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(path)
        .ok()
}

/// An exclusive lock on `file` without waiting.
fn try_lock(file: &std::fs::File) -> bool {
    rustix::fs::flock(file, rustix::fs::FlockOperation::NonBlockingLockExclusive).is_ok()
}

/// `path` still names `file` (same device and inode, not a link).
fn names(path: &Path, file: &std::fs::File) -> bool {
    match (std::fs::symlink_metadata(path), file.metadata()) {
        (Ok(at), Ok(held)) => at.dev() == held.dev() && at.ino() == held.ino(),
        _ => false,
    }
}

/// What a clearing pass did, for its log lines and rows.
#[derive(Debug, Default)]
pub(crate) struct Cleared {
    /// Preview folders whose image was detached and removed, folders too.
    pub(crate) cleared: usize,
    /// Preview folders of a dead gateway left in place, each named, and
    /// gateway folders not looked at in time.
    pub(crate) left: usize,
}

/// Clear what dead gateway runs left under `root`, within `budget`: the
/// deadline is checked before each folder, and what it cuts off is named in
/// one line. With no other gateway's lock file, no tool runs.
pub(crate) fn clear_leftovers(
    tool: &Hdiutil,
    root: &Root,
    own: &GatewayFolder,
    budget: Duration,
) -> Cleared {
    clear_with(tool, root, own, budget, &mut |_| {})
}

/// [`clear_leftovers`], calling `after_lock` with each lock file's path
/// between taking its lock and checking the path still names it: the seam a
/// second cleaner's replacement falls in.
fn clear_with(
    tool: &Hdiutil,
    root: &Root,
    own: &GatewayFolder,
    budget: Duration,
    after_lock: &mut dyn FnMut(&Path),
) -> Cleared {
    let end = Instant::now() + budget;
    let mut report = Cleared::default();
    let mut out_of_time = 0;
    let own_lock = own.path.with_extension("lock");
    let locks: Vec<PathBuf> = std::fs::read_dir(root.path())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "lock") && *path != own_lock)
        // `..lock` and `...lock` would name the root itself and its parent.
        .filter(|path| path.file_stem().is_some_and(|s| s != "." && s != ".."))
        .collect();
    for lock_path in locks {
        let folder = lock_path.with_extension("");
        // Past the deadline nothing more is opened: only counted.
        if Instant::now() >= end {
            out_of_time += 1;
            continue;
        }
        let Some(file) = existing_lock(&lock_path) else {
            continue;
        };
        // Held: a live gateway. Replaced: another cleaner's, touched by none.
        if !try_lock(&file) {
            continue;
        }
        after_lock(&lock_path);
        if !names(&lock_path, &file) {
            continue;
        }
        // A gateway that died between its lock and its folder.
        match std::fs::symlink_metadata(&folder) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let _ = std::fs::remove_file(&lock_path);
                continue;
            }
            Ok(meta) if meta.is_dir() => {}
            // A link or anything else in its place is not ours to follow.
            _ => {
                report.left += 1;
                tracing::warn!(dir = %folder.display(), "a dead gateway run's folder is not a directory; it is left in place");
                continue;
            }
        }
        // Every step that clears this folder holds this folder's lock as
        // stdin: a cleaner that dies mid-detach leaves it locked until the
        // step ends, so no other cleaner acts beside it.
        let mut held = tool.clone();
        held.hold = Some(std::sync::Arc::new(file));
        let settled = Instant::now() + tool.info;
        let before = (report.left, out_of_time);
        for name in previews(&folder) {
            // Cut short: this gateway folder was not looked at in full.
            if Instant::now() >= end {
                out_of_time += 1;
                break;
            }
            match clear_one(&held, root, &folder, &name, settled, end) {
                Ok(()) => report.cleared += 1,
                Err(why) => {
                    report.left += 1;
                    tracing::warn!(dir = %folder.join(&name).display(), why = %why, "a preview folder an earlier gateway run left is left in place; the next gateway run tries again");
                }
            }
        }
        if (report.left, out_of_time) == before {
            match std::fs::remove_dir(&folder) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&lock_path);
                }
                Err(why) => {
                    report.left += 1;
                    tracing::warn!(dir = %folder.display(), why = %why, "a dead gateway run's folder could not be removed; it is left in place");
                }
            }
        }
        // The lock goes with `held`, after the folder and lock file.
    }
    report.left += out_of_time;
    if out_of_time > 0 {
        tracing::warn!(
            folders = out_of_time,
            "gateway folders earlier runs left were not looked at in time; the next gateway run does"
        );
    }
    if report.cleared > 0 {
        tracing::info!(
            folders = report.cleared,
            "cleared preview images left by an earlier gateway run"
        );
    }
    report
}

/// The preview folder names directly in `folder` (directories only).
fn previews(folder: &Path) -> Vec<String> {
    std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect()
}

/// Clear one preview folder a dead gateway left, or say why not.
fn clear_one(
    tool: &Hdiutil,
    root: &Root,
    folder: &Path,
    name: &str,
    settled: Instant,
    end: Instant,
) -> Result<(), String> {
    let dir = PreviewDir::reopen(root, folder, name).map_err(|why| why.to_string())?;
    let listed = listed_by(tool, &dir.image_path(), settled, end);
    let evidence = match listed.ours_here_or_unmounted(&dir.mount_path()) {
        Some(entry) => {
            let disk = ImageDisk::from_binding(entry);
            // Half a teardown's budget: a stuck image is left for the next
            // run, and the first preview, which waits for this, keeps time.
            let share = end.min(Instant::now() + tool.detach / 2);
            let (ended, said) = plain_tries(tool, &dir, &disk, None, share);
            gone(tool, &dir, &disk, ended, end).map_err(|held| match said {
                Some(words) => format!("{held}; {words}"),
                None => held.to_owned(),
            })
        }
        // Nothing mounted, and the image listed nowhere.
        None => Unheld::nothing_held(&dir, &listed).ok_or_else(|| {
            "no proof that nothing holds its image (busy, several entries, or mounted elsewhere)"
                .to_owned()
        }),
    }?;
    dir.teardown(&evidence)
        .map_err(|left| format!("teardown stopped at {left:?}"))
}

#[cfg(tp2)]
#[cfg(test)]
#[path = "home_leftovers_tests.rs"]
mod tests;
