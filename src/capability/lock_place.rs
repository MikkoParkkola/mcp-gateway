// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where the lock lives, and what the disk holds now.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::lock::{Lock, MAX_LOCK_BYTES, parse};
use super::reader::{self, Bounds, Located, Why};

/// Why a lock could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Unreadable {
    TooLarge,
    NotRegular,
    Parse(String),
    Io(std::io::ErrorKind),
    /// A projection swap kept changing the path through every retry.
    Swapping,
}

/// Why a lock may not be enforced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Misplaced {
    /// A step of its path lies inside a capability root.
    ThroughRoot,
    /// A step resolves outside the config directory.
    OutsideDir,
    /// It is the active config file, by path or by (dev, ino).
    AliasesConfig,
}

/// What the disk holds now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Observed {
    Present(Lock),
    Missing,
    Unreadable(Unreadable),
    Misplaced(Misplaced),
}

/// The lock beside `config`.
#[cfg(test)]
pub(crate) fn lock_path(config: &Path) -> PathBuf {
    config
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(LOCK_NAME)
}

/// Resolution attempts before a path that keeps moving is given up on.
const ATTEMPTS: usize = 3;

/// The lock's file name.
const LOCK_NAME: &str = "capabilities.lock";

/// Read the lock beside `config`, placed outside every one of `roots` (each as
/// configured). Blocking.
pub(crate) fn observe(config: &Path, roots: &[String]) -> Observed {
    observe_through(config, roots, &|_| ())
}

/// [`observe`] with a seam called between resolution steps, with the number
/// done, so a test can swap a projection mid-walk.
#[cfg(all(test, unix))]
pub(crate) fn observe_with(
    config: &Path,
    roots: &[String],
    after_step: &dyn Fn(usize),
) -> Observed {
    observe_through(config, roots, after_step)
}

fn observe_through(config: &Path, roots: &[String], hook: &dyn Fn(usize)) -> Observed {
    let parent = match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Ok(first) = std::fs::canonicalize(parent) else {
        return Observed::Missing;
    };
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter(|root| !root.is_empty())
        .map(|root| std::fs::canonicalize(root).unwrap_or_else(|_| PathBuf::from(root)))
        .collect();
    // Placement of the directory itself, before any read: an unreadable lock
    // inside a root is misplaced, not merely unreadable.
    if dir_in_root(parent, &first, &roots) {
        return Observed::Misplaced(Misplaced::ThroughRoot);
    }
    if same_path(config, &first.join(LOCK_NAME)) {
        return Observed::Misplaced(Misplaced::AliasesConfig);
    }
    let bounds = Bounds {
        file_bytes: MAX_LOCK_BYTES,
        ..Bounds::DEFAULT
    };
    for _ in 0..ATTEMPTS {
        // Resolved again on each attempt: the configured parent may itself run
        // through a projection that has just moved.
        let Ok(dir) = std::fs::canonicalize(parent) else {
            continue;
        };
        let lock = dir.join(LOCK_NAME);
        // The reader's root is the directory as configured, not its real path:
        // it counts a link target under either spelling as inside (on macOS
        // `/var` is `/private/var`), and resolves the root afresh each attempt.
        match read(parent, &bounds, hook) {
            Ok(located) => return judge(config, &dir, &roots, &located),
            Err(Why::OutsideRoot) => return Observed::Misplaced(Misplaced::OutsideDir),
            Err(Why::NotRegular) => return Observed::Unreadable(Unreadable::NotRegular),
            Err(Why::TooLarge) => {
                // Size is judged on the lock's bytes; whether it is the config
                // is a placement question and wins, whatever the size. The
                // paths are opened again, so a swap between the two opens can
                // change the label, never let a file through: both outcomes
                // refuse. Do not turn this into a same-handle comparison.
                let id = identity(&lock);
                return if id.is_some() && id == identity(config) {
                    Observed::Misplaced(Misplaced::AliasesConfig)
                } else {
                    Observed::Unreadable(Unreadable::TooLarge)
                };
            }
            Err(Why::Failed(ErrorKind::NotFound) | Why::Root(ErrorKind::NotFound)) => {
                // Gone for good, or a projection moved under the walk? The
                // lock's own name tells: absent means missing, present but
                // dangling means look again.
                if std::fs::symlink_metadata(&lock).is_err_and(|e| e.kind() == ErrorKind::NotFound)
                {
                    return Observed::Missing;
                }
            }
            Err(Why::Failed(kind) | Why::Root(kind)) => {
                return Observed::Unreadable(Unreadable::Io(kind));
            }
            Err(Why::Bounded(_)) => return Observed::Unreadable(Unreadable::Io(ErrorKind::Other)),
        }
    }
    Observed::Unreadable(Unreadable::Swapping)
}

fn inside(roots: &[PathBuf], path: &Path) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

/// Whether the config's directory, or any directory or link on the way to it
/// as configured, sits inside a capability root.
fn dir_in_root(parent: &Path, resolved: &Path, roots: &[PathBuf]) -> bool {
    if inside(roots, resolved) {
        return true;
    }
    let Ok(absolute) = std::path::absolute(parent) else {
        return false;
    };
    let mut walked = PathBuf::new();
    for part in absolute.components() {
        walked.push(part);
        let (Some(up), Some(name)) = (walked.parent(), walked.file_name()) else {
            continue;
        };
        if std::fs::canonicalize(up).is_ok_and(|real| inside(roots, &real.join(name))) {
            return true;
        }
    }
    false
}

fn judge(config: &Path, dir: &Path, roots: &[PathBuf], located: &Located) -> Observed {
    if inside(roots, dir)
        || located
            .trail
            .iter()
            .any(|step| inside(roots, &dir.join(step)))
    {
        return Observed::Misplaced(Misplaced::ThroughRoot);
    }
    if located.id.is_some() && located.id == identity(config) {
        return Observed::Misplaced(Misplaced::AliasesConfig);
    }
    match parse(&located.bytes) {
        Ok(lock) => Observed::Present(lock),
        Err(error) => Observed::Unreadable(Unreadable::Parse(error.0)),
    }
}

/// Whether `config` is `lock` by name, after resolving `config`.
fn same_path(config: &Path, lock: &Path) -> bool {
    config == lock || std::fs::canonicalize(config).is_ok_and(|resolved| resolved == lock)
}

/// (device, file id) of the config file itself, links followed: (`st_dev`,
/// `st_ino`) on unix.
#[cfg(unix)]
pub(super) fn identity(config: &Path) -> Option<(u64, u128)> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(config).ok()?;
    Some((meta.dev(), u128::from(meta.ino())))
}

/// (volume serial number, file id) of the opened config file, links followed:
/// the same pair the reader takes from the lock's handle.
#[cfg(windows)]
pub(super) fn identity(config: &Path) -> Option<(u64, u128)> {
    crate::win_acl::file_identity(&std::fs::File::open(config).ok()?).ok()
}

/// The lock's bytes as the confined reader reads them now, up to the lock's
/// size limit; `None` when it cannot be read.
#[cfg(feature = "webui")]
pub(crate) fn lock_bytes(config: &Path) -> Option<Vec<u8>> {
    let parent = match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let bounds = Bounds {
        file_bytes: MAX_LOCK_BYTES,
        ..Bounds::DEFAULT
    };
    read(parent, &bounds, &|_| ())
        .ok()
        .map(|located| located.bytes)
}

#[cfg(test)]
fn read(dir: &Path, bounds: &Bounds, hook: &dyn Fn(usize)) -> Result<Located, Why> {
    reader::read_located_hooked(dir, Path::new(LOCK_NAME), bounds, hook)
}

#[cfg(not(test))]
fn read(dir: &Path, bounds: &Bounds, _hook: &dyn Fn(usize)) -> Result<Located, Why> {
    reader::read_located(dir, Path::new(LOCK_NAME), bounds)
}
