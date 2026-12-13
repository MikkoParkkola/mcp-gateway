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
#[cfg(test)]
pub(crate) fn observe_with(
    config: &Path,
    roots: &[String],
    after_step: &dyn Fn(usize),
) -> Observed {
    observe_through(config, roots, after_step)
}

fn observe_through(config: &Path, roots: &[String], hook: &dyn Fn(usize)) -> Observed {
    let dir = match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let Ok(dir) = std::fs::canonicalize(dir) else {
        return Observed::Missing;
    };
    let lock = dir.join(LOCK_NAME);
    if same_path(config, &lock) {
        return Observed::Misplaced(Misplaced::AliasesConfig);
    }
    let bounds = Bounds {
        file_bytes: MAX_LOCK_BYTES,
        ..Bounds::DEFAULT
    };
    for _ in 0..ATTEMPTS {
        match read(&dir, &bounds, hook) {
            Ok(located) => return judge(config, &dir, roots, &located),
            Err(Why::OutsideRoot) => return Observed::Misplaced(Misplaced::OutsideDir),
            Err(Why::NotRegular) => return Observed::Unreadable(Unreadable::NotRegular),
            Err(Why::TooLarge) => return Observed::Unreadable(Unreadable::TooLarge),
            Err(Why::Failed(ErrorKind::NotFound)) => {
                // Gone for good, or a projection moved under the walk? The
                // lock's own name tells: absent means missing, present but
                // dangling means look again.
                if std::fs::symlink_metadata(&lock).is_err_and(|e| e.kind() == ErrorKind::NotFound)
                {
                    return Observed::Missing;
                }
            }
            Err(Why::Failed(kind)) => return Observed::Unreadable(Unreadable::Io(kind)),
            Err(Why::Bounded(_)) => return Observed::Unreadable(Unreadable::Io(ErrorKind::Other)),
        }
    }
    Observed::Unreadable(Unreadable::Swapping)
}

fn judge(config: &Path, dir: &Path, roots: &[String], located: &Located) -> Observed {
    let roots: Vec<PathBuf> = roots
        .iter()
        .filter(|root| !root.is_empty())
        .map(|root| std::fs::canonicalize(root).unwrap_or_else(|_| PathBuf::from(root)))
        .collect();
    let inside = |path: &Path| roots.iter().any(|root| path.starts_with(root));
    if inside(dir) || located.trail.iter().any(|step| inside(&dir.join(step))) {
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

/// (`st_dev`, `st_ino`) of the config file itself, links followed.
#[cfg(unix)]
fn identity(config: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(config).ok()?;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn identity(_config: &Path) -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
fn read(dir: &Path, bounds: &Bounds, hook: &dyn Fn(usize)) -> Result<Located, Why> {
    reader::read_located_hooked(dir, Path::new(LOCK_NAME), bounds, hook)
}

#[cfg(not(test))]
fn read(dir: &Path, bounds: &Bounds, _hook: &dyn Fn(usize)) -> Result<Located, Why> {
    reader::read_located(dir, Path::new(LOCK_NAME), bounds)
}
