// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Where the lock lives, and what the disk holds now.

use std::path::{Path, PathBuf};

use super::lock::Lock;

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
pub(crate) fn lock_path(config: &Path) -> PathBuf {
    config
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("capabilities.lock")
}

/// Read the lock beside `config`, placed outside every one of `roots` (each as
/// configured). Blocking.
pub(crate) fn observe(_config: &Path, _roots: &[String]) -> Observed {
    Observed::Missing
}

/// [`observe`] with a seam called after each resolution step, with the step
/// number, so a test can swap a projection mid-walk.
#[cfg(test)]
pub(crate) fn observe_with(
    _config: &Path,
    _roots: &[String],
    _after_step: &dyn Fn(usize),
) -> Observed {
    Observed::Missing
}
