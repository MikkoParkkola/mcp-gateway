// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Whether an export writes or only reports, and the client folders a report counts as there.

use std::path::{Path, PathBuf};

/// Whether an export writes, or only reports what it would write.
#[derive(Clone, Copy)]
pub(crate) enum Preview<'a> {
    /// Write each client config.
    Apply,
    /// Write nothing. `created` are the paths the real run creates before it exports (the wizard's first run): a
    /// client folder among them, or above one of them, counts as there.
    DryRun { created: &'a [PathBuf] },
}

impl Preview<'_> {
    pub(super) fn from_dry_run(dry_run: bool) -> Self {
        if dry_run {
            Self::DryRun { created: &[] }
        } else {
            Self::Apply
        }
    }

    /// Whether `dir` is there when the export runs: on disk, or made before it. Compared with symlinks resolved, so
    /// two spellings of one place (macOS's `/tmp` and `/private/tmp`) match.
    pub(super) fn has_dir(self, dir: &Path) -> bool {
        let created = match self {
            Self::Apply => &[][..],
            Self::DryRun { created } => created,
        };
        if dir.exists() {
            return true;
        }
        let dir = resolved_prefix(dir);
        created.iter().any(|c| resolved_prefix(c).starts_with(&dir))
    }
}

/// `path` with its longest existing ancestor resolved through symlinks and the rest appended, its `..` and `.` taken
/// as written (a part that does not exist yet is no link): a path that does not exist yet still compares by the place
/// it will be.
fn resolved_prefix(path: &Path) -> PathBuf {
    let mut existing = path;
    let mut rest = Vec::new();
    loop {
        if let Ok(mut real) = std::fs::canonicalize(existing) {
            for part in rest.iter().rev() {
                if part == std::ffi::OsStr::new("..") {
                    real.pop();
                } else if part != std::ffi::OsStr::new(".") {
                    real.push(part);
                }
            }
            return real;
        }
        // The last component itself: `file_name` gives none for `..`.
        match (existing.parent(), existing.components().next_back()) {
            (Some(parent), Some(last)) => {
                rest.push(last.as_os_str().to_owned());
                existing = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}
