// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Non-unix side of the `files` store: entries are reached by path, and the
//! probe judges the directory through a handle on Windows. Entry operations
//! by path here are a known limit, tracked as their own work.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use crate::secret_store::{StoreError, failed};

/// Unused here: only the unix side pins the directory it first held.
#[derive(Default)]
pub(super) struct Pin {}

/// The secrets directory, by path.
pub(super) struct Dir(PathBuf);

#[expect(clippy::unnecessary_wraps, reason = "the unix open can fail")]
pub(super) fn open(dir: &Path, _pin: &Pin) -> Result<Option<Dir>, StoreError> {
    #[cfg(windows)]
    crate::private_fs::after_dir_judged(dir);
    Ok(Some(Dir(dir.to_owned())))
}

impl Dir {
    pub(super) fn exists(&self, name: &str) -> io::Result<bool> {
        match std::fs::symlink_metadata(self.0.join(name)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) fn create_private(&self, name: &str) -> io::Result<File> {
        crate::config_persistence::create_new_private(&self.0.join(name))
    }

    pub(super) fn unlink(&self, name: &str) -> io::Result<()> {
        std::fs::remove_file(self.0.join(name))
    }

    /// Takes back `name` by path (no handle to compare it with here); a name
    /// already gone is taken.
    pub(super) fn take_back(&self, name: &str, _file: &File) -> io::Result<bool> {
        match self.unlink(name) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
            done => done.map(|()| true),
        }
    }

    pub(super) fn sync(&self, _dir: &Path) -> io::Result<()> {
        crate::events::sync_dir(&self.0)
    }
}

/// Makes the directory private if missing; Windows judges its DACL through a
/// handle.
pub(super) fn probe(dir: &Path, _pin: &Pin) -> Result<(), StoreError> {
    crate::events::create_private_dir(dir)
        .map_err(|e| failed("cannot create the secrets directory", &e))?;
    #[cfg(windows)]
    {
        let handle = crate::private_fs::open_dir(dir)
            .map_err(|e| failed("cannot open the secrets directory", &e))?;
        crate::private_fs::judge_dir(&handle, dir).map_err(|reason| {
            StoreError::Failed(format!(
                "the secrets directory {} is not owner-only: {reason:?}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}
