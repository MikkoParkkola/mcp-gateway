// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Unix side of the `files` store: each call opens the secrets directory,
//! judges it through that handle, and does every entry operation through the
//! same handle (create also re-opens it once to check the path still names
//! it). No entry path is ever joined here.

use std::fs::File;
use std::io;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::sync::OnceLock;

use super::{Unlinked, changed};
use crate::held_dir::{HeldDir, Refused};
use crate::secret_store::inflight::{expected_owner, judge_owner_only};
use crate::secret_store::{StoreError, failed};

/// The directory a store instance first held, kept open for the instance's
/// life (so its `st_dev`/`st_ino` cannot be reused by another directory);
/// every later open must find the same one.
pub(super) type Pin = OnceLock<Pinned>;

pub(super) struct Pinned {
    _held: HeldDir,
    id: (u64, u64),
}

/// The secrets directory, held for one call.
pub(super) struct Dir(HeldDir);

/// Opens and judges `dir`: a real directory (a link is refused, never
/// followed), this account's own, and the one this instance pinned.
/// `Ok(None)`: there is no directory and none was pinned, so nothing to
/// protect; a pinned directory that is gone has moved, which is refused.
pub(super) fn open(dir: &Path, pin: &Pin) -> Result<Option<Dir>, StoreError> {
    let held = match HeldDir::open_owned(dir, expected_owner()) {
        Ok(Some(held)) => held,
        Ok(None) if pin.get().is_some() => return Err(changed()),
        Ok(None) => return Ok(None),
        Err(Refused::NotDir) => {
            return Err(StoreError::Failed(
                "the secrets directory is not a directory".into(),
            ));
        }
        Err(Refused::ForeignOwner) => {
            return Err(StoreError::Failed(
                "the secrets directory belongs to another account".into(),
            ));
        }
        Err(Refused::Io(e)) => return Err(failed("cannot open the secrets directory", &e)),
    };
    let id = held
        .stat()
        .map_err(|e| failed("cannot inspect the secrets directory", &e))?
        .id;
    if pin.get().is_none() {
        let kept = held
            .try_clone()
            .map_err(|e| failed("cannot hold the secrets directory", &e))?;
        // A racing first open may set it first; the comparison below decides.
        let _ = pin.set(Pinned { _held: kept, id });
    }
    if pin.get().map(|p| p.id) != Some(id) {
        return Err(changed());
    }
    Ok(Some(Dir(held)))
}

impl Dir {
    pub(super) fn exists(&self, name: &str) -> io::Result<bool> {
        self.0.exists(name)
    }

    pub(super) fn create_private(&self, name: &str) -> io::Result<File> {
        self.0.create_private(name)
    }

    pub(super) fn unlink(&self, name: &str) -> io::Result<Unlinked> {
        self.0.unlink(name).map(|()| Unlinked::Gone)
    }

    /// Takes back `name` only while it is still `file`; `Ok(false)`: another
    /// entry is there now and is left in place. `file` is closed before the
    /// caller syncs the directory, as on Windows.
    pub(super) fn take_back(&self, name: &str, file: File) -> io::Result<bool> {
        let taken = self.0.unlink_if_same(name, &file);
        drop(file);
        taken
    }

    /// fsync through the handle, behind the path-keyed test fault seam.
    pub(super) fn sync(&self, dir: &Path) -> io::Result<()> {
        crate::events::sync_with(dir, || self.0.sync())
    }
}

/// Makes the directory if it is missing (mkdir only: nothing is changed by
/// path), then judges and repairs it through the handle: owner first, mode
/// 0700 by fchmod, and the re-read mode and owner judged owner-only.
pub(super) fn probe(dir: &Path, pin: &Pin) -> Result<(), StoreError> {
    let held = if let Some(held) = open(dir, pin)? {
        held
    } else {
        crate::held_dir::before_mkdir(dir);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| failed("cannot create the secrets directory", &e))?;
        open(dir, pin)?.ok_or_else(|| {
            StoreError::Failed("the secrets directory vanished as it was made".into())
        })?
    };
    held.0
        .set_mode(0o700)
        .map_err(|e| failed("cannot make the secrets directory private", &e))?;
    let stat = held
        .0
        .stat()
        .map_err(|e| failed("cannot inspect the secrets directory", &e))?;
    judge_owner_only(
        stat.mode,
        stat.uid,
        expected_owner(),
        "the secrets directory",
    )
    .map_err(StoreError::Failed)
}
