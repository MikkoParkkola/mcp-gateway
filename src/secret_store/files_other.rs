// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Windows side of the `files` store: each call opens the secrets directory
//! (no reparse following, no delete sharing, so nobody can rename or remove
//! it while the call holds it), judges that handle, and reaches every entry
//! relative to it (`win_acl::open_in`). No entry path is resolved here.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::OnceLock;

use super::{Unlinked, changed};
use crate::private_fs::PrivacyRefusal;
use crate::secret_store::{StoreError, failed};
use crate::win_acl::{Relative, delete_now, open_in};

/// The directory a store instance first held, kept open for the instance's
/// life (so its volume serial and file id cannot be reused by another
/// directory); every later open must find the same one. The kept handle
/// shares everything, so it never stops the directory being moved.
pub(super) type Pin = OnceLock<Pinned>;

pub(super) struct Pinned {
    _held: File,
    id: (u64, u128),
}

fn refused(dir: &Path, why: &PrivacyRefusal) -> StoreError {
    StoreError::Failed(match why {
        PrivacyRefusal::ForeignOwner(_) => {
            "the secrets directory belongs to another account".to_owned()
        }
        PrivacyRefusal::ReparsePoint | PrivacyRefusal::NotRegular => {
            "the secrets directory is not a directory".to_owned()
        }
        other => format!(
            "the secrets directory {} is refused: {other:?}",
            dir.display()
        ),
    })
}

/// The secrets directory, held for one call.
pub(super) struct Dir(File);

/// Opens and judges `dir`: not a link, a directory on a local volume that
/// keeps ACLs, still where its path leads, this account's own, and the one
/// this instance pinned. `Ok(None)`: there is no directory and none was
/// pinned, so nothing to protect; a pinned directory that is gone has moved,
/// which is refused.
pub(super) fn open(dir: &Path, pin: &Pin) -> Result<Option<Dir>, StoreError> {
    let held = match crate::private_fs::open_dir(dir) {
        Ok(held) => held,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return if pin.get().is_some() {
                Err(changed())
            } else {
                Ok(None)
            };
        }
        Err(e) => return Err(failed("cannot open the secrets directory", &e)),
    };
    crate::private_fs::judge_dir_owned(&held, dir).map_err(|why| refused(dir, &why))?;
    let id = crate::win_acl::file_identity(&held)
        .map_err(|e| failed("cannot inspect the secrets directory", &e))?;
    if pin.get().is_none() {
        let kept = open_in(&held, "", Relative::HoldSelf)
            .map_err(|e| failed("cannot hold the secrets directory", &e))?;
        // A racing first open may set it first; the comparison below decides.
        let _ = pin.set(Pinned { _held: kept, id });
    }
    if pin.get().map(|p| p.id) != Some(id) {
        return Err(changed());
    }
    crate::private_fs::after_dir_judged(dir);
    Ok(Some(Dir(held)))
}

impl Dir {
    pub(super) fn exists(&self, name: &str) -> io::Result<bool> {
        match open_in(&self.0, name, Relative::Inspect) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub(super) fn create_private(&self, name: &str) -> io::Result<File> {
        crate::private_fs::create_in(&self.0, name)
    }

    /// Deletes through a handle-relative open, then, with the delete handle
    /// closed, checks the name is gone ([`Self::exists`]); anything but a
    /// clear absence (another holder keeping the delete pending on a volume
    /// without POSIX deletes, or a failed look) leaves the outcome open.
    pub(super) fn unlink(&self, name: &str) -> io::Result<Unlinked> {
        delete_now(&open_in(&self.0, name, Relative::Delete)?)?;
        Ok(match self.exists(name) {
            Ok(false) => Unlinked::Gone,
            _ => Unlinked::Unconfirmed,
        })
    }

    /// Takes back the entry this create made through its own (unshared)
    /// handle, so nothing is looked up by name and no other entry can go;
    /// then closes that handle and checks the name is gone. An open asking
    /// only for attributes is not share-checked, so another handle can keep a
    /// classic delete pending even here: not confirmed gone is an error, which
    /// the caller reports as an entry that may remain.
    pub(super) fn take_back(&self, name: &str, file: File) -> io::Result<bool> {
        delete_now(&file)?;
        drop(file);
        if self.exists(name)? {
            return Err(io::Error::other("the name is still there after its delete"));
        }
        Ok(true)
    }

    /// Flush through a write reopen of the held directory, behind the
    /// path-keyed test fault seam.
    pub(super) fn sync(&self, dir: &Path) -> io::Result<()> {
        crate::events::sync_with(dir, || open_in(&self.0, "", Relative::Flush)?.sync_all())
    }
}

/// Makes the directory owner-only if missing (a create, never a change to an
/// existing one; a pinned directory that moved away is refused, not remade),
/// then judges its DACL through the handle this call holds.
pub(super) fn probe(dir: &Path, pin: &Pin) -> Result<(), StoreError> {
    let held = if let Some(held) = open(dir, pin)? {
        held
    } else {
        crate::events::create_private_dir(dir)
            .map_err(|e| failed("cannot create the secrets directory", &e))?;
        open(dir, pin)?.ok_or_else(|| {
            StoreError::Failed("the secrets directory vanished as it was made".into())
        })?
    };
    crate::private_fs::judge_dir(&held.0, dir).map_err(|reason| {
        StoreError::Failed(format!(
            "the secrets directory {} is not owner-only: {reason:?}",
            dir.display()
        ))
    })
}
