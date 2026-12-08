// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! A login's key scratch: written owner-only beside its entry, published by a
//! hard link that never replaces, and taken back only while the entry is
//! still the scratch's own file.

use std::path::Path;

use super::{
    CredentialError, KEYS, failed, one_name, readable_dir, remove_synced, sync_dir_of, writable_dir,
};

/// The scratch a login stages `entry` in; `~` is outside the name rule, so a
/// scratch can never be an entry or collide with one.
fn scratch_of(entry: &str) -> String {
    format!("{entry}~new")
}

/// Writes `value` to `entry`'s scratch: a new owner-only file, synced. One
/// already there is `Exists`, and nothing is written.
pub(in crate::cli::credential) fn write_scratch(
    root: &Path,
    entry: &str,
    value: &[u8],
) -> Result<(), CredentialError> {
    use std::io::Write as _;
    one_name(entry)?;
    let (dir, _pin) = writable_dir(root, KEYS)?;
    let path = dir.join(scratch_of(entry));
    let mut file = crate::config_persistence::create_new_private(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            CredentialError::Store(crate::secret_store::StoreError::Exists)
        } else {
            failed("create the key scratch", &e)
        }
    })?;
    file.write_all(value)
        .and_then(|()| file.sync_all())
        .map_err(|e| failed("write the key scratch", &e))?;
    sync_dir_of(&path).map_err(|e| failed("sync the key directory", &e))
}

/// Publishes `entry`'s scratch as `entry` by a hard link, which never
/// replaces: a name already there is `Exists` and stays untouched.
pub(in crate::cli::credential) fn link_scratch(
    root: &Path,
    entry: &str,
) -> Result<(), CredentialError> {
    one_name(entry)?;
    let (dir, _pin) = writable_dir(root, KEYS)?;
    let target = dir.join(entry);
    match std::fs::hard_link(dir.join(scratch_of(entry)), &target) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(CredentialError::Store(
            crate::secret_store::StoreError::Exists,
        )),
        Err(e) => Err(failed("publish the key", &e)),
        Ok(()) => sync_dir_of(&target).map_err(|e| failed("sync the key directory", &e)),
    }
}

/// Removes `entry`'s scratch, durably; one already absent is done.
pub(in crate::cli::credential) fn remove_scratch(
    root: &Path,
    entry: &str,
) -> Result<(), CredentialError> {
    one_name(entry)?;
    remove_synced(
        root,
        KEYS,
        &scratch_of(entry),
        ("remove the key scratch", "sync the key directory"),
    )
}

/// What [`take_back`] found at a login's entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cli::credential) enum TakeBack {
    /// The entry was the scratch's own file, or absent: it is gone now.
    Removed,
    /// Another file is at the entry: left untouched.
    NotOurs,
    /// No scratch, so nothing proves the entry is ours: left untouched.
    NoScratch,
}

/// Removes `entry` only while it is the same file as its scratch, compared
/// without following a link (unix: device and inode through the held key
/// folder; Windows: volume and file id). An error means the check could not
/// decide, and nothing was removed by it.
pub(in crate::cli::credential) fn take_back(
    root: &Path,
    entry: &str,
) -> Result<TakeBack, CredentialError> {
    one_name(entry)?;
    let (dir, _pin) = match readable_dir(root, KEYS) {
        Err(CredentialError::Missing) => return Ok(TakeBack::NoScratch),
        judged => judged?,
    };
    let scratch = match crate::private_read::open_nofollow(&dir.join(scratch_of(entry))) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(TakeBack::NoScratch),
        Err(e) => return Err(failed("open the key scratch", &e)),
    };
    let removed = unlink_if_same(&dir, entry, scratch)?;
    sync_dir_of(&dir.join(entry)).map_err(|e| failed("sync the key directory", &e))?;
    Ok(if removed {
        TakeBack::Removed
    } else {
        TakeBack::NotOurs
    })
}

#[cfg(unix)]
fn unlink_if_same(dir: &Path, entry: &str, file: std::fs::File) -> Result<bool, CredentialError> {
    let me = rustix::process::geteuid().as_raw();
    let held = crate::held_dir::HeldDir::open_owned(dir, me)
        .map_err(|_| CredentialError::Refused("the key folder could not be held"))?
        .ok_or(CredentialError::Missing)?;
    let result = held.unlink_if_same(entry, &file);
    // Taken by value to match the Windows twin, which must close it first.
    drop(file);
    result.map_err(|e| failed("take back the key", &e))
}

/// Both handles are closed before the remove: a file with a handle open
/// without delete sharing cannot be removed on Windows.
#[cfg(windows)]
fn unlink_if_same(dir: &Path, entry: &str, file: std::fs::File) -> Result<bool, CredentialError> {
    let path = dir.join(entry);
    let ours =
        crate::win_acl::file_identity(&file).map_err(|e| failed("identify the scratch", &e))?;
    drop(file);
    let now = match crate::private_read::open_nofollow(&path) {
        Ok(now) => now,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(failed("open the key", &e)),
    };
    let same =
        crate::win_acl::file_identity(&now).map_err(|e| failed("identify the key", &e))? == ours;
    drop(now);
    if !same {
        return Ok(false);
    }
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(failed("take back the key", &e)),
        _ => Ok(true),
    }
}
