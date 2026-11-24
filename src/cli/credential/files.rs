// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The owner-only file side of the store: one file per key under
//! `<root>/credentials` and one profile per name under `<root>/profiles`.
//!
//! A store directory is judged before anything is created in it or changed
//! about it: a link, a non-directory or another user's directory is refused
//! untouched, and only the user's own directory is created or narrowed to
//! owner-only. Every file is replaced by one rename of an owner-only scratch
//! (a link at the name is replaced, never written through), and the directory
//! is synced before a write returns. Reads open without following a link,
//! refuse a file another account can reach, and stop at [`MAX_BYTES`].

use std::path::{Component, Path, PathBuf};

use super::{CredentialError, MAX_BYTES};
use crate::config_persistence::{FileMode, Symlink, sync_dir_of};

const KEYS: &str = "credentials";
const PROFILES: &str = "profiles";

/// Saves `value` as `entry`, durably.
pub(super) fn write_entry(root: &Path, entry: &str, value: &[u8]) -> Result<(), CredentialError> {
    one_name(entry)?;
    replace(&writable_dir(root, KEYS)?.join(entry), value)
}

/// The bytes saved as `entry`.
pub(super) fn read_entry(root: &Path, entry: &str) -> Result<Vec<u8>, CredentialError> {
    one_name(entry)?;
    let dir = root.join(KEYS);
    check_dir(&dir)?;
    read_private(&dir.join(entry))?.ok_or(CredentialError::Missing)
}

/// Removes `entry`; one already absent, or a store never created, is done.
pub(super) fn delete_entry(root: &Path, entry: &str) -> Result<(), CredentialError> {
    one_name(entry)?;
    let dir = root.join(KEYS);
    match check_dir(&dir) {
        Err(CredentialError::Missing) => return Ok(()),
        judged => judged?,
    }
    let path = dir.join(entry);
    match std::fs::remove_file(&path) {
        Ok(()) => sync_dir_of(&path).map_err(|e| failed("sync the key directory", &e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(failed("remove the key file", &e)),
    }
}

/// Replaces the profile `name` with `bytes`, durably.
pub(super) fn write_profile(root: &Path, name: &str, bytes: &[u8]) -> Result<(), CredentialError> {
    one_name(name)?;
    replace(
        &writable_dir(root, PROFILES)?.join(format!("{name}.json")),
        bytes,
    )
}

/// The profile file `name`'s bytes; `None` when there is none.
pub(super) fn read_profile(root: &Path, name: &str) -> Result<Option<Vec<u8>>, CredentialError> {
    one_name(name)?;
    let dir = root.join(PROFILES);
    match check_dir(&dir) {
        Err(CredentialError::Missing) => return Ok(None),
        judged => judged?,
    }
    read_private(&dir.join(format!("{name}.json")))
}

/// `name` is one plain file name: no separator, no `.` or `..`, not empty.
fn one_name(name: &str) -> Result<(), CredentialError> {
    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(_)), None) if !name.contains(['/', '\\']) => Ok(()),
        _ => Err(CredentialError::Refused("not a single file name")),
    }
}

/// `root/sub`, judged and, when it is the user's own, created or narrowed.
fn writable_dir(root: &Path, sub: &str) -> Result<PathBuf, CredentialError> {
    let dir = root.join(sub);
    ensure_dir(&dir)?;
    Ok(dir)
}

/// Replaces `path` with an owner-only file holding `bytes` and syncs the
/// directory, so the new file is there after a power loss.
fn replace(path: &Path, bytes: &[u8]) -> Result<(), CredentialError> {
    crate::config_persistence::write_atomic(path, bytes, FileMode::Private, Symlink::Replace)
        .map_err(|e| failed("replace the file", &e))?;
    sync_dir_of(path).map_err(|e| failed("sync the store directory", &e))
}

/// At most [`MAX_BYTES`] of an owner-only regular file; `None` when absent.
fn read_private(path: &Path) -> Result<Option<Vec<u8>>, CredentialError> {
    crate::private_read::read_bounded(path, MAX_BYTES)
        .map_err(|_| CredentialError::Refused("not an owner-only file within the size bound"))
}

fn failed(what: &str, error: &std::io::Error) -> CredentialError {
    CredentialError::Failed(format!("{what}: {error}"))
}

/// The user's own plain directory, reachable by no one else.
#[cfg(unix)]
fn check_dir(dir: &Path) -> Result<(), CredentialError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CredentialError::Missing);
        }
        Err(e) => return Err(failed("inspect the store directory", &e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CredentialError::Refused("not a plain directory"));
    }
    if meta.uid() != current_uid() {
        return Err(CredentialError::Refused("foreign-owner"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(CredentialError::Refused("not owner-only"));
    }
    Ok(())
}

/// Creates the directory 0700, or narrows the user's own wider one; refuses
/// anything else before changing it.
#[cfg(unix)]
fn ensure_dir(dir: &Path) -> Result<(), CredentialError> {
    match check_dir(dir) {
        Ok(()) => return Ok(()),
        Err(CredentialError::Missing | CredentialError::Refused("not owner-only")) => {}
        Err(refused) => return Err(refused),
    }
    crate::events::create_private_dir(dir).map_err(|e| failed("create the store directory", &e))?;
    check_dir(dir)
}

/// The user this process runs as; a row can stand in another.
#[cfg(unix)]
fn current_uid() -> u32 {
    #[cfg(test)]
    if let Some(uid) = super::OWNER_FOR_TEST.with(std::cell::Cell::get) {
        return uid;
    }
    rustix::process::geteuid().as_raw()
}

/// The directory judged on a handle opened without following a reparse
/// point: a plain, local directory whose DACL only the user holds.
#[cfg(windows)]
fn check_dir(dir: &Path) -> Result<(), CredentialError> {
    let handle = match crate::private_fs::open_dir(dir) {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CredentialError::Missing);
        }
        Err(e) => return Err(failed("open the store directory", &e)),
    };
    crate::private_fs::judge_dir(&handle, dir)
        .map_err(|_| CredentialError::Refused("not owner-only"))
}

/// Creates the directory owner-only from its first instant, then judges it;
/// an existing directory is judged as it is, never changed.
#[cfg(windows)]
fn ensure_dir(dir: &Path) -> Result<(), CredentialError> {
    crate::events::create_private_dir(dir).map_err(|e| failed("create the store directory", &e))?;
    check_dir(dir)
}
