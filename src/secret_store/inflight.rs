// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock a delete holds while its store call can still run, one file per
//! name under `<config dir>/secrets-inflight/`, and the probe that settles a
//! delete's mark once no such call can be running (ADR-028 rule 6).

use std::path::{Path, PathBuf};
use std::time::Instant;

use super::index::Index;
use super::unused::suffix_of;
use super::{InFlight, SecretStore, StoreKind};
use crate::config_persistence::lock::{NotLocked, lock_file_blocking};

/// The directory of in-flight locks, beside the index.
const DIR: &str = "secrets-inflight";

/// What a probe did with one mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Probed {
    /// The entry is still in its store: the mark is ended, and the entry is an
    /// ordinary unused one again.
    Ended,
    /// The entry is gone: the delete landed, and its removal line is written.
    Retired,
    /// Still pending: a call may be running, or nothing could be read. `class`
    /// is the error that kept it, when there was one.
    Kept { class: Option<String> },
}

/// Why a name's in-flight lock was not taken.
#[derive(Debug)]
pub(super) enum NotTaken {
    /// A call for the name holds it, in this process or another.
    Busy,
    /// The lock could not be used at all; the text says why.
    Failed(String),
}

/// The lock file for `name`, or `None` for a name with no generated suffix.
pub(super) fn lock_path(config_dir: &Path, name: &str) -> Option<PathBuf> {
    let suffix = suffix_of(name)?;
    Some(config_dir.join(DIR).join(format!("{suffix}.lock")))
}

/// [`lock_path`], for the config writer's rows (a test seam only).
#[cfg(test)]
pub(crate) fn inflight_lock_path(config_dir: &Path, name: &str) -> Option<PathBuf> {
    lock_path(config_dir, name)
}

/// Takes `name`'s in-flight lock without waiting, making the lock directory
/// first if there is none.
pub(super) fn take(index: &Index, name: &str) -> Result<InFlight, NotTaken> {
    let path = lock_path(index.dir(), name)
        .ok_or_else(|| NotTaken::Failed("the entry name has no generated suffix".to_owned()))?;
    owner_only_dir(&index.dir().join(DIR)).map_err(NotTaken::Failed)?;
    lock_file_blocking(&path, "the in-flight lock", Instant::now()).map_err(|error| match error {
        NotLocked::Busy => NotTaken::Busy,
        NotLocked::Failed(why) | NotLocked::Refused(why) => NotTaken::Failed(why),
    })
}

/// Makes `dir` owner-only if it is missing. One that exists is used only if it
/// is already owner-only: tightening it would trust whoever loosened it.
#[cfg(unix)]
fn owner_only_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("cannot create the in-flight lock directory: {e}")),
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot inspect the in-flight lock directory: {e}"))?;
    if !meta.is_dir() {
        return Err("the in-flight lock directory is not a directory".to_owned());
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err("the in-flight lock directory is not owner-only".to_owned());
    }
    Ok(())
}

/// Windows: made private from the start; an existing one has its access list
/// judged before any lock goes in it.
#[cfg(windows)]
fn owner_only_dir(dir: &Path) -> Result<(), String> {
    match crate::private_fs::create_dir_private(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("cannot create the in-flight lock directory: {e}")),
    }
    let opened = crate::private_fs::open_dir(dir)
        .map_err(|e| format!("cannot open the in-flight lock directory: {e}"))?;
    crate::private_fs::judge_dir(&opened, dir)
        .map_err(|why| format!("the in-flight lock directory is not owner-only: {why:?}"))
}

#[cfg(not(any(unix, windows)))]
fn owner_only_dir(dir: &Path) -> Result<(), String> {
    match std::fs::create_dir(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            Err(format!("cannot create the in-flight lock directory: {e}"))
        }
        _ => Ok(()),
    }
}

/// Settles the mark on (`name`, `store`) for a caller that holds its lock, so
/// no call for it can be running: the store's answer is final.
pub(super) fn resolve(index: &Index, store: &dyn SecretStore, name: &str) -> Probed {
    let kind = store.kind();
    let written = match store.exists(name) {
        Ok(false) => store
            .settle_absent(name)
            .and_then(|()| index.append_removed_in(name, kind))
            .map(|()| Probed::Retired),
        Ok(true) => index.append_ended(name, kind).map(|()| Probed::Ended),
        Err(error) => Err(error),
    };
    written.unwrap_or_else(|error| Probed::Kept {
        class: Some(error.reason()),
    })
}

/// Every mark on `stores`, each probed under its own lock. A lock held
/// elsewhere, or one that cannot be taken, keeps the mark.
pub(super) fn probe_all(
    index: &Index,
    stores: &[&dyn SecretStore],
) -> Vec<(String, StoreKind, Probed)> {
    // An unreadable index fails the listing that reads it next.
    let Ok(marks) = index.pending() else {
        return Vec::new();
    };
    let mut probed = Vec::new();
    for mark in marks {
        let Some(store) = stores.iter().find(|s| s.kind().as_str() == mark.store) else {
            continue;
        };
        let outcome = probe_one(index, *store, &mark.name);
        probed.push((mark.name, store.kind(), outcome));
    }
    probed
}

/// One mark, probed under its own in-flight lock taken at once: a lock held
/// elsewhere, or one that cannot be taken, keeps the mark. The listing and
/// the config writer's pending check both settle marks through here.
pub(super) fn probe_one(index: &Index, store: &dyn SecretStore, name: &str) -> Probed {
    match take(index, name) {
        Ok(_held) => resolve(index, store, name),
        Err(NotTaken::Busy) => Probed::Kept { class: None },
        Err(NotTaken::Failed(why)) => Probed::Kept { class: Some(why) },
    }
}
