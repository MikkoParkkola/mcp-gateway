// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The lock a delete holds while its store call can still run, one file per
//! name under `<config dir>/secrets-inflight/`, and the probe that settles a
//! delete's mark once no such call can be running (ADR-028 rule 6).

use std::path::{Path, PathBuf};
use std::time::Instant;

use super::index::{Index, Pending};
use super::unused::suffix_of;
use super::{InFlight, SecretStore, StoreError, StoreKind};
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
    /// Still pending: a call may be running, nothing could be read, or the
    /// entry is gone but its absence could not be made durable. `class` is the
    /// error that kept it, when there was one.
    Kept { class: Option<Class> },
}

/// The error that kept a mark: a fixed word a response may carry, and the
/// store's own text, which stays in logs and in the delete's own refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Class {
    pub(crate) word: &'static str,
    pub(crate) text: String,
}

impl Class {
    fn of_store(error: &StoreError) -> Self {
        let word = match error {
            StoreError::TimedOut => "timed_out",
            StoreError::Unavailable(_) => "unavailable",
            StoreError::Busy => "lock",
            _ => "failed",
        };
        Self {
            word,
            text: error.reason(),
        }
    }

    /// A lock that could not be taken at all (not `Busy`).
    pub(super) fn lock(text: String) -> Self {
        Self { word: "lock", text }
    }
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
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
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
    judge_owner_only(
        meta.mode(),
        meta.uid(),
        expected_owner(),
        "the in-flight lock directory",
    )
}

/// Whether a directory with `mode`, owned by `uid`, may hold `euid`'s private
/// files: no group or other access, and owned by `euid` itself. Root is no
/// exception: another account's directory stays that account's to change.
#[cfg(unix)]
pub(super) fn judge_owner_only(mode: u32, uid: u32, euid: u32, what: &str) -> Result<(), String> {
    if mode & 0o077 != 0 {
        return Err(format!("{what} is not owner-only"));
    }
    judge_owner(uid, euid, what)
}

/// Whether a directory owned by `uid` is `euid`'s own. The files store asks
/// this before every call that touches its directory; the mode is the probe's
/// to enforce.
#[cfg(unix)]
pub(super) fn judge_owner(uid: u32, euid: u32, what: &str) -> Result<(), String> {
    if uid != euid {
        return Err(format!("{what} belongs to another account"));
    }
    Ok(())
}

/// The account a private directory must belong to: this process's effective
/// user, or the one a test names.
#[cfg(unix)]
pub(crate) fn expected_owner() -> u32 {
    #[cfg(test)]
    if let Some(uid) = TEST_OWNER.with(std::cell::Cell::get) {
        return uid;
    }
    rustix::process::geteuid().as_raw()
}

#[cfg(all(test, unix))]
thread_local! {
    /// A test's stand-in for the expected owner, so a row can show another
    /// account's directory refused without making one as root.
    pub(crate) static TEST_OWNER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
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

/// Elsewhere nothing can make or check an owner-only directory, so no lock is
/// trusted there: every delete is refused before the store is asked.
#[cfg(not(any(unix, windows)))]
fn owner_only_dir(_dir: &Path) -> Result<(), String> {
    Err("this platform cannot make an owner-only lock directory".to_owned())
}

/// Settles the mark on (`name`, `store`) for a caller that holds its lock, so
/// no call for it can be running: the store's answer is final. An absence is
/// made durable (`settle_absent`) before the removal line is written; if that
/// fails, the mark stays and nothing is written.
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
        class: Some(Class::of_store(&error)),
    })
}

/// Every mark on `stores`, each probed under its own lock. A lock held
/// elsewhere, or one that cannot be taken, keeps the mark.
pub(super) fn probe_all(
    index: &Index,
    stores: &[&dyn SecretStore],
) -> Vec<(Pending, StoreKind, Probed)> {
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
        probed.push((mark, store.kind(), outcome));
    }
    probed
}

/// One mark on `store`, probed under its own lock. A lock held elsewhere, or
/// one that cannot be taken, keeps the mark.
pub(super) fn probe_one(index: &Index, store: &dyn SecretStore, name: &str) -> Probed {
    match take(index, name) {
        Ok(_held) => resolve(index, store, name),
        Err(NotTaken::Busy) => Probed::Kept { class: None },
        Err(NotTaken::Failed(why)) => Probed::Kept {
            class: Some(Class::lock(why)),
        },
    }
}
