// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The owner-only file side of the store: one file per key under
//! `<root>/credentials`, one profile per name under `<root>/profiles`, a
//! login's intent per profile name under `<root>/intents`, a login's lock
//! file per profile name under `<root>/locks`, and the store id under
//! `<root>/store`.
//!
//! A store directory is judged before anything is created in it or changed
//! about it: a link, a non-directory or another user's directory is refused
//! untouched, and only the user's own directory is created or narrowed to
//! owner-only. Every platform judges the root before that (owned by the user,
//! no link, nobody else may write it); after that, on unix only the same user
//! could swap a directory between its check and its use; on Windows the
//! judged store folder stays open without delete sharing for the whole call, so it cannot be
//! swapped at all. Every file is replaced by one rename of an owner-only
//! scratch (a link at the name is replaced, never written through), and the
//! directory is synced before a write returns. Reads open without following a
//! link, refuse a file another account can reach, and stop at [`MAX_BYTES`].

use std::path::{Path, PathBuf};

use super::{CredentialError, MAX_BYTES};
use crate::config_persistence::{FileMode, Symlink, sync_dir_of};
use crate::fs_lock::DirPin;

const KEYS: &str = "credentials";
const PROFILES: &str = "profiles";
const INTENTS: &str = "intents";
const LOCKS: &str = "locks";
const STORE: &str = "store";
const SWEEPS: &str = "sweeps";

/// Replaces the sweep record for `entry` with `bytes`, as durably as an
/// intent is written.
pub(super) fn write_sweep(root: &Path, entry: &str, bytes: &[u8]) -> Result<(), CredentialError> {
    write_named(root, SWEEPS, entry, bytes)
}

/// The sweep record for `entry`; `None` when there is none.
pub(super) fn read_sweep(root: &Path, entry: &str) -> Result<Option<Vec<u8>>, CredentialError> {
    read_named(root, SWEEPS, entry)
}

/// The entries that have a sweep record and start with `prefix`, sorted;
/// none when the folder was never made.
pub(super) fn list_sweeps(root: &Path, prefix: &str) -> Result<Vec<String>, CredentialError> {
    let (dir, _pin) = match readable_dir(root, SWEEPS) {
        Err(CredentialError::Missing) => return Ok(Vec::new()),
        judged => judged?,
    };
    let listing = std::fs::read_dir(&dir).map_err(|e| failed("list the sweep records", &e))?;
    let mut entries = Vec::new();
    for item in listing {
        let item = item.map_err(|e| failed("list the sweep records", &e))?;
        let name = item.file_name();
        let Some(entry) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
            continue;
        };
        if entry.starts_with(prefix) && one_name(entry).is_ok() {
            entries.push(entry.to_owned());
        }
    }
    entries.sort();
    Ok(entries)
}

/// Syncs the sweep records' folder, so a record a stopped write left visible
/// but unsynced is durable before an intent that relies on it is cleared.
pub(super) fn sync_sweeps(root: &Path, entry: &str) -> Result<(), CredentialError> {
    one_name(entry)?;
    let (dir, _pin) = readable_dir(root, SWEEPS)?;
    sync_dir_of(&dir.join(format!("{entry}.json")))
        .map_err(|e| failed("sync the sweep directory", &e))
}

/// Removes the sweep record for `entry`, durably; one already absent is done.
pub(super) fn remove_sweep(root: &Path, entry: &str) -> Result<(), CredentialError> {
    one_name(entry)?;
    remove_synced(
        root,
        SWEEPS,
        &format!("{entry}.json"),
        ("remove the sweep record", "sync the sweep directory"),
    )
}

/// The longest entry or profile name, in bytes.
const MAX_NAME: usize = 200;

/// Saves `value` as `entry`, durably.
pub(super) fn write_entry(root: &Path, entry: &str, value: &[u8]) -> Result<(), CredentialError> {
    one_name(entry)?;
    let (dir, _pin) = writable_dir(root, KEYS)?;
    replace(&dir.join(entry), value)
}

/// The bytes saved as `entry`.
pub(super) fn read_entry(root: &Path, entry: &str) -> Result<Vec<u8>, CredentialError> {
    one_name(entry)?;
    let (dir, _pin) = readable_dir(root, KEYS)?;
    read_private(&dir.join(entry))?.ok_or(CredentialError::Missing)
}

/// The scratch a login stages `entry` in; `~` is outside the name rule, so a
/// scratch can never be an entry or collide with one.
fn scratch_of(entry: &str) -> String {
    format!("{entry}~new")
}

/// Writes `value` to `entry`'s scratch: a new owner-only file, synced. One
/// already there is `Exists`, and nothing is written.
pub(super) fn write_scratch(root: &Path, entry: &str, value: &[u8]) -> Result<(), CredentialError> {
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
pub(super) fn link_scratch(root: &Path, entry: &str) -> Result<(), CredentialError> {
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
pub(super) fn remove_scratch(root: &Path, entry: &str) -> Result<(), CredentialError> {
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
pub(super) enum TakeBack {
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
pub(super) fn take_back(root: &Path, entry: &str) -> Result<TakeBack, CredentialError> {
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

/// Removes `entry`; one already absent, or a store never created, is done.
pub(super) fn delete_entry(root: &Path, entry: &str) -> Result<(), CredentialError> {
    one_name(entry)?;
    remove_synced(
        root,
        KEYS,
        entry,
        ("remove the key file", "sync the key directory"),
    )
}

/// Replaces the profile `name` with `bytes`, durably.
pub(super) fn write_profile(root: &Path, name: &str, bytes: &[u8]) -> Result<(), CredentialError> {
    write_named(root, PROFILES, name, bytes)
}

/// The profile file `name`'s bytes; `None` when there is none.
pub(super) fn read_profile(root: &Path, name: &str) -> Result<Option<Vec<u8>>, CredentialError> {
    read_named(root, PROFILES, name)
}

/// Replaces the login intent for profile `name` with `bytes`, durably.
pub(super) fn write_intent(root: &Path, name: &str, bytes: &[u8]) -> Result<(), CredentialError> {
    write_named(root, INTENTS, name, bytes)
}

/// The login intent for profile `name`; `None` when there is none.
pub(super) fn read_intent(root: &Path, name: &str) -> Result<Option<Vec<u8>>, CredentialError> {
    read_named(root, INTENTS, name)
}

/// Removes the login intent for profile `name`, durably; one already absent
/// is done, and its folder is synced all the same, as a key's delete is.
pub(super) fn clear_intent(root: &Path, name: &str) -> Result<(), CredentialError> {
    one_name(name)?;
    remove_synced(
        root,
        INTENTS,
        &format!("{name}.json"),
        ("remove the login intent", "sync the intent directory"),
    )
}

/// Syncs the profiles folder, so a profile replaced there (even by a call that
/// died before its own sync) survives a power cut.
pub(super) fn sync_profiles(root: &Path, name: &str) -> Result<(), CredentialError> {
    one_name(name)?;
    let (dir, _pin) = readable_dir(root, PROFILES)?;
    sync_dir_of(&dir.join(format!("{name}.json")))
        .map_err(|e| failed("sync the profile directory", &e))
}

/// The name rule every entry and profile name meets, for a caller to check a
/// name before it records it.
pub(super) fn check_name(name: &str) -> Result<(), CredentialError> {
    one_name(name)
}

/// Removes `root/sub/file`; one already absent, or a folder never created, is
/// done. An absent file is synced too: an earlier call may have removed it and
/// then failed its sync, and the removal must survive a power cut. `steps`
/// names the remove and the sync in an error.
fn remove_synced(
    root: &Path,
    sub: &str,
    file: &str,
    steps: (&str, &str),
) -> Result<(), CredentialError> {
    let (dir, _pin) = match readable_dir(root, sub) {
        Err(CredentialError::Missing) => return Ok(()),
        judged => judged?,
    };
    let path = dir.join(file);
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(failed(steps.0, &e)),
        _ => sync_dir_of(&path).map_err(|e| failed(steps.1, &e)),
    }
}

/// The lock file for profile `name`, in an owner-only `locks` folder made
/// when absent, with that folder's pin, held for as long as the lock is.
pub(super) fn lock_path(root: &Path, name: &str) -> Result<(PathBuf, DirPin), CredentialError> {
    one_name(name)?;
    let (dir, pin) = writable_dir(root, LOCKS)?;
    Ok((dir.join(format!("{name}.lock")), pin))
}

/// The root-wide lock, held only around the store id's first write. The
/// leading `.` is outside the name rule, so no profile's lock can share it.
pub(super) fn root_lock_path(root: &Path) -> Result<(PathBuf, DirPin), CredentialError> {
    let (dir, pin) = writable_dir(root, LOCKS)?;
    Ok((dir.join(".store.lock"), pin))
}

/// The store id record's bytes; `None` before the first keychain login.
pub(super) fn read_store_id(root: &Path) -> Result<Option<Vec<u8>>, CredentialError> {
    read_named(root, STORE, "id")
}

/// Syncs the store id's folder, so an id another process linked and has not
/// synced yet is durable before this one uses it.
pub(super) fn sync_store_id(root: &Path) -> Result<(), CredentialError> {
    let (dir, _pin) = readable_dir(root, STORE)?;
    sync_dir_of(&dir.join("id.json")).map_err(|e| failed("sync the store id folder", &e))
}

/// Publishes `bytes` as the store id unless one is there: written to an
/// owner-only scratch, synced, then hard-linked to `id`, which never replaces
/// an existing id. The caller holds the root lock, so the scratch is its own.
pub(super) fn publish_store_id(root: &Path, bytes: &[u8]) -> Result<(), CredentialError> {
    use std::io::Write as _;
    let (dir, _pin) = writable_dir(root, STORE)?;
    let scratch = dir.join("id.json~new");
    match std::fs::remove_file(&scratch) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(failed("remove a stale store id scratch", &e));
        }
        _ => {}
    }
    let mut file = crate::config_persistence::create_new_private(&scratch)
        .map_err(|e| failed("create the store id scratch", &e))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| failed("write the store id scratch", &e))?;
    drop(file);
    match std::fs::hard_link(&scratch, dir.join("id.json")) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(failed("publish the store id", &e));
        }
        _ => {}
    }
    std::fs::remove_file(&scratch).map_err(|e| failed("remove the store id scratch", &e))?;
    sync_dir_of(&scratch).map_err(|e| failed("sync the store id folder", &e))
}

fn write_named(root: &Path, sub: &str, name: &str, bytes: &[u8]) -> Result<(), CredentialError> {
    one_name(name)?;
    let (dir, _pin) = writable_dir(root, sub)?;
    replace(&dir.join(format!("{name}.json")), bytes)
}

fn read_named(root: &Path, sub: &str, name: &str) -> Result<Option<Vec<u8>>, CredentialError> {
    one_name(name)?;
    let (dir, _pin) = match readable_dir(root, sub) {
        Err(CredentialError::Missing) => return Ok(None),
        judged => judged?,
    };
    read_private(&dir.join(format!("{name}.json")))
}

/// Takes a name only if it is one file name that is safe on every platform
/// and has a single spelling: lower case only (on a disk that ignores case,
/// `Work` and `work` would be the same file), digits, `.`, `_` and `-`, with
/// no `.` first or last, no Windows device name before the first `.`, and at
/// most [`MAX_NAME`] bytes, so the name with a `.json` or `.lock` ending still
/// fits every file system's 255-byte limit.
fn one_name(name: &str) -> Result<(), CredentialError> {
    if name.is_empty() {
        return Err(CredentialError::Refused("a name cannot be empty"));
    }
    if name.len() > MAX_NAME {
        return Err(CredentialError::Refused("a name is longer than 200 bytes"));
    }
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b);
    if !name.bytes().all(allowed) {
        return Err(CredentialError::Refused(
            "a name may hold only lowercase letters, digits, '.', '_' and '-'",
        ));
    }
    if name.starts_with('.') || name.ends_with('.') {
        return Err(CredentialError::Refused(
            "a name cannot start or end with '.'",
        ));
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix)
            .is_some_and(|n| n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
    };
    if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || numbered("COM") || numbered("LPT")
    {
        return Err(CredentialError::Refused("a Windows device name"));
    }
    Ok(())
}

/// `root/sub` for a write: the root judged (created owner-only when absent),
/// then the directory judged and, when it is the user's own, created or
/// narrowed. The pin holds it for the caller's whole operation.
fn writable_dir(root: &Path, sub: &str) -> Result<(PathBuf, DirPin), CredentialError> {
    // One spelling for the judge and the create: a missing `new/.` is made as `new`.
    let root = &root.components().collect::<PathBuf>();
    let (judged, _root_held) = match judge_root(root) {
        Err(CredentialError::Missing) => {
            #[cfg(all(test, unix))]
            super::BEFORE_ROOT_CREATE_FOR_TEST.with_borrow(|plant| plant.as_ref().map(|f| f()));
            create_root(root)?;
            judge_root(root)?
        }
        judged => judged?,
    };
    #[cfg(all(test, unix))]
    super::AFTER_ROOT_JUDGED_FOR_TEST.with(|hook| {
        if let Some(run) = hook.borrow().as_ref() {
            run();
        }
    });
    let dir = judged.join(sub);
    let pin = ensure_dir(&dir)?;
    sync_path_to(&dir)?;
    Ok((dir, pin))
}

/// Every save makes the path to its file durable, not only the folders it made
/// itself: an earlier call may have made them and failed its sync, or another
/// writer may have made them a moment ago. Each folder from the store folder
/// up is synced while the user owns it, and then the first folder the user
/// does not own, which holds the entry of the topmost folder the store may
/// have made. That one may refuse to open (as `/home` at 0711): its refusal
/// ends the walk; any other failure, and any failed sync, is the save's error.
#[cfg(unix)]
fn sync_path_to(dir: &Path) -> Result<(), CredentialError> {
    let me = rustix::process::geteuid().as_raw();
    for folder in dir.ancestors() {
        let meta = std::fs::symlink_metadata(folder)
            .map_err(|e| failed("inspect a folder on the store's path", &e))?;
        let owned = owner(&meta, folder) == me;
        let handle = match std::fs::File::open(folder) {
            Ok(handle) => handle,
            Err(e) if !owned && e.kind() == std::io::ErrorKind::PermissionDenied => break,
            Err(e) => return Err(failed("open a folder on the store's path", &e)),
        };
        handle
            .sync_all()
            .map_err(|e| failed("sync a folder on the store's path", &e))?;
        #[cfg(test)]
        super::SYNCED_FOR_TEST.with(|synced| synced.borrow_mut().push(folder.to_path_buf()));
        if !owned {
            break;
        }
    }
    Ok(())
}

/// On Windows the store folder's and the root's entries are flushed.
#[cfg(windows)]
fn sync_path_to(dir: &Path) -> Result<(), CredentialError> {
    sync_dir_of(dir).map_err(|e| failed("sync the store root", &e))?;
    let root = dir.parent().unwrap_or(dir);
    sync_dir_of(root).map_err(|e| failed("sync the folder above the store root", &e))
}

/// `root/sub` for a read or a delete: the root and the directory judged as
/// they are, never created or changed.
fn readable_dir(root: &Path, sub: &str) -> Result<(PathBuf, DirPin), CredentialError> {
    let (judged, _root_held) = judge_root(root)?;
    #[cfg(all(test, unix))]
    super::AFTER_ROOT_JUDGED_FOR_TEST.with(|hook| {
        if let Some(run) = hook.borrow().as_ref() {
            run();
        }
    });
    let dir = judged.join(sub);
    let pin = check_dir(&dir)?;
    Ok((dir, pin))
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

/// The owner of `path` as this check sees it; a row can make one path look
/// owned by someone else, since a real foreign directory needs root.
#[cfg(unix)]
fn owner(meta: &std::fs::Metadata, path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    #[cfg(test)]
    if super::FOREIGN_FOR_TEST.with(|foreign| foreign.borrow().as_deref() == Some(path)) {
        return meta.uid().wrapping_add(1);
    }
    #[cfg(test)]
    if super::ROOT_OWNED_FOR_TEST.with(|owned| owned.borrow().as_deref() == Some(path)) {
        return 0;
    }
    #[cfg(not(test))]
    let _ = path;
    meta.uid()
}

/// Makes a root the check found missing. Missing parents are made 0700; the root
/// itself takes one exclusive mkdir, so anything that appeared at the path
/// since the check (a link, say) makes that mkdir fail instead of being
/// adopted, and is then left as it is for `judge_root` to refuse. A root this
/// call did make gets exactly 0700 through a handle that will not follow a
/// link, whatever the umask took away; the save fails if the new root cannot
/// be opened.
#[cfg(unix)]
fn create_root(root: &Path) -> Result<(), CredentialError> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::DirBuilderExt as _;
    // Folders this call is about to make, nearest first: each new one's entry
    // in its parent is synced below, so a first save survives a power cut.
    let missing: Vec<PathBuf> = root
        .ancestors()
        .take_while(|p| !p.as_os_str().is_empty() && std::fs::symlink_metadata(p).is_err())
        .map(Path::to_path_buf)
        .collect();
    if let Some(parent) = root.parent() {
        // Owner-only like the root: a group-writable folder made here would
        // fail the ancestry check that `judge_root` runs next.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| failed("create the folders above the store root", &e))?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(root) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
        Err(e) => return Err(failed("create the store root", &e)),
    }
    for made in missing.iter().rev() {
        sync_dir_of(made).map_err(|e| failed("sync a folder above a new one", &e))?;
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let made = rustix::fs::open(root, flags, Mode::empty())
        .map_err(|e| failed("open the new store root", &std::io::Error::from(e)))?;
    rustix::fs::fchmod(&made, Mode::RWXU)
        .map_err(|e| failed("set the new store root to 0700", &std::io::Error::from(e)))
}

/// On Windows the root is made owner-only from its first instant; one that
/// already exists is left for `judge_root`.
#[cfg(windows)]
fn create_root(root: &Path) -> Result<(), CredentialError> {
    crate::events::create_private_dir(root).map_err(|e| failed("create the store root", &e))
}

/// The plain directory at `path`, if any, and whether the user owns it.
#[cfg(unix)]
fn own_plain_dir(path: &Path) -> Result<std::fs::Metadata, CredentialError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CredentialError::Missing);
        }
        Err(e) => return Err(failed("inspect a store directory", &e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CredentialError::Refused("not a plain directory"));
    }
    if owner(&meta, path) != rustix::process::geteuid().as_raw() {
        return Err(CredentialError::Refused("foreign-owner"));
    }
    Ok(meta)
}

/// The root: the user's own plain directory that no one else can write, with
/// nothing above it another account can rewrite. Returns the root resolved
/// once, which every later step joins onto, so no link in the given path is
/// resolved again after the walk.
#[cfg(unix)]
fn judge_root(root: &Path) -> Result<(PathBuf, ()), CredentialError> {
    use std::os::unix::fs::PermissionsExt as _;
    // Rebuilt from its parts, `lnk/` and `lnk/.` read as `lnk`, so the check
    // below sees a final link instead of the folder lstat would follow to.
    let root = &root.components().collect::<PathBuf>();
    // Every hop judged first; the resolved path is the one every later step uses.
    let real = resolve(root)?;
    own_plain_dir(root)?;
    if own_plain_dir(&real)?.permissions().mode() & 0o022 != 0 {
        return Err(CredentialError::Refused("root writable by others"));
    }
    judge_ancestry(&real)?;
    Ok((real, ()))
}

/// The most links one root's path may pass through, as Linux's own limit.
#[cfg(unix)]
const MAX_HOPS: usize = 40;

/// The root's path resolved by hand, one component at a time, judging every
/// link on the way, including links inside another link's target: one owned
/// by an account other than the user or root could be repointed by that
/// account and steer the store to another folder, so it is refused, naming
/// it. A relative target continues from the link's own folder, and `..` steps
/// back from the folder reached so far, as the kernel resolves them. Parts that
/// do not exist yet are kept as given; nothing is made here.
#[cfg(unix)]
fn resolve(root: &Path) -> Result<PathBuf, CredentialError> {
    use std::ffi::OsString;
    let me = rustix::process::geteuid().as_raw();
    let mut reached = if root.is_absolute() {
        PathBuf::new()
    } else {
        std::env::current_dir().map_err(|e| failed("read the working folder", &e))?
    };
    // Left to walk, last part first, so a link's target is pushed in its place.
    let parts = |path: &Path| -> Vec<OsString> {
        path.components()
            .rev()
            .map(|c| c.as_os_str().to_owned())
            .collect()
    };
    let mut left = parts(root);
    let mut hops = 0;
    while let Some(part) = left.pop() {
        if part == "/" {
            reached = PathBuf::from("/");
            continue;
        }
        if part == "." {
            continue;
        }
        if part == ".." {
            reached.pop();
            continue;
        }
        let next = reached.join(&part);
        let meta = match std::fs::symlink_metadata(&next) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                reached = next;
                continue;
            }
            Err(e) => return Err(failed("inspect a folder in the store root's path", &e)),
        };
        if !meta.file_type().is_symlink() {
            reached = next;
            continue;
        }
        let by_owner = owner(&meta, &next);
        if by_owner != 0 && by_owner != me {
            return Err(CredentialError::Ancestry {
                path: next,
                why: "a link owned by another account",
            });
        }
        // The folder holding the link must be one no other account can
        // rewrite, or the link could be swapped between this check and its use.
        judge_folder(&reached, me)?;
        hops += 1;
        if hops > MAX_HOPS {
            return Err(CredentialError::Refused(
                "too many links in the root's path",
            ));
        }
        let target =
            std::fs::read_link(&next).map_err(|e| failed("read a link in the root's path", &e))?;
        left.extend(parts(&target));
    }
    Ok(reached)
}

/// Every directory above the resolved root (OpenSSH's `StrictModes` rule):
/// owned by root or the user, and writable by no one else unless sticky,
/// where only an entry's owner can rename it. The refusal names the directory
/// and the reason, so a user on an unusual layout can fix it.
#[cfg(unix)]
fn judge_ancestry(real: &Path) -> Result<(), CredentialError> {
    let me = rustix::process::geteuid().as_raw();
    for dir in real.ancestors().skip(1) {
        judge_folder(dir, me)?;
    }
    Ok(())
}

/// One folder under the ancestry rule: owned by root or the user, and writable
/// by no one else unless sticky, where only an entry's owner can rename it.
#[cfg(unix)]
fn judge_folder(dir: &Path, me: u32) -> Result<(), CredentialError> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| failed("inspect a directory above the store root", &e))?;
    let mode = meta.permissions().mode();
    let by_owner = owner(&meta, dir);
    let why = if by_owner != 0 && by_owner != me {
        "owned by another account"
    } else if mode & 0o022 != 0 && mode & 0o1000 == 0 {
        "writable by others and not sticky"
    } else {
        return Ok(());
    };
    Err(CredentialError::Ancestry {
        path: dir.to_path_buf(),
        why,
    })
}

/// The user's own plain directory, reachable by no one else.
#[cfg(unix)]
fn check_dir(dir: &Path) -> Result<DirPin, CredentialError> {
    use std::os::unix::fs::PermissionsExt as _;
    if own_plain_dir(dir)?.permissions().mode() & 0o077 != 0 {
        return Err(CredentialError::Refused("not owner-only"));
    }
    Ok(DirPin())
}

/// Creates the directory 0700, or narrows the user's own wider one; refuses
/// anything else before changing it.
#[cfg(unix)]
fn ensure_dir(dir: &Path) -> Result<DirPin, CredentialError> {
    match check_dir(dir) {
        Ok(pin) => return Ok(pin),
        Err(CredentialError::Missing | CredentialError::Refused("not owner-only")) => {}
        Err(refused) => return Err(refused),
    }
    crate::events::create_private_dir(dir).map_err(|e| failed("create the store directory", &e))?;
    sync_dir_of(dir).map_err(|e| failed("sync the folder above the store folder", &e))?;
    check_dir(dir)
}

/// The root on Windows, held to the unix root rule: opened without following
/// a reparse point, it must be a plain local directory the user owns and no
/// other account can write (SYSTEM and Administrators are trusted, as unix
/// trusts root), still reached by the path given. Nothing about it is changed.
#[cfg(windows)]
fn judge_root(root: &Path) -> Result<(PathBuf, std::fs::File), CredentialError> {
    // A trailing separator would make the open land past a final junction.
    let root = &root.components().collect::<PathBuf>();
    let handle = match crate::private_fs::open_dir(root) {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CredentialError::Missing);
        }
        Err(e) => return Err(failed("open the store root", &e)),
    };
    if !crate::private_fs::judge_lock_dir(&handle, root).is_empty() {
        return Err(CredentialError::Refused(
            "root not the user's own private folder",
        ));
    }
    // The handle goes back with the path: the caller keeps it open (no delete
    // sharing) until the store folder inside is pinned, so the judged root
    // cannot be renamed or swapped in between.
    Ok((root.clone(), handle))
}

/// The directory judged on a handle opened without following a reparse point
/// and without delete sharing, as the account store pins its directory: a
/// plain, local directory whose DACL only the user holds, which neither it
/// nor any ancestor can be renamed or swapped while the pin lives.
#[cfg(windows)]
fn check_dir(dir: &Path) -> Result<DirPin, CredentialError> {
    let handle = match crate::private_fs::open_dir(dir) {
        Ok(handle) => handle,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CredentialError::Missing);
        }
        Err(e) => return Err(failed("open the store directory", &e)),
    };
    crate::private_fs::judge_dir(&handle, dir)
        .map_err(|_| CredentialError::Refused("not owner-only"))?;
    Ok(DirPin(handle))
}

/// Creates the directory owner-only from its first instant, then judges and
/// pins it; an existing directory is judged as it is, never changed.
#[cfg(windows)]
fn ensure_dir(dir: &Path) -> Result<DirPin, CredentialError> {
    crate::events::create_private_dir(dir).map_err(|e| failed("create the store directory", &e))?;
    sync_dir_of(dir).map_err(|e| failed("sync the folder above the store folder", &e))?;
    check_dir(dir)
}
