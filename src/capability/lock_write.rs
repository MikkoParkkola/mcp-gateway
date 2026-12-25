// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Writing one entry into the capability lock: the sidecar every writer of a
//! gateway-managed lock takes, the compare-and-swap against the lock state the
//! operator was shown, the size check, and the write itself.
//!
//! Blocking: callers run it off the async workers. Nothing here writes unless
//! every check passed, and the audit intent is recorded before the write.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::lock::{Entry, Lock, MAX_LOCK_BYTES};
use super::lock_place::{Observed, identity, observe};
use super::reader::{Bounds, Why, read_in};
use crate::fs_lock::ExclusiveFileLock;

/// How long an accept waits for the sidecar before it answers "busy".
pub(super) const SIDECAR_WAIT: Duration = Duration::from_secs(5);
/// How often the wait looks again.
const SIDECAR_POLL: Duration = Duration::from_millis(20);
/// The sidecar's file name, beside the lock.
const SIDECAR_NAME: &str = ".capabilities.lock.lock";
/// The lock's file name.
pub(super) const LOCK_NAME: &str = "capabilities.lock";

/// What the operator was shown and approved.
pub(crate) struct Target<'a> {
    /// The capability root as configured: the lock's first key.
    pub(crate) root: &'a str,
    /// The path below the root: the lock's second key.
    pub(crate) relative: &'a str,
    /// SHA-256 of the file's bytes as shown.
    pub(crate) file_digest: &'a str,
    /// The digest of the lock as shown: the state the write is checked against.
    pub(crate) lock_digest: &'a str,
    /// For a replace, the digest of the entry at this key as shown; `None` for
    /// an add. The key must hold exactly that entry (replace) or none (add).
    pub(crate) prior_digest: Option<&'a str>,
    /// The set's lock epoch and the value the confirmation was listed at;
    /// `None` for a write that names no listed confirmation.
    pub(crate) confirmed: Confirmed<'a>,
}

/// A lock epoch and the value a confirmation was listed at: a writer holding
/// the sidecar refuses a stale one as changed and, through [`Advance`],
/// counts its own write, so a copy of an applied confirmation never writes.
pub(crate) type Confirmed<'a> = Option<(&'a AtomicU64, u64)>;

/// Whether a confirmation was listed before the last lock write.
pub(super) fn stale(confirmed: Confirmed<'_>) -> bool {
    confirmed.is_some_and(|(epoch, seen)| epoch.load(Ordering::SeqCst) != seen)
}

/// Advances the epoch when dropped. Made just before the write, after the
/// sidecar: it counts the write after the rename, an error or a panic alike,
/// before the sidecar is let go.
pub(super) struct Advance<'a>(pub(super) Confirmed<'a>);

impl Drop for Advance<'_> {
    fn drop(&mut self) {
        if let Some((epoch, _)) = self.0 {
            epoch.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// What an accept is about to write, as an audit record names it.
pub(crate) struct Plan {
    pub(crate) root: String,
    pub(crate) relative: String,
    pub(crate) entry: Entry,
    /// The entry the lock held at this key before, if any.
    pub(crate) prior: Option<Entry>,
    /// The digest of the lock before the write.
    pub(crate) prior_lock_digest: String,
}

/// Which audit record the writer asks for.
pub(crate) enum Stage {
    /// Before the lock is touched: a refusal writes nothing.
    Intent,
    /// The lock was replaced; the digest of the lock now.
    Committed(String),
    /// The write failed; the lock is as it was.
    Failed,
}

/// Why nothing was written.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// The lock, or the file, is not what the operator was shown.
    Changed,
    /// The root is no longer configured.
    NotConfigured,
    /// The sidecar was held past the wait.
    Busy,
    /// The gateway cannot manage this lock: no sidecar can be made, the lock
    /// is a link or read-only, or a file identity is unknown. Carries the
    /// lock line to add by hand when the lock and the file are still what was
    /// shown and the entry could be written; none otherwise.
    NotWritable(Option<String>),
    /// The replacement would pass [`MAX_LOCK_BYTES`].
    TooLarge,
    /// Another entry already holds the name.
    NameTaken,
    /// The approved bytes do not parse to a capability.
    NotLoadable(String),
    /// A chosen file is not one the snapshot offers, or cannot be chosen.
    NotSelectable,
    /// The intent could not be recorded.
    Audit,
    /// The write itself failed.
    Io(std::io::Error),
}

/// A committed write. The sidecar stays held until this is dropped, so the
/// caller can refresh and reload from the lock it just wrote.
pub(crate) struct Written {
    pub(crate) entry: Entry,
    /// The digest of the lock now.
    pub(crate) lock_digest: String,
    /// Whether the committed audit event was recorded; if not, an intent with
    /// no outcome stands, and the lock is the ground truth.
    pub(crate) recorded: bool,
    /// The lock as written: kept in force if the disk then shows no lock.
    pub(crate) lock: Lock,
    _sidecar: ExclusiveFileLock,
}

impl Written {
    /// A committed write, holding the sidecar until it is dropped.
    pub(super) fn new(
        entry: Entry,
        lock: Lock,
        recorded: bool,
        sidecar: ExclusiveFileLock,
    ) -> Self {
        Self {
            entry,
            lock_digest: lock.digest().to_owned(),
            recorded,
            lock,
            _sidecar: sidecar,
        }
    }
}

/// The directory holding the config file, and so the lock.
pub(super) fn lock_dir(config: &Path) -> PathBuf {
    match config.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// The sidecar, taken with a deadline: a held sidecar is "busy", never a wait
/// without end; one that cannot be made means the gateway cannot manage the
/// lock here.
pub(super) fn take_sidecar(dir: &Path, wait: Duration) -> Result<ExclusiveFileLock, Refusal> {
    let until = Instant::now() + wait;
    ExclusiveFileLock::acquire_until(&dir.join(SIDECAR_NAME), SIDECAR_POLL, until).map_err(
        |error| {
            if error.kind() == std::io::ErrorKind::TimedOut {
                Refusal::Busy
            } else {
                Refusal::NotWritable(None)
            }
        },
    )
}

/// The lock on disk now, read afresh (never the backend's cached state),
/// which must be the one shown.
fn current_lock(config: &Path, roots: &[String], shown: &str) -> Result<Lock, Refusal> {
    match observe(config, roots) {
        Observed::Present(lock) if lock.digest() == shown => Ok(lock),
        Observed::Misplaced(_) => Err(Refusal::NotWritable(None)),
        _ => Err(Refusal::Changed),
    }
}

/// The entry to approve, from the file as it is now: its bytes must be the
/// ones shown, its key as shown (listed at the digest shown for a replace,
/// not listed for an add), and its name its own old one or not yet taken.
/// Also the entry replaced, when there is one.
fn chosen(lock: &Lock, target: &Target) -> Result<(Entry, Option<Entry>, Lock, String), Refusal> {
    let prior = lock.get(target.root, target.relative).cloned();
    match (&prior, target.prior_digest) {
        (None, None) => {}
        (Some(old), Some(shown)) if old.sha256 == shown => {}
        _ => return Err(Refusal::Changed),
    }
    let entry = read_approved(target)?;
    let own_name = prior.as_ref().is_some_and(|old| old.name == entry.name);
    if !own_name && lock.has_name(&entry.name) {
        return Err(Refusal::NameTaken);
    }
    let next = lock.with_entry(target.root, target.relative, entry.clone());
    let text = next.to_yaml();
    if text.len() as u64 > MAX_LOCK_BYTES {
        return Err(Refusal::TooLarge);
    }
    Ok((entry, prior, next, text))
}

/// The refusal for a lock the gateway cannot write. The lock line to add by
/// hand is given only when the lock and the file are still what was shown and
/// the entry would have been accepted (the lock is read again after the file,
/// and the size limit applies), so the line is never stale; otherwise the
/// refusal is the one the writer would have given, or has no line.
fn unwritable(config: &Path, roots: &[String], target: &Target) -> Refusal {
    let lock = match current_lock(config, roots, target.lock_digest) {
        Ok(lock) => lock,
        Err(other) => return other,
    };
    let (entry, _, _, _) = match chosen(&lock, target) {
        Ok(chosen) => chosen,
        Err(other) => return other,
    };
    match current_lock(config, roots, target.lock_digest) {
        // A replace offers no line: the key exists, so a line to add would be
        // wrong, and the list shows no path to name the line to change.
        Ok(_) if target.prior_digest.is_some() => Refusal::NotWritable(None),
        Ok(_) => Refusal::NotWritable(Some(entry.line(target.relative))),
        Err(other) => other,
    }
}

/// The approved file read once through the confined reader: its bytes must be
/// the ones shown, and the entry's name is parsed from that same buffer.
fn read_approved(target: &Target) -> Result<Entry, Refusal> {
    let bytes = read_in(
        Path::new(target.root),
        Path::new(target.relative),
        &Bounds::DEFAULT,
    )
    .map_err(|_: Why| Refusal::Changed)?;
    let sha256 = crate::hashing::sha256_hex(&bytes);
    if sha256 != target.file_digest {
        return Err(Refusal::Changed);
    }
    let path = Path::new(target.root).join(target.relative);
    let name = super::verify::parsed_name(&bytes, &path.to_string_lossy())
        .map_err(Refusal::NotLoadable)?;
    Ok(Entry { sha256, name })
}

/// Whether a file's identity is known: a write is refused where it is not.
type Known = fn(&Path) -> bool;

/// [`Known`] as production judges it.
pub(super) fn identity_known(path: &Path) -> bool {
    identity(path).is_some()
}

/// Whether the gateway can manage this lock: it is a plain, writable file
/// with no other name (a read-only or hard-linked lock is the operator's or a
/// publisher's to keep), and the config file's and the lock's identities are
/// both known.
fn manageable(config: &Path, lock_path: &Path, known: Known) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(lock_path) else {
        return false;
    };
    let plain = meta.file_type().is_file() && !meta.permissions().readonly() && !shared(&meta);
    plain && known(config) && known(lock_path)
}

/// Whether the file has more than one name.
#[cfg(unix)]
fn shared(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    meta.nlink() > 1
}

/// Whether the file has more than one name: not judged off unix.
#[cfg(not(unix))]
fn shared(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Add the one entry the operator approved to the lock, or refuse and write
/// nothing. `record` is asked for the audit intent before the write, and for
/// the outcome after; a refusal of the intent stops everything.
pub(crate) fn approve(
    config: &Path,
    roots: &[String],
    target: &Target,
    record: &mut dyn FnMut(&Plan, &Stage) -> bool,
) -> Result<Written, Refusal> {
    approve_with(config, roots, target, record, SIDECAR_WAIT, identity_known)
}

/// [`approve`] with the sidecar wait and the identity judgement given, so a
/// row can shorten the wait and make an identity unknown.
fn approve_with(
    config: &Path,
    roots: &[String],
    target: &Target,
    record: &mut dyn FnMut(&Plan, &Stage) -> bool,
    wait: Duration,
    known: Known,
) -> Result<Written, Refusal> {
    if !roots.iter().any(|root| root == target.root) {
        return Err(Refusal::NotConfigured);
    }
    // One real directory for the sidecar, the lock, the config file the lock is
    // judged against and the write: a config path that is re-pointed meanwhile
    // cannot split them.
    let dir = std::fs::canonicalize(lock_dir(config)).map_err(|_| Refusal::NotWritable(None))?;
    let here = dir.join(config.file_name().ok_or(Refusal::NotWritable(None))?);
    let lock_path = dir.join(LOCK_NAME);
    if !manageable(&here, &lock_path, known) {
        return Err(unwritable(&here, roots, target));
    }
    let sidecar = match take_sidecar(&dir, wait) {
        Ok(sidecar) => sidecar,
        Err(Refusal::NotWritable(_)) => return Err(unwritable(&here, roots, target)),
        Err(other) => return Err(other),
    };
    let lock = current_lock(&here, roots, target.lock_digest)?;
    if stale(target.confirmed) {
        return Err(Refusal::Changed);
    }
    let (entry, prior, next, text) = chosen(&lock, target)?;
    let plan = Plan {
        root: target.root.to_owned(),
        relative: target.relative.to_owned(),
        entry: entry.clone(),
        prior,
        prior_lock_digest: lock.digest().to_owned(),
    };
    if !record(&plan, &Stage::Intent) {
        return Err(Refusal::Audit);
    }
    let _advance = Advance(target.confirmed);
    let seen = std::cell::Cell::new(None);
    let still_shown = || {
        let result = recheck(&here, roots, &lock_path, target, known);
        seen.set(result.as_ref().err().copied());
        result.map_err(|_| std::io::Error::other("target-changed"))
    };
    let written = crate::config_persistence::write_atomic_checked(
        &lock_path,
        text.as_bytes(),
        crate::config_persistence::FileMode::Inherit,
        crate::config_persistence::Symlink::Replace,
        still_shown,
    );
    if let Err(error) = written {
        let _ = record(&plan, &Stage::Failed);
        // The last look under the sidecar found the lock no longer the one
        // shown, or no longer one the gateway manages: a refusal, not a
        // failed write.
        return Err(match seen.get() {
            Some(Moved::Lock | Moved::File) => Refusal::Changed,
            Some(Moved::Unmanageable) => unwritable(&here, roots, target),
            None => Refusal::Io(error),
        });
    }
    let lock_digest = next.digest().to_owned();
    // The lock is the ground truth: an outcome that cannot be recorded leaves
    // an intent with no outcome, which reads as "outcome unknown".
    let recorded = record(&plan, &Stage::Committed(lock_digest));
    // Knock-out: the lock file is held here, and let go before the reload is done.
    *HELD.lock() = Some(sidecar);
    let sidecar = ExclusiveFileLock::acquire(&dir.join(".knock-out.lock")).expect("knock-out");
    Ok(Written::new(entry, next, recorded, sidecar))
}

/// Knock-out only: the accept's lock file, let go just before the swap.
pub(crate) static HELD: parking_lot::Mutex<Option<ExclusiveFileLock>> =
    parking_lot::Mutex::new(None);

/// What the last look before the rename found had moved.
#[derive(Clone, Copy)]
enum Moved {
    /// The lock is not the one shown.
    Lock,
    /// The file is not the one shown.
    File,
    /// The lock is no longer one the gateway manages.
    Unmanageable,
}

/// The last look before the rename, under the sidecar: the file is still the
/// one shown (read first, so the lock check is the final one), the lock is
/// still the one shown, and still one the gateway manages.
fn recheck(
    config: &Path,
    roots: &[String],
    lock_path: &Path,
    target: &Target,
    known: Known,
) -> Result<(), Moved> {
    let file = read_in(
        Path::new(target.root),
        Path::new(target.relative),
        &Bounds::DEFAULT,
    );
    if !file.is_ok_and(|bytes| crate::hashing::sha256_hex(&bytes) == target.file_digest) {
        return Err(Moved::File);
    }
    let shown = target.lock_digest;
    if !matches!(observe(config, roots), Observed::Present(lock) if lock.digest() == shown) {
        return Err(Moved::Lock);
    }
    if !manageable(config, lock_path, known) {
        return Err(Moved::Unmanageable);
    }
    Ok(())
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "lock_write_tests.rs"]
mod tests;
