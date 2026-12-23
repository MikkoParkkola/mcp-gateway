// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Creating or replacing the whole capability lock from the files an operator
//! chose (the 3.x upgrade and the repair of a corrupt lock): under the same
//! sidecar as every lock writer, bound to the lock state and the snapshot the
//! operator was shown, with the prior lock kept in an owner-only file first.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use super::lock::{Entry, Lock, MAX_LOCK_BYTES};
use super::lock_place::{Observed, Unreadable, lock_bytes, observe};
use super::lock_write::{
    Advance, Confirmed, LOCK_NAME, Plan, Refusal, SIDECAR_WAIT, Stage, Written, identity_known,
    lock_dir, stale, take_sidecar,
};
use super::snapshot::{Snapshot, take};

/// The lock state the operator was shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Shown {
    /// No lock file.
    Missing,
    /// A lock that does not parse, by the SHA-256 of its bytes.
    Corrupt(String),
}

/// One file the operator chose.
pub(crate) struct Chosen<'a> {
    pub(crate) root: &'a str,
    pub(crate) path: &'a str,
    /// The digest the operator was shown for it.
    pub(crate) digest: &'a str,
}

/// What the operator was shown and chose.
pub(crate) struct Migration<'a> {
    pub(crate) shown: Shown,
    pub(crate) chosen: &'a [Chosen<'a>],
    /// Whether a snapshot is the one the operator reviewed.
    pub(crate) is_shown: &'a dyn Fn(&Snapshot) -> bool,
    /// The operation id: it names the prior-state file.
    pub(crate) operation: &'a str,
    /// As a single entry's write takes it (`lock_write::Target`).
    pub(crate) confirmed: Confirmed<'a>,
}

/// The prior-state file's name, for an operation.
pub(crate) fn prior_name(operation: &str) -> String {
    format!("{LOCK_NAME}.prior-{operation}")
}

/// Make the directory's own entries durable.
#[cfg_attr(
    not(unix),
    expect(
        clippy::unnecessary_wraps,
        reason = "unix flushes the folder and can fail; elsewhere there is nothing to flush"
    )
)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// A new file, owner-only from its creation, that must not exist: its bytes
/// written and synced, then the directory. A failure after the file exists
/// removes it again, so nothing partial stays.
fn create_synced(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let path = dir.join(name);
    let mut file = options.open(&path)?;
    let kept = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let kept = kept.and_then(|()| sync_dir(dir));
    if kept.is_err()
        && let Err(error) = std::fs::remove_file(&path)
    {
        tracing::warn!(%error, file = %path.display(), "a partly written capability file could not be removed");
    }
    kept
}

/// What was chosen, as (root, path, digest) of each file.
type Picked = Vec<(String, String, String)>;

/// The digest of what is chosen: the audit record's entry.
fn chosen_digest(files: &[(String, String, String)]) -> String {
    let text = files
        .iter()
        .fold(String::new(), |mut text, (root, path, digest)| {
            let _ = writeln!(text, "{root}\0{path}\0{digest}");
            text
        });
    crate::hashing::sha256_hex(text.as_bytes())
}

/// The lock on disk must be the state the operator was shown. For a corrupt
/// lock this returns its bytes, which are kept before the lock changes.
fn check_shown(here: &Path, roots: &[String], shown: &Shown) -> Result<Vec<u8>, Refusal> {
    match (shown, observe(here, roots)) {
        (Shown::Missing, Observed::Missing) => Ok(Vec::new()),
        (Shown::Corrupt(digest), Observed::Unreadable(Unreadable::Parse(_))) => {
            let bytes = lock_bytes(here).ok_or(Refusal::Changed)?;
            if crate::hashing::sha256_hex(&bytes) == *digest {
                Ok(bytes)
            } else {
                Err(Refusal::Changed)
            }
        }
        (_, Observed::Misplaced(_)) => Err(Refusal::NotWritable(None)),
        _ => Err(Refusal::Changed),
    }
}

/// The lock the chosen files make, with each chosen file's digest: every file
/// must be one the snapshot offers and may be chosen, and no name twice.
fn build(snapshot: &Snapshot, chosen: &[Chosen<'_>]) -> Result<(Lock, Picked), Refusal> {
    let mut lock = Lock::default();
    let mut picked = Vec::new();
    for choice in chosen {
        let file = snapshot
            .find(choice.root, choice.path)
            .ok_or(Refusal::Changed)?;
        if file.digest != choice.digest {
            return Err(Refusal::Changed);
        }
        let name = file.name.clone().ok_or(Refusal::NotSelectable)?;
        if lock.has_name(&name) {
            return Err(Refusal::NameTaken);
        }
        lock = lock.with_entry(
            choice.root,
            choice.path,
            Entry {
                sha256: file.digest.clone(),
                name,
            },
        );
        picked.push((file.root.clone(), file.path.clone(), file.digest.clone()));
    }
    Ok((lock, picked))
}

/// Publish the first lock: the whole file is written and synced under a
/// temporary name, then linked to the lock's name, which fails if a lock is
/// there by then (a concurrent create). No reader sees a partial lock.
fn publish_missing(dir: &Path, operation: &str, text: &str) -> Result<(), Refusal> {
    let temp = format!(".{LOCK_NAME}.tmp-{operation}");
    create_synced(dir, &temp, text.as_bytes()).map_err(Refusal::Io)?;
    let linked = std::fs::hard_link(dir.join(&temp), dir.join(LOCK_NAME));
    let unlinked = std::fs::remove_file(dir.join(&temp));
    match linked {
        Ok(()) => {
            // The lock is published: a failure past this point is reported in
            // the log, not as a refusal of a write that happened.
            if let Err(error) = unlinked {
                tracing::warn!(%error, %temp, "the temporary name of the new capability lock stays; remove it, or the lock is not managed by the app");
            }
            if let Err(error) = sync_dir(dir) {
                tracing::warn!(%error, "the new capability lock is in place but its folder could not be synced");
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(Refusal::Changed),
        Err(error) => Err(Refusal::Io(error)),
    }
}

/// Replace the corrupt lock atomically; the last look before the rename finds
/// it still in the state shown (same bytes, same placement).
fn publish_corrupt(
    here: &Path,
    roots: &[String],
    dir: &Path,
    text: &str,
    shown: &Shown,
) -> Result<(), Refusal> {
    let moved = std::cell::Cell::new(false);
    let still_shown = || {
        let same = check_shown(here, roots, shown).is_ok();
        moved.set(!same);
        if same {
            Ok(())
        } else {
            Err(std::io::Error::other("target-changed"))
        }
    };
    crate::config_persistence::write_atomic_checked(
        &dir.join(LOCK_NAME),
        text.as_bytes(),
        crate::config_persistence::FileMode::Inherit,
        crate::config_persistence::Symlink::Replace,
        still_shown,
    )
    .map_err(|error| {
        if moved.get() {
            Refusal::Changed
        } else {
            Refusal::Io(error)
        }
    })
}

/// Create or replace the lock with the chosen files, or refuse and write
/// nothing. `record` is asked for the audit intent before anything changes
/// and for the outcome after; a refusal of the intent stops everything.
pub(crate) fn migrate(
    config: &Path,
    roots: &[String],
    plan: &Migration<'_>,
    record: &mut dyn FnMut(&Plan, &Stage) -> bool,
) -> Result<Written, Refusal> {
    let dir = std::fs::canonicalize(lock_dir(config)).map_err(|_| Refusal::NotWritable(None))?;
    let here = dir.join(config.file_name().ok_or(Refusal::NotWritable(None))?);
    if !identity_known(&here) {
        return Err(Refusal::NotWritable(None));
    }
    let sidecar = take_sidecar(&dir, SIDECAR_WAIT)?;
    let prior = check_shown(&here, roots, &plan.shown)?;
    if stale(plan.confirmed) {
        return Err(Refusal::Changed);
    }
    let snapshot = take(roots);
    if !(plan.is_shown)(&snapshot) {
        return Err(Refusal::Changed);
    }
    if plan.chosen.is_empty() {
        return Err(Refusal::NotSelectable);
    }
    let (lock, picked) = build(&snapshot, plan.chosen)?;
    let text = lock.to_yaml();
    if text.len() as u64 > MAX_LOCK_BYTES {
        return Err(Refusal::TooLarge);
    }
    let state = match &plan.shown {
        Shown::Missing => "missing".to_owned(),
        Shown::Corrupt(digest) => digest.clone(),
    };
    let audit = Plan {
        root: String::new(),
        relative: String::new(),
        entry: Entry {
            sha256: chosen_digest(&picked),
            name: format!("migration of {} files", picked.len()),
        },
        prior: None,
        prior_lock_digest: state.clone(),
    };
    if !record(&audit, &Stage::Intent) {
        return Err(Refusal::Audit);
    }
    let _advance = Advance(plan.confirmed);
    // The prior lock is kept, synced, before the lock changes: any failure
    // here leaves everything as it was, the kept copy removed again.
    let done = match &plan.shown {
        Shown::Missing => publish_missing(&dir, plan.operation, &text),
        Shown::Corrupt(_) => {
            let kept = prior_name(plan.operation);
            create_synced(&dir, &kept, &prior)
                .map_err(Refusal::Io)
                .and_then(|()| {
                    publish_corrupt(&here, roots, &dir, &text, &plan.shown).inspect_err(|_| {
                        if let Err(error) = std::fs::remove_file(dir.join(&kept)) {
                            tracing::warn!(%error, file = %kept, "the kept copy of a lock that was not replaced could not be removed");
                        }
                    })
                })
        }
    };
    if let Err(why) = done {
        let _ = record(&audit, &Stage::Failed);
        return Err(why);
    }
    let lock_digest = lock.digest().to_owned();
    let recorded = record(&audit, &Stage::Committed(lock_digest.clone()));
    Ok(Written::new(audit.entry, lock_digest, recorded, sidecar))
}

#[cfg(tp1)]
#[cfg(test)]
#[path = "lock_migrate_tests.rs"]
mod tests;
