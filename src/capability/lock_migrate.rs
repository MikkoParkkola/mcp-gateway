// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! Creating the capability lock from the files an operator chose (the 3.x
//! upgrade): under the same sidecar as every lock writer, bound to the
//! snapshot the operator was shown, published whole or not at all.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use super::lock::{Entry, Lock, MAX_LOCK_BYTES};
use super::lock_place::{Observed, observe};
use super::lock_write::{
    LOCK_NAME, Plan, Refusal, SIDECAR_WAIT, Stage, Written, identity_known, lock_dir, take_sidecar,
};
use super::snapshot::{Snapshot, take};

/// One file the operator chose.
pub(crate) struct Chosen<'a> {
    pub(crate) root: &'a str,
    pub(crate) path: &'a str,
    /// The digest the operator was shown for it.
    pub(crate) digest: &'a str,
}

/// What the operator was shown and chose.
pub(crate) struct Migration<'a> {
    pub(crate) chosen: &'a [Chosen<'a>],
    /// Whether a snapshot is the one the operator reviewed.
    pub(crate) is_shown: &'a dyn Fn(&Snapshot) -> bool,
    /// The operation id: it names the temporary file.
    pub(crate) operation: &'a str,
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

/// The disk must still hold no lock, as the operator was shown. A lock in a
/// place the gateway refuses to read is not ours to write beside.
fn check_missing(here: &Path, roots: &[String]) -> Result<(), Refusal> {
    match observe(here, roots) {
        Observed::Missing => Ok(()),
        Observed::Misplaced(_) => Err(Refusal::NotWritable(None)),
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

/// Create the lock with the chosen files, or refuse and write nothing.
/// `record` is asked for the audit intent before anything changes and for the
/// outcome after; a refusal of the intent stops everything.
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
    check_missing(&here, roots)?;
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
    let audit = Plan {
        root: String::new(),
        relative: String::new(),
        entry: Entry {
            sha256: chosen_digest(&picked),
            name: format!("migration of {} files", picked.len()),
        },
        prior: None,
        prior_lock_digest: "missing".to_owned(),
    };
    if !record(&audit, &Stage::Intent) {
        return Err(Refusal::Audit);
    }
    if let Err(why) = publish_missing(&dir, plan.operation, &text) {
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
