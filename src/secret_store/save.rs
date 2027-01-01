// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! ADR-024's all-or-nothing save over a [`SecretStore`] (ADR-028 rules 2, 3
//! and 6).
//!
//! Under the per-user vault lock: every value is checked and the store
//! probed before anything is written; each fresh name is indexed durably,
//! confirmed absent, then created; the caller's commit runs only once every
//! entry exists. Any failure deletes only the entries this save created.
//! An old entry is never deleted.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::time::Instant;

use super::index::Index;
use super::{SecretStore, StoreError, StoreKind, fresh_name, now_ms, random_suffix};
use crate::config_persistence::lock::{NotLocked, lock_file_blocking};
use crate::fs_lock::ExclusiveFileLock;

/// How long a synchronous save waits for another save holding the vault lock.
pub(crate) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// The vault lock's file, in the home directory.
pub(crate) const VAULT_LOCK_FILE: &str = ".mcp-gateway-secrets.lock";

/// The vault lock, through the config lock's owner-only sidecar, waiting no
/// later than `deadline`.
fn take_lock(lock_path: &Path, deadline: Instant) -> Result<ExclusiveFileLock, StoreError> {
    lock_file_blocking(lock_path, "the secret vault", deadline).map_err(|e| match e {
        NotLocked::Busy => StoreError::Busy,
        NotLocked::Failed(why) | NotLocked::Refused(why) => {
            StoreError::Failed(format!("cannot take the vault lock: {why}"))
        }
    })
}

/// The per-user vault lock and the index of one config directory. Cheap to
/// clone: two paths.
#[derive(Clone)]
pub(crate) struct Vault {
    lock_path: PathBuf,
    index: Index,
}

impl Vault {
    /// The vault for a config in `config_dir`. The lock is per user,
    /// `<home>/.mcp-gateway-secrets.lock`, whatever the data or config dir,
    /// so two gateways sharing a keychain share it (ADR-028 rule 3).
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] when there is no home directory.
    pub(crate) fn for_config_dir(config_dir: &Path) -> Result<Self, StoreError> {
        let home = crate::home_dir::home_dir().ok_or_else(|| {
            StoreError::Failed("there is no home directory for the vault lock".to_owned())
        })?;
        Ok(Self::with_lock(config_dir, home.join(VAULT_LOCK_FILE)))
    }

    /// The entry index this vault guards.
    pub(super) fn index(&self) -> &Index {
        &self.index
    }

    /// The vault lock's path.
    pub(super) fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Whether any save ever ran for this user: each takes the lock first,
    /// which creates its file.
    pub(crate) fn lock_exists(&self) -> bool {
        self.lock_path.exists()
    }

    /// Whether this config directory has a secrets index.
    pub(crate) fn index_exists(&self) -> bool {
        self.index.exists()
    }

    /// A vault whose lock is at `lock_path`, for tests that own a home.
    pub(crate) fn with_lock(config_dir: &Path, lock_path: PathBuf) -> Self {
        Self {
            lock_path,
            index: Index::at(config_dir),
        }
    }
}

/// One secret a save writes: the field it is for and its value.
#[derive(Clone, Copy)]
pub(crate) struct NewSecret<'a> {
    pub(crate) field: &'a str,
    pub(crate) value: &'a [u8],
}

/// Why a save did not commit. `create_secrets` returns
/// `SaveError<Infallible>`: it has no commit of its own.
#[derive(Debug)]
pub(crate) enum SaveError<E> {
    /// Refused before anything was written.
    Refused(StoreError),
    /// A store or index write failed; this save's entries were rolled back
    /// (best effort: see [`save_secrets`]).
    Store(StoreError),
    /// The caller's commit failed; this save's entries were rolled back
    /// (best effort: see [`save_secrets`]).
    Commit(E),
}

/// Writes `secrets` to fresh entries in `store`, then runs `commit` with
/// their reference texts, in order. All or nothing (ADR-024).
///
/// `commit` writes the config. It must leave the old config in force when it
/// returns `Err`, since the new entries are then rolled back; a panic inside it
/// rolls them back too. Rollback is best effort: a create that timed out, or
/// an entry whose in-flight lock is held or unusable, or whose delete fails or
/// times out, is kept. A kept
/// entry stays live in the index, so the unused listing offers it while it
/// still exists. The lock order is reload, then config sidecar, then
/// vault: a caller holding either of the first two takes it before this.
///
/// # Errors
///
/// [`SaveError::Refused`] before any write: no home or lock, an empty,
/// non-UTF-8 or oversized value, or a failed probe. [`SaveError::Store`] or
/// [`SaveError::Commit`] after rollback.
pub(crate) fn save_secrets<T, E>(
    vault: &Vault,
    store: &dyn SecretStore,
    secrets: &[NewSecret<'_>],
    commit: impl FnOnce(&[String]) -> Result<T, E>,
) -> Result<T, SaveError<E>> {
    let (_lock, written, refs) =
        begin(vault, store, secrets, Instant::now() + LOCK_WAIT).map_err(widen)?;
    // Removes this save's entries on an error return and on a panic alike.
    let mut undo = Undo {
        written: &written,
        vault,
        store,
        armed: true,
    };
    let saved = commit(&refs).map_err(SaveError::Commit)?;
    undo.armed = false;
    Ok(saved)
}

/// A phase-one error as a `save_secrets` error.
fn widen<E>(error: SaveError<Infallible>) -> SaveError<E> {
    match error {
        SaveError::Refused(e) => SaveError::Refused(e),
        SaveError::Store(e) => SaveError::Store(e),
        SaveError::Commit(never) => match never {},
    }
}

/// Rolls a save back when dropped armed.
struct Undo<'a> {
    written: &'a Written,
    vault: &'a Vault,
    store: &'a dyn SecretStore,
    armed: bool,
}

impl Drop for Undo<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _kept = self.written.roll_back(self.vault, self.store);
        }
    }
}

/// Phase one, shared by `save_secrets` and `create_secrets`, in B1's order:
/// the vault lock (waiting no later than `deadline`), the value checks, the
/// probe, then per secret: index the fresh name durably, confirm it absent,
/// create it. A failure rolls this save back before it returns. On success
/// the caller owns the lock and the rollback record.
pub(super) fn begin(
    vault: &Vault,
    store: &dyn SecretStore,
    secrets: &[NewSecret<'_>],
    deadline: Instant,
) -> Result<(ExclusiveFileLock, Written, Vec<String>), SaveError<Infallible>> {
    // Held from the first absence check through commit or rollback.
    let lock = take_lock(&vault.lock_path, deadline).map_err(SaveError::Refused)?;
    for secret in secrets {
        let refusal = if secret.value.is_empty() {
            Some(StoreError::Empty)
        } else if secret.value.len() > store.limit() {
            Some(StoreError::TooLarge {
                limit: store.limit(),
                store: store.kind(),
            })
        } else if std::str::from_utf8(secret.value).is_err() {
            Some(StoreError::NotUtf8)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            return Err(SaveError::Refused(refusal));
        }
    }
    store.probe().map_err(SaveError::Refused)?;

    // Rolls back on an error return and on a panic inside a store or index
    // call alike; disarmed only once every entry exists.
    let mut undo = Rollback {
        written: Written::default(),
        vault,
        store,
        armed: true,
    };
    let refs = write_all(vault, store, secrets, &mut undo.written).map_err(SaveError::Store)?;
    undo.armed = false;
    Ok((lock, std::mem::take(&mut undo.written), refs))
}

/// Phase one's own rollback record, rolled back when dropped armed.
struct Rollback<'a> {
    written: Written,
    vault: &'a Vault,
    store: &'a dyn SecretStore,
    armed: bool,
}

impl Drop for Rollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _kept = self.written.roll_back(self.vault, self.store);
        }
    }
}

/// What this save has indexed and what it may have created.
#[derive(Default)]
pub(super) struct Written {
    indexed: Vec<String>,
    created: Vec<String>,
    /// Creates that timed out: still in flight, so never deleted.
    timed_out: Vec<String>,
    /// Names taken by an entry this save did not make.
    collided: Vec<String>,
}

impl Written {
    /// Deletes what this save created, newest first, then marks as removed
    /// each indexed name that is gone. A name whose delete failed stays live
    /// in the index, so the unused listing still finds it. A timed-out create
    /// is never deleted nor marked removed, whatever `exists` reads: the
    /// abandoned call may land after this returns. A collided name is marked
    /// removed: its entry is not ours (the name's random part makes that
    /// certain), so the listing must never offer it. Returns the names this
    /// save created, or may yet create, and could not remove.
    pub(super) fn roll_back(&self, vault: &Vault, store: &dyn SecretStore) -> Vec<String> {
        let mut removed = BTreeSet::new();
        let mut kept = Vec::new();
        for name in self.created.iter().rev() {
            // Under the name's in-flight lock, as every delete runs, so a late
            // call from this rollback and a later delete of the same name never
            // reach the store at once. No mark is written: a name whose delete
            // does not finish stays live in the index, so the listing still
            // offers it, and the lock holds any later delete back until the
            // late call is over. A lock held elsewhere or unusable keeps the
            // name rather than deleting without it.
            let held = match super::inflight::take(&vault.index, name) {
                Ok(held) => held,
                Err(why) => {
                    tracing::warn!(entry = %name, ?why, "a rolled-back secret entry is kept: its in-flight lock was not taken");
                    kept.push(name.clone());
                    continue;
                }
            };
            match store.delete_holding(name, held) {
                Ok(()) => {
                    removed.insert(name.as_str());
                }
                Err(error) => {
                    tracing::warn!(entry = %name, %error, "a rolled-back secret entry could not be removed");
                    kept.push(name.clone());
                }
            }
        }
        for name in &self.timed_out {
            // The refusal carries no name; this line says which entry to
            // look for in the unused listing if the late call lands.
            tracing::warn!(entry = %name, "a timed-out secret entry is kept and listed as unused");
            kept.push(name.clone());
        }
        // Gone: deleted durably here, never created and not there, or someone
        // else's. A timed-out name is never gone.
        let gone = |name: &String| {
            !self.timed_out.contains(name)
                && (removed.contains(name.as_str())
                    || self.collided.contains(name)
                    || (!self.created.contains(name) && matches!(store.exists(name), Ok(false))))
        };
        for name in self.indexed.iter().filter(|n| gone(n)) {
            if let Err(error) = vault.index.append_removed_in(name, store.kind()) {
                tracing::warn!(entry = %name, %error, "a rolled-back secret entry stays in the index");
            }
        }
        kept
    }

    /// How many entries this save created.
    pub(super) fn created_count(&self) -> usize {
        self.created.len()
    }
}

fn write_all(
    vault: &Vault,
    store: &dyn SecretStore,
    secrets: &[NewSecret<'_>],
    written: &mut Written,
) -> Result<Vec<String>, StoreError> {
    let mut refs = Vec::with_capacity(secrets.len());
    for secret in secrets {
        let name = fresh_name(secret.field, now_ms(), random_suffix()?);
        vault.index.append_created(&name, store.kind())?;
        written.indexed.push(name.clone());
        // Create-only: a taken name is someone else's entry, never replaced.
        if store.exists(&name)? {
            written.collided.push(name);
            return Err(StoreError::Exists);
        }
        match store.create(&name, secret.value) {
            Ok(reference) => {
                written.created.push(name);
                refs.push(reference);
            }
            Err(StoreError::Exists) => {
                written.collided.push(name);
                return Err(StoreError::Exists);
            }
            Err(StoreError::TimedOut) => {
                written.timed_out.push(name);
                return Err(StoreError::TimedOut);
            }
            Err(error) => {
                // A failed or timed-out create may still have written.
                if store.exists(&name).unwrap_or(true) {
                    written.created.push(name);
                }
                return Err(error);
            }
        }
    }
    Ok(refs)
}

/// An entry in the index that still exists and that no config on disk names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnusedEntry {
    pub(crate) name: String,
    pub(crate) store: StoreKind,
    /// When the save that created it indexed it; 0 for a clock set before
    /// the epoch. Never a sort key: the listing keeps index order.
    pub(crate) created_at_ms: u64,
}

/// Entries in the index that still exist in their store and that no config
/// on disk names, in index order (ADR-028 rule 6).
///
/// `referenced` is the entry names the on-disk `gateway.yaml` names: a
/// `keychain:` name, or the basename of a `file:` path under `secrets/`. A
/// caller holds the config sidecar from reading that file until this
/// returns, so a concurrent save cannot make an active secret look unused.
///
/// The Settings listing built on this is advisory: it takes no config lock, and
/// a delete re-checks every naming source under the reload, config and vault locks.
///
/// # Errors
///
/// The vault lock, the index read or an `exists` check failing.
pub(crate) fn unused_entries(
    vault: &Vault,
    stores: &[&dyn SecretStore],
    referenced: &BTreeSet<String>,
) -> Result<Vec<UnusedEntry>, StoreError> {
    unused_entries_until(vault, stores, referenced, Instant::now() + LOCK_WAIT)
}

/// [`unused_entries`], waiting for the vault lock no later than `deadline`.
pub(crate) fn unused_entries_until(
    vault: &Vault,
    stores: &[&dyn SecretStore],
    referenced: &BTreeSet<String>,
    deadline: Instant,
) -> Result<Vec<UnusedEntry>, StoreError> {
    unused_and_pending_until(vault, stores, referenced, deadline).0
}

/// An entry whose delete may still be running: the probe kept its mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingEntry {
    pub(crate) name: String,
    pub(crate) store: StoreKind,
    /// When the delete's intent line was written.
    pub(crate) since_ms: u64,
    /// The fixed word for the error that kept the mark, when one did.
    pub(crate) class: Option<&'static str>,
}

/// [`unused_entries_until`], plus every entry the probe left pending. A
/// pending entry is neither surely there nor surely gone, so its store is not
/// asked: it is listed as pending, never as unused. The pending rows stand
/// even when an ordinary entry's existence check fails.
pub(crate) fn unused_and_pending_until(
    vault: &Vault,
    stores: &[&dyn SecretStore],
    referenced: &BTreeSet<String>,
    deadline: Instant,
) -> (Result<Vec<UnusedEntry>, StoreError>, Vec<PendingEntry>) {
    // A save holding the lock may have created entries it has not committed.
    let _lock = match take_lock(&vault.lock_path, deadline) {
        Ok(lock) => lock,
        Err(error) => return (Err(error), Vec::new()),
    };
    // A delete's mark is settled first where no call can still be running, so
    // an entry whose late delete landed is not listed again.
    let mut pending = Vec::new();
    for (mark, store, probed) in super::inflight::probe_all(&vault.index, stores) {
        tracing::debug!(entry = %mark.name, store = store.as_str(), ?probed, "a pending delete was probed");
        if let super::inflight::Probed::Kept { class } = probed {
            pending.push(PendingEntry {
                name: mark.name,
                store,
                since_ms: mark.at_ms,
                class: class.map(|class| class.word),
            });
        }
    }
    let unused = unused_listed(vault, stores, referenced, &pending);
    (unused, pending)
}

/// The ordinary unused entries: every live row not referenced and not pending
/// whose store says it exists.
fn unused_listed(
    vault: &Vault,
    stores: &[&dyn SecretStore],
    referenced: &BTreeSet<String>,
    pending: &[PendingEntry],
) -> Result<Vec<UnusedEntry>, StoreError> {
    let mut unused = Vec::new();
    for live in vault.index.live()? {
        if referenced.contains(&live.name) {
            continue;
        }
        // An index row is a candidate: the store is asked whether it exists.
        let Some(store) = stores.iter().find(|s| s.kind().as_str() == live.store) else {
            continue;
        };
        if pending
            .iter()
            .any(|mark| mark.name == live.name && mark.store == store.kind())
        {
            continue;
        }
        if store.exists(&live.name)? {
            unused.push(UnusedEntry {
                name: live.name,
                store: store.kind(),
                created_at_ms: live.created_at_ms,
            });
        }
    }
    Ok(unused)
}
