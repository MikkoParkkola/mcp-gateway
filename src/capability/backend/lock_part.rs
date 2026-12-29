// SPDX-FileCopyrightText: 2026 Mikko Parkkola
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//! The capability lock as the backend holds it: the config path it derives
//! from, and the lock state a reload refreshes.

use std::path::PathBuf;

use super::super::lock::Lock;
use super::super::lock_place::{Observed, Unreadable, observe};
use super::{super::lock_state::LockMode, CapabilityBackend};

/// The key a backend's lock finding is held under: no file has this name.
#[cfg(feature = "webui")]
pub(crate) const LOCK_FINDING_KEY: &str = "<capability lock>";

/// Proof that the refresh mutex is held. Only `hold_lock_refresh` makes one
/// (the field is private to this module), so a commit that takes it cannot be
/// reached without the guard, and not with another mutex's guard of the same
/// shape.
pub(crate) struct RefreshGuard<'a> {
    _held: tokio::sync::MutexGuard<'a, ()>,
}

/// The lock changed (or moved) since a reload read it: nothing was written.
#[derive(Debug)]
pub(crate) struct Discarded;

/// What one reload read of the lock: what the disk held, the lock mode that
/// puts in force, the mode that was in force when it started, and the inputs it
/// was read from, so the commit can look again.
pub(crate) struct LockSnapshot {
    observed: Observed,
    produced: LockMode,
    base: LockMode,
    inputs: (PathBuf, Vec<String>),
}

impl LockSnapshot {
    /// The lock this build judges files against; `None` is degraded-open.
    pub(crate) fn in_force(&self) -> Option<std::sync::Arc<Lock>> {
        self.produced.lock()
    }
}

/// One look at the lock beside `config`, on the blocking pool. A failed task
/// reads as an unreadable lock.
async fn observe_off_thread(config: PathBuf, roots: Vec<String>) -> Observed {
    tokio::task::spawn_blocking(move || observe(&config, &roots))
        .await
        .unwrap_or(Observed::Unreadable(Unreadable::Io(
            std::io::ErrorKind::Other,
        )))
}

impl CapabilityBackend {
    /// The config file this gateway was started with: the lock sits beside it.
    #[must_use]
    pub(crate) fn with_config_path(mut self, path: PathBuf) -> Self {
        self.config_path = Some(path);
        self
    }

    /// What loads judge files against right now.
    pub(crate) fn lock_mode(&self) -> LockMode {
        self.lock.read().mode()
    }

    /// The lock in force, if any: `None` is degraded-open.
    pub(crate) fn lock_in_force(&self) -> Option<std::sync::Arc<Lock>> {
        self.lock_mode().lock()
    }

    /// Each file's verdict and admission from the last load of its root, in
    /// load order. Empty while no lock is in force.
    #[cfg(test)]
    pub(crate) fn lock_findings(&self) -> Vec<super::super::verify::Finding> {
        self.findings.lock().clone()
    }

    /// Each file the lock holds back or has not approved, from the last loads:
    /// unlisted files, and files refused after approval. A mismatch is a
    /// change, listed from its rug-pull record, so it is left out here.
    #[cfg(feature = "webui")]
    pub(crate) fn held_lock_files(&self) -> Vec<crate::decisions::CapabilityFinding> {
        use super::super::verify::{Admission, Verdict};
        use crate::decisions::{CapabilityFinding, FindingKind};
        let lock_digest = self
            .lock_in_force()
            .map(|lock| lock.digest().to_owned())
            .unwrap_or_default();
        let mut held: Vec<CapabilityFinding> = self
            .findings
            .lock()
            .iter()
            .filter_map(|found| {
                let kind = match (found.verdict, &found.admission) {
                    (Verdict::Mismatch, _) | (Verdict::Approved, Admission::Admitted) => {
                        return None;
                    }
                    (Verdict::Shadowing, _) => FindingKind::Shadowing,
                    (Verdict::Unapproved, Admission::Admitted) => FindingKind::Unapproved,
                    (Verdict::Approved | Verdict::Unapproved, Admission::Rejected(_)) => {
                        FindingKind::NotLoadable
                    }
                };
                Some(CapabilityFinding {
                    file: found.path.clone(),
                    root: found.root.clone(),
                    relative: found.relative.clone(),
                    digest: found.digest.clone(),
                    lock_digest: lock_digest.clone(),
                    name: found.name.clone(),
                    kind,
                })
            })
            .collect();
        held.extend(self.lock_state_finding());
        held
    }

    /// Whether no capability is served. Copies none: the web UI's decision
    /// tick asks this every 2 s.
    #[cfg(feature = "webui")]
    fn serves_none(&self) -> bool {
        self.capabilities.read().winners().next().is_none()
    }

    /// The lock itself as a finding, when the disk holds no usable lock: none
    /// (a lock is in place), a missing lock with capabilities loaded (the 3.x
    /// upgrade), a corrupt, unusable or misplaced one. Its `digest` is the
    /// shown state: `missing`, the SHA-256 of the corrupt bytes, or the reason.
    #[cfg(feature = "webui")]
    fn lock_state_finding(&self) -> Option<crate::decisions::CapabilityFinding> {
        use crate::decisions::{CapabilityFinding, FindingKind};
        let (config, _) = self.lock_inputs()?;
        // A copy, so no lock-state guard is held while the catalogue is read:
        // a reload holds the catalogue write lock and then writes the state.
        let (kind, digest) = match &self.lock_observed() {
            Observed::Present(_) => return None,
            Observed::Missing if self.serves_none() => return None,
            Observed::Missing => (FindingKind::LockMissing, "missing".to_owned()),
            Observed::Unreadable(Unreadable::Parse(_)) => {
                let bytes = super::super::lock_place::lock_bytes(&config)?;
                (FindingKind::LockCorrupt, crate::hashing::sha256_hex(&bytes))
            }
            Observed::Unreadable(why) => (FindingKind::LockUnusable, format!("{why:?}")),
            Observed::Misplaced(why) => (FindingKind::LockMisplaced, format!("{why:?}")),
        };
        Some(CapabilityFinding {
            file: LOCK_FINDING_KEY.to_owned(),
            root: String::new(),
            relative: String::new(),
            digest,
            lock_digest: String::new(),
            name: "capability lock".to_owned(),
            kind,
        })
    }

    /// The state the disk holds the lock in right now, as a finding's digest
    /// names it: `missing`, or the SHA-256 of a corrupt lock's bytes; `None`
    /// for any other state. A fresh look, not the last refresh, for a caller
    /// about to act on what a finding showed.
    #[cfg(feature = "webui")]
    pub(crate) fn lock_state_now(&self) -> Option<String> {
        let (config, roots) = self.lock_inputs()?;
        match observe(&config, &roots) {
            Observed::Missing => Some("missing".to_owned()),
            Observed::Unreadable(Unreadable::Parse(_)) => {
                let bytes = super::super::lock_place::lock_bytes(&config)?;
                Some(crate::hashing::sha256_hex(&bytes))
            }
            _ => None,
        }
    }

    /// What the disk held at the last refresh.
    pub(crate) fn lock_observed(&self) -> Observed {
        self.lock.read().observed().clone()
    }

    /// The lock the disk holds right now, with no fallback to the lock in
    /// force: `Ok(None)` when there is no lock file, `Err(())` when there is
    /// one that cannot be used (unreadable or misplaced). Blocking.
    #[cfg(feature = "webui")]
    pub(crate) fn lock_on_disk_raw(&self) -> Result<Option<Lock>, ()> {
        let Some((config, roots)) = self.lock_inputs() else {
            return Ok(None);
        };
        match observe(&config, &roots) {
            Observed::Present(lock) => Ok(Some(lock)),
            Observed::Missing => Ok(None),
            Observed::Unreadable(_) | Observed::Misplaced(_) => Err(()),
        }
    }

    /// Read the lock for one reload, from the roots the reload will build
    /// from, and judge nothing by it yet: the lock state is not written. The
    /// reload builds under the lock the snapshot would put in force, and
    /// commits the state only with its catalogue. `None` when the backend has
    /// no config path.
    pub(crate) async fn snapshot_lock(&self, roots: &[String]) -> Option<LockSnapshot> {
        let config = self.config_path.clone()?;
        let inputs = (config, roots.to_vec());
        let (config, roots) = inputs.clone();
        let observed = observe_off_thread(config, roots).await;
        let (base, mut state) = {
            let live = self.lock.read();
            (live.mode(), live.clone())
        };
        state.refresh(observed.clone());
        Some(LockSnapshot {
            observed,
            produced: state.mode(),
            base,
            inputs,
        })
    }

    /// Commit the lock state a reload read, together with its catalogue, when
    /// nothing moved: the disk still holds what the snapshot read, and the lock
    /// in force is the one it started from or produced. `Err` is a discard,
    /// with nothing written; `Ok` holds the observation to log if it changed.
    /// The check and the write share one lock-state guard. Edits landing after
    /// the disk read are the named limit the next reload picks up. The refresh
    /// guard is a parameter of a type only `hold_lock_refresh` makes, so no
    /// caller can commit without having taken it.
    ///
    /// Lock order, for every code path: the refresh guard
    /// (`hold_lock_refresh`), then the catalogue lock, then the lock state,
    /// never the reverse. A reload holds the catalogue write lock when it
    /// calls this, so no code may hold a lock-state guard while it waits for
    /// the catalogue (copy what it needs first, as `lock_observed` does).
    pub(crate) fn commit_lock(
        &self,
        snapshot: LockSnapshot,
        _refresh: &RefreshGuard<'_>,
    ) -> Result<Option<Observed>, Discarded> {
        let (config, roots) = &snapshot.inputs;
        // The disk read stays outside the lock-state guard.
        if observe(config, roots) != snapshot.observed {
            return Err(Discarded);
        }
        // Check and write under one guard: no refresh lands between them.
        let mut live = self.lock.write();
        let mode = live.mode();
        if mode != snapshot.base && mode != snapshot.produced {
            return Err(Discarded);
        }
        let changed = live.is_news(&snapshot.observed);
        live.refresh(snapshot.observed.clone());
        Ok(changed.then_some(snapshot.observed))
    }

    /// Hold off every other refresh of the lock state. A reload takes this
    /// before the catalogue lock and keeps it through its commit, so a refresh
    /// that read an older disk cannot write after the commit and put the older
    /// observation back. Lock order, for every code path: this refresh guard,
    /// then the catalogue lock, then the lock state, never the reverse. A
    /// refresh holds only this guard and the lock state, never the catalogue.
    pub(crate) async fn hold_lock_refresh(&self) -> RefreshGuard<'_> {
        #[cfg(test)]
        super::super::op_gate::reach(super::super::op_gate::Step::Refresh);
        RefreshGuard {
            _held: self.lock_refresh.lock().await,
        }
    }

    /// Log a lock observation [`Self::commit_lock`] returned.
    pub(crate) fn log_committed_lock(&self, observed: &Observed) {
        self.log_lock(observed);
    }

    /// Re-read the lock from disk into the lock state. Never writes it.
    pub(crate) async fn refresh_lock(&self) {
        // Logged only after the refresh guard is released.
        if let Some(observed) = self.read_lock_once(|_| {}).await {
            self.log_lock(&observed);
        }
    }

    /// [`Self::refresh_lock`] right after this process wrote `written`: a read
    /// that finds no usable lock leaves `written` in force, not the lock that
    /// stood before the write.
    #[cfg(feature = "webui")]
    pub(crate) async fn refresh_after_write(&self, written: Lock) {
        // One guard for the read and the hold: no other refresh lands between.
        let hold = |state: &mut super::super::lock_state::LockState| state.hold_written(written);
        let observed = self.read_lock_once(hold).await;
        if let Some(observed) = observed {
            self.log_lock(&observed);
        }
    }

    /// The read and the state write, one refresh at a time: a later read
    /// always lands last. Returns the observation when it is news: the first
    /// look (even when it equals the initial `Missing`) or a change from the last.
    /// `then` runs on the state right after, under the same guard and lock.
    async fn read_lock_once(
        &self,
        then: impl FnOnce(&mut super::super::lock_state::LockState),
    ) -> Option<Observed> {
        let (config, roots) = self.lock_inputs()?;
        let _one_at_a_time = self.hold_lock_refresh().await;
        let observed = observe_off_thread(config, roots).await;
        let changed = self.lock.read().is_news(&observed);
        let mut state = self.lock.write();
        state.refresh(observed.clone());
        then(&mut state);
        changed.then_some(observed)
    }

    fn log_lock(&self, observed: &Observed) {
        match observed {
            Observed::Present(lock) => {
                tracing::info!(backend = %self.name, entries = lock.len(), "capability lock loaded");
            }
            Observed::Missing => {
                tracing::warn!(backend = %self.name, "no capability lock beside the config file");
            }
            Observed::Unreadable(why) => {
                tracing::error!(backend = %self.name, why = ?why, "capability lock unreadable");
            }
            Observed::Misplaced(why) => {
                tracing::error!(backend = %self.name, why = ?why, "capability lock misplaced; ignored");
            }
        }
    }

    /// The directory holding the config file, and so the lock. `None` when
    /// the backend was given no config path.
    pub(crate) fn lock_dir(&self) -> Option<PathBuf> {
        let config = self.config_path.as_deref()?;
        match config.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => Some(parent.to_path_buf()),
            _ => Some(PathBuf::from(".")),
        }
    }

    /// What reading the lock needs: the config path and the capability roots
    /// as configured. `None` when the backend was given no config path.
    pub(crate) fn lock_inputs(&self) -> Option<(PathBuf, Vec<String>)> {
        let config = self.config_path.clone()?;
        Some((config, self.directories.read().clone()))
    }
}
