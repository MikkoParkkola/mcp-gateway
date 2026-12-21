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
        match self.lock_mode() {
            LockMode::Enforced(lock) => Some(lock),
            LockMode::DegradedOpen => None,
        }
    }

    /// Each file's verdict and admission from the last load of its root, in
    /// load order, whether or not any scan made a record of it. Empty while
    /// no lock is in force.
    #[cfg(test)]
    pub(crate) fn lock_findings(&self) -> Vec<super::super::verify::Finding> {
        self.findings.lock().clone()
    }

    /// The loader's Mismatch findings that still hold the file's bytes: the
    /// few files that differed from the lock at load. Cloned alone, so the
    /// whole finding list, and every other file's, is never copied for them.
    #[cfg(feature = "webui")]
    pub(crate) fn mismatch_findings(&self) -> Vec<super::super::verify::Finding> {
        self.findings
            .lock()
            .iter()
            .filter(|found| found.content.is_some())
            .cloned()
            .collect()
    }

    /// A load-time Mismatch finding whose file a scan has since judged
    /// approved or gone is out of date: its bytes are dropped, so the older
    /// load never brings a resolved change back. The next load replaces the
    /// finding anyway.
    #[cfg(feature = "webui")]
    pub(crate) fn forget_loaded_change(&self, path: &str) {
        for found in self.findings.lock().iter_mut() {
            if found.path == path {
                found.content = None;
            }
        }
    }

    /// Whether `path` is confirmed gone (NotFound, nothing else).
    #[cfg(feature = "webui")]
    pub(crate) fn path_is_gone(path: &str) -> bool {
        matches!(
            std::fs::symlink_metadata(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    }

    /// Each file the lock holds back or has not approved, from the last loads:
    /// unlisted files, and files refused after approval. A mismatch is a
    /// change, listed from its rug-pull record or, with none, from the
    /// loader's own finding of it, so it is left out here. A file confirmed
    /// gone is left out too; its finding stays, so a file put back lists
    /// again with no reload.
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
        held.retain(|found| !Self::path_is_gone(&found.file));
        held.extend(self.lock_state_finding());
        held
    }

    /// The lock itself as a finding, when the disk holds no usable lock: none
    /// (a lock is in place), a missing lock with capabilities loaded (the 3.x
    /// upgrade), a corrupt, unusable or misplaced one. Its `digest` is the
    /// shown state: `missing`, the SHA-256 of the corrupt bytes, or the reason.
    #[cfg(feature = "webui")]
    fn lock_state_finding(&self) -> Option<crate::decisions::CapabilityFinding> {
        use crate::decisions::{CapabilityFinding, FindingKind};
        let (config, _) = self.lock_inputs()?;
        let (kind, digest) = match self.lock.read().observed() {
            Observed::Present(_) => return None,
            Observed::Missing if self.list_capabilities().is_empty() => return None,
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

    /// Re-read the lock from disk into the lock state. Never writes it.
    pub(crate) async fn refresh_lock(&self) {
        // Logged only after the refresh guard is released.
        if let Some(observed) = self.read_lock_once().await {
            self.log_lock(&observed);
        }
    }

    /// The read and the state write, one refresh at a time: a later read
    /// always lands last. Returns the observation when it is news: the first
    /// look (even when it equals the initial `Missing`) or a change from the last.
    async fn read_lock_once(&self) -> Option<Observed> {
        let (config, roots) = self.lock_inputs()?;
        let _one_at_a_time = self.lock_refresh.lock().await;
        let observed = tokio::task::spawn_blocking(move || observe(&config, &roots))
            .await
            .unwrap_or(Observed::Unreadable(Unreadable::Io(
                std::io::ErrorKind::Other,
            )));
        let changed = self.lock.read().is_news(&observed);
        self.lock.write().refresh(observed.clone());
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
