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

    /// The lock itself as a finding, when capabilities are loaded and the disk
    /// holds no lock at all (the 3.x upgrade). Its `digest` is the shown
    /// state, `missing`.
    #[cfg(feature = "webui")]
    fn lock_state_finding(&self) -> Option<crate::decisions::CapabilityFinding> {
        use crate::decisions::{CapabilityFinding, FindingKind};
        self.lock_inputs()?;
        if !matches!(self.lock.read().observed(), Observed::Missing)
            || self.list_capabilities().is_empty()
        {
            return None;
        }
        Some(CapabilityFinding {
            file: LOCK_FINDING_KEY.to_owned(),
            root: String::new(),
            relative: String::new(),
            digest: "missing".to_owned(),
            lock_digest: String::new(),
            name: "capability lock".to_owned(),
            kind: FindingKind::LockMissing,
        })
    }

    /// Whether the disk holds no lock right now: a fresh look, not the last
    /// refresh, for a caller about to act on the lock's absence.
    #[cfg(feature = "webui")]
    pub(crate) fn lock_missing_now(&self) -> bool {
        self.lock_inputs()
            .is_some_and(|(config, roots)| matches!(observe(&config, &roots), Observed::Missing))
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
